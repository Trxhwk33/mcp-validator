"""MCP Streamable-HTTP JSON-RPC client. The Guard is the ONLY egress: every JSON-RPC method and every
plain HTTP fetch passes `guard.check()` before a socket is touched. Per-host rate limiting.

Deliberately not the SDK: a scanner's safety property is "which bytes leave", and that has to live
in one small file we own.
"""
from __future__ import annotations

import json
import threading
import time
import uuid
from dataclasses import dataclass, field
from typing import Any, Mapping
from urllib.parse import urlsplit, urlunsplit

import httpx

from . import __version__
from .guard import Guard, MutatingCallRefused

PROTOCOL_VERSION = "2025-06-18"
CLIENT_INFO = {"name": "mcp-validator", "version": __version__}

# Plain-HTTP GETs a PUBLIC scan may make on the target origin: public metadata only.
PUBLIC_HTTP_PATHS: frozenset[str] = frozenset(
    {
        "/",
        "/robots.txt",
        "/llms.txt",
        "/.well-known/oauth-protected-resource",
        "/.well-known/oauth-authorization-server",
        "/.well-known/openid-configuration",
    }
)


class McpError(RuntimeError):
    def __init__(self, code: int, message: str, data: Any = None):
        super().__init__(f"JSON-RPC error {code}: {message}")
        self.code, self.message, self.data = code, message, data


class TransportError(RuntimeError):
    pass


@dataclass
class Observation:
    """What we saw on the wire — kept for findings (latency, headers, sizes). Bodies are size-only."""

    kind: str
    method: str
    status: int | None
    latency_ms: float
    content_type: str = ""
    headers: dict[str, str] = field(default_factory=dict)
    body_bytes: int = 0
    error: str | None = None


class RateLimiter:
    """Simple per-host minimum-interval limiter. Default 1 request/second — never scan aggressively."""

    def __init__(self, min_interval_s: float = 1.0):
        self.min_interval = min_interval_s
        self._last: dict[str, float] = {}
        self._lock = threading.Lock()

    def wait(self, host: str) -> None:
        with self._lock:
            now = time.monotonic()
            last = self._last.get(host, 0.0)
            delay = self.min_interval - (now - last)
            if delay > 0:
                time.sleep(delay)
            self._last[host] = time.monotonic()


_INTERESTING_HEADERS = (
    "server",
    "www-authenticate",
    "mcp-session-id",
    "mcp-protocol-version",
    "content-type",
    "retry-after",
    "ratelimit-limit",
    "ratelimit-remaining",
    "x-ratelimit-limit",
    "x-ratelimit-remaining",
    "strict-transport-security",
    "content-security-policy",
    "access-control-allow-origin",
)


def _pick_headers(h: httpx.Headers) -> dict[str, str]:
    return {k: h[k][:300] for k in _INTERESTING_HEADERS if k in h}


class McpHttpClient:
    def __init__(
        self,
        url: str,
        guard: Guard,
        *,
        timeout_s: float = 20.0,
        rate: RateLimiter | None = None,
        extra_headers: Mapping[str, str] | None = None,
        verify_tls: bool = True,
    ):
        self.url = url
        self.guard = guard
        self.rate = rate or RateLimiter()
        parts = urlsplit(url)
        self.host = parts.netloc
        self.origin = urlunsplit((parts.scheme, parts.netloc, "", "", ""))
        self.session_id: str | None = None
        self.protocol_version: str | None = None
        self.server_info: dict[str, Any] = {}
        self.server_capabilities: dict[str, Any] = {}
        self.instructions: str | None = None
        self.observations: list[Observation] = []
        self.received_bodies: list[str] = []  # for secret scanning; redacted before persistence
        self._client = httpx.Client(
            timeout=timeout_s,
            follow_redirects=False,
            verify=verify_tls,
            headers={"User-Agent": f"mcp-validator/{__version__} (+https://trxhwk33.github.io/validator/)", **(extra_headers or {})},
        )

    # ---------- egress (guarded) ----------

    def _headers(self, accept: str) -> dict[str, str]:
        h = {"Accept": accept, "Content-Type": "application/json"}
        if self.session_id:
            h["Mcp-Session-Id"] = self.session_id
        if self.protocol_version:
            h["MCP-Protocol-Version"] = self.protocol_version
        return h

    def _post(self, method: str, payload: dict[str, Any], expect_id: Any) -> Any:
        self.rate.wait(self.host)
        t0 = time.perf_counter()
        try:
            r = self._client.post(self.url, content=json.dumps(payload), headers=self._headers("application/json, text/event-stream"))
        except httpx.HTTPError as e:
            self.observations.append(Observation("jsonrpc", method, None, (time.perf_counter() - t0) * 1000, error=type(e).__name__ + ": " + str(e)[:200]))
            raise TransportError(f"{method}: {type(e).__name__}: {e}") from e
        latency = (time.perf_counter() - t0) * 1000
        ct = r.headers.get("content-type", "")
        obs = Observation("jsonrpc", method, r.status_code, latency, ct, _pick_headers(r.headers), len(r.content))
        self.observations.append(obs)
        if sid := r.headers.get("mcp-session-id"):
            self.session_id = sid
        if r.status_code in (401, 403):
            raise TransportError(f"{method}: HTTP {r.status_code} (auth required)")
        if r.status_code == 202 and expect_id is None:
            return None
        if r.status_code >= 400:
            raise TransportError(f"{method}: HTTP {r.status_code}")
        text = r.text
        self.received_bodies.append(text[:200_000])
        if ct.startswith("text/event-stream"):
            msg = self._first_matching_sse(text, expect_id)
        else:
            try:
                msg = json.loads(text)
            except json.JSONDecodeError as e:
                raise TransportError(f"{method}: non-JSON body ({ct or 'no content-type'})") from e
        if expect_id is None:
            return None
        if isinstance(msg, list):  # batch response
            msg = next((m for m in msg if m.get("id") == expect_id), msg[0] if msg else {})
        if "error" in msg:
            err = msg["error"] or {}
            raise McpError(int(err.get("code", -1)), str(err.get("message", "")), err.get("data"))
        return msg.get("result")

    @staticmethod
    def _first_matching_sse(text: str, expect_id: Any) -> dict[str, Any]:
        """Parse an SSE body and return the JSON-RPC message whose id matches (or the first message)."""
        first: dict[str, Any] | None = None
        for block in text.replace("\r\n", "\n").split("\n\n"):
            data_lines = [l[5:].lstrip() for l in block.split("\n") if l.startswith("data:")]
            if not data_lines:
                continue
            try:
                msg = json.loads("\n".join(data_lines))
            except json.JSONDecodeError:
                continue
            if isinstance(msg, dict):
                first = first or msg
                if msg.get("id") == expect_id:
                    return msg
        if first is None:
            raise TransportError("SSE stream carried no JSON-RPC message")
        return first

    def request(self, method: str, params: Mapping[str, Any] | None = None) -> Any:
        self.guard.check(method, params)  # raises MutatingCallRefused before any I/O
        rid = str(uuid.uuid4())
        payload: dict[str, Any] = {"jsonrpc": "2.0", "id": rid, "method": method}
        if params is not None:
            payload["params"] = dict(params)
        return self._post(method, payload, rid)

    def notify(self, method: str, params: Mapping[str, Any] | None = None) -> None:
        self.guard.check(method, params)
        payload: dict[str, Any] = {"jsonrpc": "2.0", "method": method}
        if params is not None:
            payload["params"] = dict(params)
        try:
            self._post(method, payload, None)
        except TransportError:
            pass  # notifications are best-effort; the observation is recorded

    def http_get(self, path: str) -> httpx.Response | None:
        """Guarded plain GET on the target origin for public metadata. Logged as method 'http:GET <path>'."""
        if path not in PUBLIC_HTTP_PATHS:
            self.guard.audit.append(mode=self.guard.mode.value, target=self.origin, method=f"http:GET {path}", decision="REFUSED", reason="path not in PUBLIC_HTTP_PATHS")
            raise MutatingCallRefused(f"GET {path} not permitted")
        self.guard.audit.append(mode=self.guard.mode.value, target=self.origin, method=f"http:GET {path}", decision="ALLOWED", reason="public metadata path")
        self.rate.wait(self.host)
        t0 = time.perf_counter()
        try:
            r = self._client.get(self.origin + path, headers={"Accept": "*/*"})
        except httpx.HTTPError as e:
            self.observations.append(Observation("http", f"GET {path}", None, (time.perf_counter() - t0) * 1000, error=type(e).__name__))
            return None
        self.observations.append(Observation("http", f"GET {path}", r.status_code, (time.perf_counter() - t0) * 1000, r.headers.get("content-type", ""), _pick_headers(r.headers), len(r.content)))
        if r.status_code < 400:
            self.received_bodies.append(r.text[:200_000])
        return r

    # ---------- protocol ----------

    def initialize(self) -> dict[str, Any]:
        result = self.request(
            "initialize",
            {"protocolVersion": PROTOCOL_VERSION, "capabilities": {}, "clientInfo": CLIENT_INFO},
        )
        result = result or {}
        self.protocol_version = result.get("protocolVersion") or None
        self.server_info = result.get("serverInfo") or {}
        self.server_capabilities = result.get("capabilities") or {}
        self.instructions = result.get("instructions")
        self.notify("notifications/initialized")
        return result

    def close(self) -> None:
        self._client.close()
