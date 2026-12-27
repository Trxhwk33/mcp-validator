"""MCP Streamable-HTTP JSON-RPC client. The Guard is the ONLY egress: every JSON-RPC method and every
plain HTTP fetch passes `guard.check()` before a socket is touched. Per-host rate limiting.

Deliberately not the SDK: a scanner's safety property is "which bytes leave", and that has to live
in one small file we own.
"""
from __future__ import annotations

import base64
import functools
import json
import re
import ssl
import threading
import time
import uuid
from collections.abc import Callable, Iterator, Mapping
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urlsplit, urlunsplit

import httpx

from . import __version__
from .guard import Guard, MutatingCallRefused

PROTOCOL_VERSION = "2025-06-18"     # what we offer a server that starts with a handshake
MODERN_VERSION = "2026-07-28"       # no handshake and no session: every request says which version it speaks
KNOWN_VERSIONS = (MODERN_VERSION, "2025-11-25", "2025-06-18", "2025-03-26", "2024-11-05")
UNSUPPORTED_VERSION = -32022
MODERN_ONLY_ERRORS = (-32020, -32021)       # header mismatch, missing client capability
META = "io.modelcontextprotocol/"
NAMED_BY = {"tools/call": "name", "prompts/get": "name", "resources/read": "uri"}       # what goes into Mcp-Name
CLIENT_INFO = {"name": "mcp-validator", "version": __version__}

# Plain-HTTP GETs a PUBLIC scan may make on the target origin: public metadata only.
# The MCP specification puts the login details at LOGIN_METADATA, or at LOGIN_METADATA + the endpoint's own path.
LOGIN_METADATA = "/.well-known/oauth-protected-resource"
PUBLIC_HTTP_PATHS: frozenset[str] = frozenset(
    {
        "/",
        "/robots.txt",
        "/llms.txt",
        LOGIN_METADATA,
        "/.well-known/oauth-authorization-server",
        "/.well-known/openid-configuration",
    }
)


MAX_ANSWER_BYTES = 10_000_000
ANSWER_LIMIT_S = 60.0


def as_dict(x: Any) -> dict[str, Any]:
    """`x` if it is an object, otherwise an empty one. Servers send all kinds of things where an object belongs."""
    return x if isinstance(x, dict) else {}


def _texts(x: Any) -> list[str]:
    return [v for v in x if isinstance(v, str)] if isinstance(x, list) else []


class McpError(RuntimeError):
    def __init__(self, code: int, message: str, data: Any = None):
        super().__init__(f"JSON-RPC error {code}: {message}")
        self.code, self.message, self.data = code, message, data


class TransportError(RuntimeError):
    pass


class UnknownVersions(RuntimeError):
    """The server speaks only MCP versions this program does not know. Our limit, not a fault of the server."""

    def __init__(self, versions: list[str]):
        super().__init__(", ".join(versions))


_PLAIN_HEADER = re.compile(r"(?:[\x21-\x7e](?:[\t\x20-\x7e]*[\x21-\x7e])?)?")


def header_value(text: str) -> str:
    """`text` as an HTTP header value, encoded the way the MCP specification says when it cannot be sent as it is."""
    if _PLAIN_HEADER.fullmatch(text) and not (text.startswith("=?base64?") and text.endswith("?=")):
        return text
    return f"=?base64?{base64.b64encode(text.encode()).decode()}?="


def _is_error(text: str) -> bool:
    try:
        return isinstance(as_dict(json.loads(text)).get("error"), dict)
    except (ValueError, RecursionError):
        return False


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


@functools.lru_cache(maxsize=1)
def _tls_context() -> ssl.SSLContext:
    """httpx's own default (certificates checked against the Mozilla list), loaded once per process instead
    of once per client: loading it takes longer than most scans' network time."""
    return httpx.create_ssl_context()


def _pick_headers(h: httpx.Headers) -> dict[str, str]:
    return {k: h[k][:300] for k in _INTERESTING_HEADERS if k in h}


def _usable_headers(given: Mapping[str, str]) -> dict[str, str]:
    """The HTTP library quotes a header it cannot send in its error, credential included. So check it first."""
    out = {k: v.strip() for k, v in given.items()}
    for name, value in out.items():
        if not re.fullmatch(r"[\x20-\x7e]+", value):
            raise ValueError(f"the value for the {name} header is empty or has characters that cannot be sent")
    return out


def _forms_of(credential: str) -> set[str]:
    """How a credential may come back in an answer: whole, without the word in front, or decoded."""
    scheme, _, rest = credential.partition(" ")
    forms = {credential, rest.strip()}
    if scheme.lower() == "basic":
        try:
            pair = base64.b64decode(rest, validate=True).decode()
            forms |= {pair, pair.partition(":")[2]}
        except ValueError:
            pass
    return {f for f in forms if len(f) >= 4}


def _messages(text: str) -> Iterator[dict[str, Any]]:
    """The JSON-RPC messages in an event stream, as far as it has arrived."""
    for block in text.replace("\r\n", "\n").split("\n\n"):
        data = "\n".join(line[5:].lstrip() for line in block.split("\n") if line.startswith("data:"))
        try:
            msg = json.loads(data)
        except (ValueError, RecursionError):
            continue
        if isinstance(msg, dict):
            yield msg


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
        self.public_paths = PUBLIC_HTTP_PATHS | {LOGIN_METADATA + parts.path.rstrip("/")}
        self.session_id: str | None = None
        self.protocol_version: str | None = None
        self.modern = False                 # True: speak MODERN_VERSION
        self.server_info: dict[str, Any] = {}
        self.server_capabilities: dict[str, Any] = {}
        self.instructions: str | None = None
        self.observations: list[Observation] = []
        self.received_bodies: list[str] = []  # for secret scanning; redacted before persistence
        self.response_limit_s = max(ANSWER_LIMIT_S, timeout_s)
        headers = _usable_headers(extra_headers or {})
        self._credentials = sorted(set().union(*map(_forms_of, headers.values())), key=len, reverse=True)
        self._client = httpx.Client(
            timeout=timeout_s,
            follow_redirects=False,
            verify=_tls_context() if verify_tls else False,
            headers={"User-Agent": f"mcp-validator/{__version__} (+https://secondstone.dev/validator/)", **headers},
        )

    def clean(self, x: Any) -> Any:
        """The same text or parsed answer without the credential we sent. Everything we keep passes through here."""
        if not self._credentials:
            return x
        if isinstance(x, str):
            for c in self._credentials:
                x = x.replace(c, "[credential]")
            return x
        if isinstance(x, dict):
            return {self.clean(k): self.clean(v) for k, v in x.items()}
        return [self.clean(v) for v in x] if isinstance(x, list) else x

    # ---------- egress (guarded) ----------

    def _exchange(self, verb: str, url: str, *, headers: Mapping[str, str], content: str | bytes | None = None, enough: Callable[[str], bool] | None = None) -> httpx.Response:
        """One request and its answer, limited in time and size. The HTTP library limits only the wait between two
        pieces of data, so a server that sends a little every few seconds could hold us for ever. `enough` ends the
        reading of an event stream early: it may stay open after the answer has arrived."""
        stop_at = time.monotonic() + self.response_limit_s
        body = bytearray()
        with self._client.stream(verb, url, headers=headers, content=content) as r:
            stream = enough is not None and r.headers.get("content-type", "").startswith("text/event-stream")
            for piece in r.iter_bytes():
                body += piece
                if len(body) > MAX_ANSWER_BYTES:
                    raise httpx.ReadError(f"the answer is larger than {MAX_ANSWER_BYTES} bytes")
                if stream and enough(body.decode("utf-8", errors="replace")):
                    break
                if time.monotonic() > stop_at:
                    raise httpx.ReadTimeout(f"the answer was not complete after {self.response_limit_s:g} seconds")
            kept = [(k, v) for k, v in r.headers.multi_items() if k not in ("content-encoding", "content-length", "transfer-encoding")]   # the body is decoded already
            return httpx.Response(r.status_code, headers=kept, content=bytes(body))

    def _headers(self, accept: str, payload: Mapping[str, Any] | None = None) -> dict[str, str]:
        h = {"Accept": accept, "Content-Type": "application/json"}
        if self.modern:
            h["MCP-Protocol-Version"] = MODERN_VERSION
            if payload is not None:
                method, params = payload["method"], payload.get("params") or {}
                h["Mcp-Method"] = method
                if name := params.get(NAMED_BY.get(method, "")):
                    h["Mcp-Name"] = header_value(str(name))
            return h
        if self.session_id:
            h["Mcp-Session-Id"] = self.session_id
        if self.protocol_version:
            h["MCP-Protocol-Version"] = self.protocol_version
        return h

    def _post(self, method: str, payload: dict[str, Any], expect_id: Any, extra: Mapping[str, str] | None = None) -> Any:
        self.rate.wait(self.host)
        t0 = time.perf_counter()
        try:
            r = self._exchange("POST", self.url, content=json.dumps(payload), headers={**(extra or {}), **self._headers("application/json, text/event-stream", payload)},
                               enough=lambda text: expect_id is None or any(m.get("id") == expect_id for m in _messages(text)))
        except httpx.HTTPError as e:
            why = f"{type(e).__name__}: {self.clean(str(e))[:200]}"
            self.observations.append(Observation("jsonrpc", method, None, (time.perf_counter() - t0) * 1000, error=why))
            raise TransportError(f"{method}: {why}") from None
        latency = (time.perf_counter() - t0) * 1000
        ct = r.headers.get("content-type", "")
        obs = Observation("jsonrpc", method, r.status_code, latency, ct, self.clean(_pick_headers(r.headers)), len(r.content))
        self.observations.append(obs)
        if sid := r.headers.get("mcp-session-id"):
            self.session_id = sid
        if r.status_code in (401, 403):
            raise TransportError(f"{method}: HTTP {r.status_code} (auth required)")
        if r.status_code == 202 and expect_id is None:
            return None
        if r.status_code >= 400 and not (self.modern and r.status_code < 500 and _is_error(r.text)):     # the newer version explains a refusal in the body
            raise TransportError(f"{method}: HTTP {r.status_code}")
        text = r.text
        self.received_bodies.append(text[:200_000])
        if expect_id is None:
            return None
        try:
            if ct.startswith("text/event-stream"):
                found = self.clean(list(_messages(text)))
                if not found:
                    raise TransportError("SSE stream carried no JSON-RPC message")
            else:
                found = self.clean(json.loads(text))
        except (ValueError, RecursionError):
            raise TransportError(f"{method}: non-JSON body ({ct or 'no content-type'})") from None
        found = [m for m in (found if isinstance(found, list) else [found]) if isinstance(m, dict)]    # a list is a batch answer
        msg = next((m for m in found if m.get("id") == expect_id), found[0] if found else {})
        if "error" in msg:
            err = msg["error"] if isinstance(msg["error"], dict) else {"message": msg["error"]}
            code = err.get("code")
            raise McpError(code if isinstance(code, int) else -1, str(err.get("message", "")), err.get("data"))
        return msg.get("result")

    def request(self, method: str, params: Mapping[str, Any] | None = None, *, headers: Mapping[str, str] | None = None) -> Any:
        self.guard.check(method, params)  # raises MutatingCallRefused before any I/O
        rid = str(uuid.uuid4())
        payload: dict[str, Any] = {"jsonrpc": "2.0", "id": rid, "method": method}
        if params is not None:
            payload["params"] = dict(params)
        if self.modern:
            payload["params"] = {**(params or {}), "_meta": {META + "protocolVersion": MODERN_VERSION, META + "clientInfo": CLIENT_INFO, META + "clientCapabilities": {}}}
        return self._post(method, payload, rid, headers)

    def notify(self, method: str, params: Mapping[str, Any] | None = None) -> None:
        self.guard.check(method, params)
        payload: dict[str, Any] = {"jsonrpc": "2.0", "method": method}
        if params is not None:
            payload["params"] = dict(params)
        try:
            self._post(method, payload, None)
        except TransportError:
            pass  # notifications are best-effort; the observation is recorded

    def send_raw(self, body: bytes, label: str) -> tuple[int | None, str]:
        """Send a deliberately malformed body. Returns (HTTP status, start of the answer); status is None when
        nothing came back. Only a signed scope that permits it gets past the guard."""
        self.guard.check_raw(label)
        self.rate.wait(self.host)
        t0 = time.perf_counter()
        try:
            r = self._exchange("POST", self.url, content=body, headers=self._headers("application/json, text/event-stream"), enough=lambda text: any(_messages(text)))
        except httpx.HTTPError as e:
            self.observations.append(Observation("raw", label, None, (time.perf_counter() - t0) * 1000, error=type(e).__name__))
            return None, ""
        self.observations.append(Observation("raw", label, r.status_code, (time.perf_counter() - t0) * 1000, r.headers.get("content-type", ""), self.clean(_pick_headers(r.headers)), len(r.content)))
        self.received_bodies.append(r.text[:200_000])
        return r.status_code, self.clean(r.text)[:2000]

    def http_get(self, path: str) -> httpx.Response | None:
        """Guarded plain GET on the target origin for public metadata. Logged as method 'http:GET <path>'."""
        if path not in self.public_paths:
            self.guard.audit.append(mode=self.guard.mode.value, target=self.origin, method=f"http:GET {path}", decision="REFUSED", reason="path not in PUBLIC_HTTP_PATHS")
            raise MutatingCallRefused(f"GET {path} not permitted")
        self.guard.audit.append(mode=self.guard.mode.value, target=self.origin, method=f"http:GET {path}", decision="ALLOWED", reason="public metadata path")
        self.rate.wait(self.host)
        t0 = time.perf_counter()
        try:
            r = self._exchange("GET", self.origin + path, headers={"Accept": "*/*"})
        except httpx.HTTPError as e:
            self.observations.append(Observation("http", f"GET {path}", None, (time.perf_counter() - t0) * 1000, error=type(e).__name__))
            return None
        self.observations.append(Observation("http", f"GET {path}", r.status_code, (time.perf_counter() - t0) * 1000, r.headers.get("content-type", ""), self.clean(_pick_headers(r.headers)), len(r.content)))
        if r.status_code < 400:
            self.received_bodies.append(r.text[:200_000])
        return r

    # ---------- protocol ----------

    def connect(self) -> dict[str, Any]:
        """Open the conversation in the newest version both sides speak. The order is the specification's: first a
        request in the new style. If the answer is not one that only a newer server gives, it is an older server,
        and the handshake follows."""
        offered: list[str] = []
        self.modern = True
        try:
            result = as_dict(self.request("server/discover"))
            offered = _texts(result.get("supportedVersions"))
            if MODERN_VERSION in offered:
                self.protocol_version = MODERN_VERSION
                self.server_info = as_dict(as_dict(result.get("_meta")).get(META + "serverInfo"))
                self._keep(result)
                return result
        except McpError as e:
            if e.code in MODERN_ONLY_ERRORS:
                raise
            if e.code == UNSUPPORTED_VERSION:
                offered = _texts(as_dict(e.data).get("supported"))
        except TransportError:
            pass        # refused, or nobody there: the handshake will tell which
        self.modern, self.session_id = False, None
        if offered and not set(offered) & set(KNOWN_VERSIONS):
            raise UnknownVersions(offered)
        return self.initialize()

    def _keep(self, opening: dict[str, Any]) -> None:
        self.server_capabilities = as_dict(opening.get("capabilities"))
        self.instructions = str(opening.get("instructions") or "") or None

    def initialize(self) -> dict[str, Any]:
        result = self.request(
            "initialize",
            {"protocolVersion": PROTOCOL_VERSION, "capabilities": {}, "clientInfo": CLIENT_INFO},
        )
        result = as_dict(result)
        version = result.get("protocolVersion")
        self.protocol_version = version if version and isinstance(version, str) else None
        self.server_info = as_dict(result.get("serverInfo"))
        self._keep(result)
        self.notify("notifications/initialized")
        return result

    def close(self) -> None:
        self._client.close()
