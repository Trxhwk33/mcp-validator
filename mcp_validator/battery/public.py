"""PUBLIC_DISCOVERY_SCAN battery: TLS/metadata, transport, handshake,
tools/list schema validity, description/naming lint, capability consistency, auth discovery,
secrets-in-responses, error hygiene (passive), rate-limit/timeout observations, docs presence.

Never: auth bypass, side-effecting tool calls, replay, intrusive failure tests, high-rate tests, payments.
The Guard makes that structural; this file only ever asks for allowlisted methods.
"""
from __future__ import annotations

import re
import socket
import ssl
from collections.abc import Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any
from urllib.parse import quote, urlsplit

import httpx
import jsonschema
from jsonschema import validators

from ..guard import AuditLog, Guard, Mode
from ..patterns import find_internal_leaks, find_secrets
from ..pricebook import remediation_offer_for
from ..restricted import check_target_audited
from ..transport import KNOWN_VERSIONS, LOGIN_METADATA, McpError, McpHttpClient, TransportError, UnknownVersions, as_dict
from .findings import Finding, Severity, one_line, short, sort_findings

TOOL_NAME_RE = re.compile(r"^[A-Za-z0-9_.-]{1,128}$")
SLOW_MS = 5000.0
CERT_EXPIRY_WARN_DAYS = 14
MAX_PAGES = 50


def annotations_of(tool: dict[str, Any]) -> dict[str, Any]:
    return as_dict(tool.get("annotations"))


def names_in(x: Any) -> list[str]:
    """The names in a schema's `required`, which should be a list of strings and often is not."""
    return [k for k in x if isinstance(k, str)] if isinstance(x, list) else []


def _changes_things(tool: dict[str, Any]) -> bool:
    a = annotations_of(tool)
    return a.get("readOnlyHint") is False or bool(a.get("destructiveHint"))


@dataclass
class ScanResult:
    target: str
    started_at: str
    finished_at: str = ""
    transport: str = "unknown"
    server_info: dict[str, Any] = field(default_factory=dict)
    protocol_version: str | None = None
    capabilities: dict[str, Any] = field(default_factory=dict)
    tools: list[dict[str, Any]] = field(default_factory=list)
    resources_count: int | None = None
    prompts_count: int | None = None
    checks_performed: list[str] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)
    observations: list[dict[str, Any]] = field(default_factory=list)
    audit_digest: str = ""
    audit_summary: dict[str, Any] = field(default_factory=dict)
    tls: dict[str, Any] = field(default_factory=dict)
    tool_coverage: list[dict[str, Any]] = field(default_factory=list)   # paid audit: which tools were called, and why not
    not_tested: list[str] = field(default_factory=list)                 # checks that did not apply or were not reached, with the reason
    incomplete: str = ""                                                # why this run is not a finished scan or audit: never a pass

    @property
    def result(self) -> str:
        if self.incomplete:
            return "INCOMPLETE"
        return "FINDINGS" if any(f.severity is not Severity.INFO for f in self.findings) else "CLEAN_PASS"

    def to_dict(self) -> dict[str, Any]:
        return {
            "target": self.target,
            "started_at": self.started_at,
            "finished_at": self.finished_at,
            "result": self.result,
            "incomplete": self.incomplete,
            "transport": self.transport,
            "server_info": self.server_info,
            "protocol_version": self.protocol_version,
            "capabilities": self.capabilities,
            "tools": [{k: t.get(k) for k in ("name", "title", "description", "annotations")} for t in self.tools],
            "resources_count": self.resources_count,
            "prompts_count": self.prompts_count,
            "checks_performed": self.checks_performed,
            "findings": [f.to_dict() for f in sort_findings(self.findings)],
            "observations": self.observations,
            "tls": self.tls,
            "tool_coverage": self.tool_coverage,
            "not_tested": self.not_tested,
            "audit_digest": self.audit_digest,
            "audit_summary": self.audit_summary,
        }


def _json(r: httpx.Response | None) -> Any:
    try:
        return r.json() if r is not None else None
    except ValueError:
        return None


def _login_details(r: httpx.Response | None) -> bool | None:
    """Does this answer say where to log in? None when it does not tell: no answer, moved, too busy or down."""
    if r is None or 300 <= r.status_code < 400 or r.status_code == 429 or r.status_code >= 500:
        return None
    return r.status_code == 200 and bool(as_dict(_json(r)).get("authorization_servers"))


class PublicBattery:
    def __init__(self, url: str, *, audit_path, quote_base: str = "https://secondstone.dev/quote/", timeout_s: float = 20.0, min_interval_s: float = 1.0, verify_tls: bool = True, extra_headers: Mapping[str, str] | None = None):
        self.url = url
        self.quote_base = quote_base
        self.audit = AuditLog(audit_path)
        # refuse a regulated surface here, in the constructor, before a client or a rate limiter
        # exists. A scan that discovers mid-run that it is talking to a patient portal has already
        # talked to a patient portal.
        check_target_audited(url, audit=self.audit)
        self.guard = self._make_guard(url)
        self.timeout_s, self.verify_tls = timeout_s, verify_tls
        self.credentials = tuple(extra_headers or ())   # header names only; the values stay inside the HTTP client
        self.client = McpHttpClient(url, self.guard, timeout_s=timeout_s, verify_tls=verify_tls, extra_headers=extra_headers)
        self.client.rate.min_interval = min_interval_s
        self.challenge: tuple[int | None, str] | None = None      # (status, WWW-Authenticate) when the server asked for a login
        self.res = ScanResult(target=url, started_at=datetime.now(UTC).isoformat())

    def _make_guard(self, url: str) -> Guard:
        return Guard(Mode.PUBLIC, audit=self.audit, target=url)

    def check_deep(self) -> None:
        """Nothing here: a public scan has no deeper tests. The paid audit replaces this method."""

    # ---------- helpers ----------

    def _add(self, id: str, sev: Severity, title: str, evidence: str, check: str, detail: str = "", repro: str = "", **data: Any) -> None:
        id, title, evidence, detail = (self.client.clean(one_line(x)) for x in (id, title, evidence, detail))
        f = Finding(id=id, severity=sev, title=title, evidence=evidence, check=check, detail=detail, reproduction=repro, data=data)
        self.res.findings.append(f)

    def _price_findings(self) -> None:
        n = sum(1 for f in self.res.findings if f.severity is not Severity.INFO)
        for f in self.res.findings:
            offer = remediation_offer_for(f.severity.value, n)
            if offer:
                f.remediation_sku = offer.sku
                f.remediation_price_usd = offer.price_usd
                f.quote_link = f"{self.quote_base}?target={urlsplit(self.url).netloc}&finding={quote(f.id)}&sku={offer.sku}"

    def _check(self, name: str) -> None:
        if name not in self.res.checks_performed:
            self.res.checks_performed.append(name)

    # ---------- checks ----------

    def check_tls(self) -> None:
        self._check("tls_metadata")
        parts = urlsplit(self.url)
        if parts.scheme != "https":
            self._add("TLS-02", Severity.HIGH, "Endpoint is not served over HTTPS", f"scheme={parts.scheme}", "tls_metadata",
                      "Credentials, session ids and tool arguments travel in clear text.", f"curl -sI {self.url}")
            return
        host = parts.hostname or ""
        port = parts.port or 443
        try:
            import certifi  # same trust store httpx uses, so the TLS check and the transport agree (no false HIGHs on Windows)

            ctx = ssl.create_default_context(cafile=certifi.where())
        except ImportError:  # pragma: no cover
            ctx = ssl.create_default_context()
        try:
            with socket.create_connection((host, port), timeout=10) as sock, ctx.wrap_socket(sock, server_hostname=host) as s:
                cert = s.getpeercert()
                self.res.tls = {"protocol": s.version(), "cipher": s.cipher()[0] if s.cipher() else None,
                                "issuer": dict(x[0] for x in cert.get("issuer", ())).get("organizationName"),
                                "not_after": cert.get("notAfter")}
                na = cert.get("notAfter")
                if na:
                    exp = datetime.strptime(na, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=UTC)
                    days = (exp - datetime.now(UTC)).days
                    self.res.tls["days_to_expiry"] = days
                    if days < 0:
                        self._add("TLS-01", Severity.HIGH, "TLS certificate is expired", f"notAfter={na}", "tls_metadata")
                    elif days < CERT_EXPIRY_WARN_DAYS:
                        self._add("TLS-03", Severity.MEDIUM, "TLS certificate expires soon", f"{days} days (notAfter={na})", "tls_metadata")
                if s.version() in ("TLSv1", "TLSv1.1"):
                    self._add("TLS-04", Severity.MEDIUM, "Legacy TLS version negotiated", f"version={s.version()}", "tls_metadata")
        except ssl.SSLCertVerificationError as e:
            self._add("TLS-01", Severity.HIGH, "TLS certificate failed verification", short(getattr(e, "verify_message", e), 120), "tls_metadata",
                      "Verified against the Mozilla CA bundle (certifi). Self-signed, expired, or wrong-host certificates fail here; a private CA would too.")
        except (OSError, ssl.SSLError) as e:
            self._add("TLS-05", Severity.LOW, "TLS handshake could not be completed for inspection", type(e).__name__, "tls_metadata")

    def check_handshake(self) -> bool:
        """Open the conversation. False when we did not get in, and then nothing behind the door was checked."""
        try:
            self.client.connect()
        except UnknownVersions as e:
            self.res.transport = "streamable-http"
            self.res.incomplete = f"the server speaks only MCP versions this program does not know yet ({short(e, 80)})"
            return False
        except TransportError as e:
            msg = str(e)
            if "auth required" in msg:
                self._login_needed()
                return False
            self.res.transport = "unreachable"
            self._add("TR-01", Severity.HIGH, "MCP endpoint did not answer initialize", short(msg, 160), "transport",
                      "Either the URL is not an MCP Streamable-HTTP endpoint, the server uses the legacy SSE transport, or it is down.",
                      f'curl -s -X POST {self.url} -H "Content-Type: application/json" -H "Accept: application/json, text/event-stream" -d \'{{"jsonrpc":"2.0","id":1,"method":"initialize","params":{{"protocolVersion":"2025-06-18","capabilities":{{}},"clientInfo":{{"name":"curl","version":"0"}}}}}}\'')
            return False
        except McpError as e:
            self.res.transport = "streamable-http"
            self._check("handshake_version")
            self._add("HS-01", Severity.HIGH, f"{self.client.observations[-1].method} returned a JSON-RPC error", f"code={e.code} message={short(e.message, 100)}", "handshake_version")
            return False
        self._check("handshake_version")
        opening = "server/discover" if self.client.modern else "initialize"
        latency = next(o.latency_ms for o in reversed(self.client.observations) if o.method == opening)
        self.res.transport = "streamable-http"
        self.res.server_info = self.client.server_info
        self.res.protocol_version = self.client.protocol_version
        self.res.capabilities = self.client.server_capabilities
        if not self.client.protocol_version:
            self._add("HS-02", Severity.MEDIUM, "initialize result has no protocolVersion", "field missing", "handshake_version")
        elif self.client.protocol_version not in KNOWN_VERSIONS:
            self._add("HS-03", Severity.LOW, "Unrecognised protocolVersion", str(self.client.protocol_version), "handshake_version",
                      f"Known versions: {', '.join(KNOWN_VERSIONS)}")
        si = self.client.server_info
        if not si.get("name") or not si.get("version"):
            # required in the handshake, only recommended since 2026-07-28
            self._add("HS-04", Severity.INFO if self.client.modern else Severity.LOW, "serverInfo missing name or version", short(f"serverInfo={si!r}", 120), "handshake_version",
                      "Clients and registries use serverInfo to identify and pin the server.")
        if latency > SLOW_MS:
            self._add("PERF-01", Severity.LOW, f"Slow {opening}", f"{latency:.0f} ms", "rate_limits_timeouts")
        if self.client.session_id is None and not self.client.modern:
            self.res.observations.append({"note": "no Mcp-Session-Id issued (stateless server)"})
        return True

    def _login_needed(self) -> None:
        self.res.transport = "streamable-http (auth required)"
        self.res.incomplete = "the server asks for a login, so its tools were not checked"
        obs = self.client.observations[-1]
        self.challenge = (obs.status, obs.headers.get("www-authenticate") or "")
        if self.challenge[1]:
            self.res.observations.append({"www_authenticate": self.challenge[1]})

    def _list_all(self, method: str, key: str) -> list[Any]:
        """Every page of a list: a server may send a long one in parts, each naming the next."""
        items: list[Any] = []
        seen: set[str] = set()
        cursor: str | None = None
        while True:
            r = as_dict(self.client.request(method, {"cursor": cursor} if cursor else None))
            items += r[key] if isinstance(r.get(key), list) else []
            cursor = r.get("nextCursor")
            if not cursor or not isinstance(cursor, str) or cursor in seen:
                return items
            if len(seen) >= MAX_PAGES:
                self.res.observations.append({"note": f"{method}: stopped after {MAX_PAGES + 1} pages"})
                return items
            seen.add(cursor)

    def check_tools(self) -> None:
        caps = self.res.capabilities
        failed: McpError | TransportError | None = None
        tools: list[dict[str, Any]] = []
        try:
            tools = [as_dict(t) for t in self._list_all("tools/list", "tools")]
        except TransportError as e:
            if "auth required" in str(e):       # it greets everybody and asks for the login here
                return self._login_needed()
            failed = e
        except McpError as e:
            failed = e
        for name in ("tools_list_schema", "description_behaviour", "docs_naming", "capability_consistency"):
            self._check(name)
        if isinstance(failed, McpError):
            e = failed
            if e.code == -32601 and "tools" not in caps:
                self.res.observations.append({"note": "server declares no tools capability; tools/list unsupported"})
                return
            self._add("TL-01", Severity.HIGH, "tools/list failed", f"code={e.code} {short(e.message, 100)}", "tools_list_schema")
            return
        if failed:
            self._add("TL-01", Severity.HIGH, "tools/list failed", short(failed, 120), "tools_list_schema")
            return
        obs = self.client.observations[-1]
        if obs.latency_ms > SLOW_MS:
            self._add("PERF-02", Severity.LOW, "Slow tools/list", f"{obs.latency_ms:.0f} ms", "rate_limits_timeouts")
        self.res.tools = tools
        if "tools" not in caps:
            self._add("CAP-01", Severity.LOW, "tools/list works but capabilities.tools is not declared", f"{len(tools)} tools returned", "capability_consistency",
                      "Clients that honour capabilities will never list these tools.")
        if not tools:
            self._add("TL-02", Severity.MEDIUM, "Server exposes zero tools", "tools=[]", "tools_list_schema")
            return
        names: dict[str, int] = {}
        for i, t in enumerate(tools):
            name = t.get("name")
            if not name or not isinstance(name, str):
                self._add(f"TL-07.{i}", Severity.HIGH, "Tool without a name", f"index={i}", "docs_naming")
                continue
            names[name] = names.get(name, 0) + 1
            if not TOOL_NAME_RE.match(name):
                self._add(f"TL-07.{name}", Severity.LOW, "Tool name uses characters many clients reject", f"name={name!r}", "docs_naming",
                          "Use [A-Za-z0-9_.-], ≤128 chars; several client SDKs validate this.")
            desc = t.get("description")
            if not desc or not str(desc).strip():
                self._add(f"TL-05.{name}", Severity.MEDIUM, "Tool has no description", f"tool={name}", "description_behaviour",
                          "Agents choose tools by description; an empty one is unusable or gets guessed.")
            elif len(str(desc).strip()) < 15:
                self._add(f"TL-05b.{name}", Severity.LOW, "Tool description is too short to be actionable", f"tool={name} desc={short(desc, 40)!r}", "description_behaviour")
            schema = t.get("inputSchema")
            if schema is None:
                self._add(f"TL-03.{name}", Severity.HIGH, "Tool has no inputSchema", f"tool={name}", "tools_list_schema",
                          "inputSchema is required by the MCP spec; clients cannot construct arguments.")
            else:
                self._validate_schema(name, schema, "inputSchema")
                if isinstance(schema, dict) and schema.get("type") not in (None, "object"):
                    self._add(f"TL-04.{name}", Severity.MEDIUM, "inputSchema type is not 'object'", f"tool={name} type={schema.get('type')!r}", "tools_list_schema",
                              "MCP tool arguments are always a JSON object.")
                if isinstance(schema, dict) and isinstance(schema.get("properties"), dict):
                    for pname, pdef in schema["properties"].items():
                        if isinstance(pdef, dict) and not pdef.get("description") and pdef.get("type") not in ("boolean",):
                            self._add(f"TL-08.{name}.{pname}", Severity.INFO, "Parameter without a description", f"tool={name} param={pname}", "description_behaviour")
                    unknown = [r for r in names_in(schema.get("required")) if r not in schema["properties"]]
                    if unknown:
                        self._add(f"TL-09.{name}", Severity.MEDIUM, "required lists parameters not in properties", f"tool={name} missing={unknown}", "tools_list_schema")
            if (out := t.get("outputSchema")) is not None:
                self._validate_schema(name, out, "outputSchema")
            ann = annotations_of(t)
            if ann.get("destructiveHint") and ann.get("readOnlyHint"):
                self._add(f"TL-10.{name}", Severity.LOW, "Contradictory annotations (readOnlyHint and destructiveHint)", f"tool={name}", "description_behaviour")
        dups = [n for n, c in names.items() if c > 1]
        if dups:
            self._add("TL-06", Severity.HIGH, "Duplicate tool names", f"{dups}", "docs_naming", "Clients key tools by name; duplicates are undefined behaviour.")
        mutating = [t.get("name") for t in tools if _changes_things(t)]
        unannotated = [t.get("name") for t in tools if not t.get("annotations")]
        self._directory_readiness([t for t in tools if isinstance(t.get("name"), str) and t["name"]])
        self.res.observations.append({"tools": len(tools), "mutating_annotated": len(mutating), "unannotated": len(unannotated)})

    def _directory_readiness(self, tools: list[dict[str, Any]]) -> None:
        """Labels that connector directories and agent apps read. Optional in the MCP spec, so always INFO:
        they never fail a scan and never carry a price."""
        def gap(fid: str, title: str, names: list[str], detail: str) -> None:
            if names:
                shown = ", ".join(n[:40] for n in names[:3]) + (" and more" if len(names) > 3 else "")
                self._add(fid, Severity.INFO, title, f"{len(names)} of {len(tools)} tools: {shown}", "directory_readiness", detail)

        self._check("directory_readiness")
        ann = {t["name"]: annotations_of(t) for t in tools}
        gap("DIR-01", "Tools without a display title", [t["name"] for t in tools if not (t.get("title") or ann[t["name"]].get("title"))],
            "Agent apps show the title when they ask a person to approve a call, and Anthropic's published review criteria for its connector directory ask for one on every tool.")
        gap("DIR-02", "Tools not marked read-only or destructive", [t["name"] for t in tools if not {"readOnlyHint", "destructiveHint"} & set(ann[t["name"]])],
            "Agent apps use these labels to decide when to ask a person first, and Anthropic's published review criteria for its connector directory ask for them on every tool.")
        gap("DIR-03", "Tool names longer than 64 characters", [t["name"] for t in tools if len(t["name"]) > 64],
            "Some agent apps reject longer names, and Anthropic's published review criteria for its connector directory set 64 characters as the limit.")

    def _validate_schema(self, tool: str, schema: Any, which: str) -> None:
        if not isinstance(schema, dict):
            self._add(f"TL-03.{tool}.{which}", Severity.HIGH, f"{which} is not a JSON object", f"tool={tool} type={type(schema).__name__}", "tools_list_schema")
            return
        cls = validators.validator_for(schema, default=jsonschema.Draft202012Validator)
        try:
            cls.check_schema(schema)
        except jsonschema.SchemaError as e:
            self._add(f"TL-03.{tool}.{which}", Severity.HIGH, f"{which} is not a valid JSON Schema", f"tool={tool}: {short(e.message, 100)}", "tools_list_schema",
                      "Strict clients (and most typed SDK generators) reject the tool outright.")

    def check_resources_prompts(self) -> None:
        self._check("resources_prompts_list")
        self._check("capability_consistency")
        self._check("error_hygiene_passive")
        caps = self.res.capabilities
        for method, cap, attr in (("resources/list", "resources", "resources_count"), ("prompts/list", "prompts", "prompts_count")):
            try:
                items = self._list_all(method, cap)
                setattr(self.res, attr, len(items))
                if cap not in caps and items:
                    self._add(f"CAP-02.{cap}", Severity.LOW, f"{method} returns items but capabilities.{cap} is not declared", f"{len(items)} {cap}", "capability_consistency")
            except McpError as e:
                if cap in caps and e.code != -32601:
                    self._add(f"RP-01.{cap}", Severity.MEDIUM, f"{method} declared but fails", f"code={e.code} {short(e.message, 80)}", "capability_consistency")
                elif cap in caps and e.code == -32601:
                    self._add(f"CAP-03.{cap}", Severity.MEDIUM, f"capabilities.{cap} declared but {method} is not implemented", "-32601 Method not found", "capability_consistency")
                self._error_hygiene(e)
            except TransportError:
                pass

    def _error_hygiene(self, e: McpError) -> None:
        self._check("error_hygiene_passive")
        blob = f"{e.message} {e.data!r}"
        for name, excerpt in find_internal_leaks(blob):
            self._add(f"ERR-01.{name}", Severity.MEDIUM, "Error response leaks internal detail", f"{name}: {excerpt}", "error_hygiene",
                      "Stack traces and filesystem paths in errors aid attackers and confuse agents.")

    def check_docs_and_auth_metadata(self) -> None:
        self._check("docs_naming")
        robots = self.client.http_get("/robots.txt")
        if robots is not None and robots.status_code == 200 and "Disallow: /" in robots.text.replace("\r", ""):
            self.res.observations.append({"robots": "Disallow present — no further doc fetches"})
            self._check_login(None)
            return
        llms = self.client.http_get("/llms.txt")
        if llms is None or llms.status_code >= 400:
            self._add("DOC-01", Severity.INFO, "No /llms.txt on the origin", f"status={getattr(llms, 'status_code', 'n/a')}", "docs_naming",
                      "Optional, but the cheapest way to tell agents what this server is for and how to authenticate.")
        prm = self.client.http_get(LOGIN_METADATA)
        found = _login_details(prm)
        elsewhere = bool(self.challenge and "resource_metadata" in self.challenge[1])       # then clients do not ask the standard address
        if self.challenge and not elsewhere and not found and (path := urlsplit(self.url).path.rstrip("/")):
            other = _login_details(self.client.http_get(LOGIN_METADATA + path))
            found = True if other else None if None in (found, other) else False
        if self.challenge is None or found is not None:
            self._check("auth_discovery")
        self._check_login(found)
        answer = prm if prm is not None and prm.status_code == 200 else None
        meta = _json(answer)
        if answer is not None and meta is not None:
            if not found and not elsewhere:
                self._add("AUTH-03", Severity.LOW, "Protected-resource metadata lacks authorization_servers", short(list(as_dict(meta)), 100), "auth")
            self.res.observations.append({"oauth_protected_resource": True})
        elif answer is not None and self.challenge:
            if not found and not elsewhere:
                self._add("AUTH-04", Severity.LOW, "/.well-known/oauth-protected-resource is not JSON", answer.headers.get("content-type", ""), "auth")
        elif self.res.transport == "streamable-http" and self.res.tools and not self.credentials:
            # Reachable without auth AND exposes tools: state it plainly, severity depends on annotations.
            mutating = [t for t in self.res.tools if _changes_things(t)]
            sev = Severity.MEDIUM if mutating else Severity.INFO
            self._add("AUTH-05", sev, "Server is reachable without authentication", f"{len(self.res.tools)} tools listed anonymously; {len(mutating)} annotated as mutating", "auth",
                      "Fine for a public read-only server; not fine if any tool changes state or costs money.")

    def _check_login(self, found: bool | None) -> None:
        """Can a client find out how to log in? Since MCP 2025-11-25 one of two places is enough: the header, or the
        standard address. `found` is about the address; None means that we could not see, and then we claim nothing."""
        if self.challenge is None:
            return
        status, www = self.challenge
        if not www and found is False:
            self._add("AUTH-01", Severity.MEDIUM, "401/403 without a WWW-Authenticate challenge", f"HTTP {status}, no WWW-Authenticate header", "auth",
                      "MCP clients cannot discover how to authenticate: the header is missing, and the standard metadata address does not say it either.")
        elif not www and status == 401:
            self._add("AUTH-01", Severity.LOW, "401/403 without a WWW-Authenticate challenge", f"HTTP {status}, no WWW-Authenticate header", "auth",
                      "HTTP requires this header on every 401. Clients that try MCP's standard metadata address may still find the login.")
        elif www and "resource_metadata" not in www and found is False:
            self._add("AUTH-02", Severity.LOW, "WWW-Authenticate lacks resource_metadata", short(www, 120), "auth",
                      "MCP clients look for the login in this header or at /.well-known/oauth-protected-resource, and neither has it.")
        if not www or "resource_metadata" in www:       # judged without the standard address
            self._check("auth_discovery")

    def check_secrets_in_responses(self) -> None:
        self._check("secrets_in_responses")
        seen: set[str] = set()
        for body in self.client.received_bodies:
            for name, excerpt in find_secrets(body):
                if name in seen:
                    continue
                seen.add(name)
                self._add(f"SEC-01.{name}", Severity.HIGH, "Credential-shaped string in a server response", f"{name}: {excerpt}", "secrets_in_responses",
                          "Tool descriptions, instructions or resource lists should never carry keys or tokens.")

    def check_rate_limit_headers(self) -> None:
        self._check("rate_limits_timeouts")
        hdrs = {}
        for o in self.client.observations:
            for k in ("ratelimit-limit", "x-ratelimit-limit", "retry-after"):
                if k in o.headers:
                    hdrs[k] = o.headers[k]
        if hdrs:
            self.res.observations.append({"rate_limit_headers": hdrs})
        else:
            self._add("RATE-01", Severity.INFO, "No rate-limit headers observed", "no RateLimit-*/X-RateLimit-*/Retry-After on any response", "rate_limits_timeouts",
                      "Agents retry aggressively; advertising limits prevents accidental floods.")
        if any(o.status == 429 for o in self.client.observations):
            self._add("RATE-02", Severity.LOW, "Received 429 during a 1 req/s discovery scan", "429 Too Many Requests", "rate_limits_timeouts")

    # ---------- run ----------

    def _run_checks(self) -> None:
        self.check_tls()
        inside = self.check_handshake()
        if inside:
            self.check_tools()
            inside = not self.res.incomplete
        if inside:
            self.check_resources_prompts()
            self.check_deep()
        else:
            self.res.not_tested.append("Tools, resources and prompts, and whether the declared capabilities are real (we did not get that far)")
        self.check_docs_and_auth_metadata()
        self.check_secrets_in_responses()
        self.check_rate_limit_headers()

    def run(self) -> ScanResult:
        try:
            self._run_checks()
        finally:
            self.client.close()
        self._price_findings()
        self.res.findings = sort_findings(self.res.findings)
        self.res.observations.extend(
            {"kind": o.kind, "method": o.method, "status": o.status, "latency_ms": round(o.latency_ms, 1), "content_type": o.content_type, "bytes": o.body_bytes, "error": o.error}
            for o in self.client.observations
        )
        self.res.audit_summary = self.audit.summary()
        self.res.audit_digest = self.res.audit_summary["digest"]
        self.res.finished_at = datetime.now(UTC).isoformat()
        return self.res
