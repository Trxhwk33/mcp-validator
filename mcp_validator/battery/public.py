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
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any
from urllib.parse import urlsplit

import jsonschema
from jsonschema import validators

from ..guard import AuditLog, Guard, Mode
from ..patterns import find_internal_leaks, find_secrets
from ..pricebook import remediation_offer_for
from ..transport import McpError, McpHttpClient, TransportError
from .findings import Finding, Severity, sort_findings

TOOL_NAME_RE = re.compile(r"^[A-Za-z0-9_.-]{1,128}$")
SUPPORTED_PROTOCOL_VERSIONS = ("2025-06-18", "2025-03-26", "2024-11-05")
SLOW_MS = 5000.0
CERT_EXPIRY_WARN_DAYS = 14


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

    @property
    def result(self) -> str:
        return "FINDINGS" if any(f.severity is not Severity.INFO for f in self.findings) else "CLEAN_PASS"

    def to_dict(self) -> dict[str, Any]:
        return {
            "target": self.target,
            "started_at": self.started_at,
            "finished_at": self.finished_at,
            "result": self.result,
            "transport": self.transport,
            "server_info": self.server_info,
            "protocol_version": self.protocol_version,
            "capabilities": self.capabilities,
            "tools": [{k: t.get(k) for k in ("name", "description")} for t in self.tools],
            "resources_count": self.resources_count,
            "prompts_count": self.prompts_count,
            "checks_performed": self.checks_performed,
            "findings": [f.to_dict() for f in sort_findings(self.findings)],
            "observations": self.observations,
            "tls": self.tls,
            "audit_digest": self.audit_digest,
            "audit_summary": self.audit_summary,
        }


class PublicBattery:
    def __init__(self, url: str, *, audit_path, quote_base: str = "https://trxhwk33.github.io/quote/", timeout_s: float = 20.0, min_interval_s: float = 1.0, verify_tls: bool = True):
        self.url = url
        self.quote_base = quote_base
        self.audit = AuditLog(audit_path)
        self.guard = Guard(Mode.PUBLIC, audit=self.audit, target=url)
        self.client = McpHttpClient(url, self.guard, timeout_s=timeout_s, verify_tls=verify_tls)
        self.client.rate.min_interval = min_interval_s
        self.res = ScanResult(target=url, started_at=datetime.now(timezone.utc).isoformat())

    # ---------- helpers ----------

    def _add(self, id: str, sev: Severity, title: str, evidence: str, check: str, detail: str = "", repro: str = "", **data: Any) -> None:
        f = Finding(id=id, severity=sev, title=title, evidence=evidence, check=check, detail=detail, reproduction=repro, data=data)
        self.res.findings.append(f)

    def _price_findings(self) -> None:
        n = sum(1 for f in self.res.findings if f.severity is not Severity.INFO)
        for f in self.res.findings:
            offer = remediation_offer_for(f.severity.value, n)
            if offer:
                f.remediation_sku = offer.sku
                f.remediation_price_usd = offer.price_usd
                f.quote_link = f"{self.quote_base}?target={urlsplit(self.url).netloc}&finding={f.id}&sku={offer.sku}"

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
        ctx = ssl.create_default_context()
        try:
            with socket.create_connection((host, port), timeout=10) as sock, ctx.wrap_socket(sock, server_hostname=host) as s:
                cert = s.getpeercert()
                self.res.tls = {"protocol": s.version(), "cipher": s.cipher()[0] if s.cipher() else None,
                                "issuer": dict(x[0] for x in cert.get("issuer", ())).get("organizationName"),
                                "not_after": cert.get("notAfter")}
                na = cert.get("notAfter")
                if na:
                    exp = datetime.strptime(na, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
                    days = (exp - datetime.now(timezone.utc)).days
                    self.res.tls["days_to_expiry"] = days
                    if days < 0:
                        self._add("TLS-01", Severity.HIGH, "TLS certificate is expired", f"notAfter={na}", "tls_metadata")
                    elif days < CERT_EXPIRY_WARN_DAYS:
                        self._add("TLS-03", Severity.MEDIUM, "TLS certificate expires soon", f"{days} days (notAfter={na})", "tls_metadata")
                if s.version() in ("TLSv1", "TLSv1.1"):
                    self._add("TLS-04", Severity.MEDIUM, "Legacy TLS version negotiated", f"version={s.version()}", "tls_metadata")
        except ssl.SSLCertVerificationError as e:
            self._add("TLS-01", Severity.HIGH, "TLS certificate failed verification", str(e.verify_message if hasattr(e, 'verify_message') else e)[:120], "tls_metadata")
        except (OSError, ssl.SSLError) as e:
            self._add("TLS-05", Severity.LOW, "TLS handshake could not be completed for inspection", type(e).__name__, "tls_metadata")

    def check_handshake(self) -> bool:
        self._check("handshake_version")
        t0 = time.perf_counter()
        try:
            init = self.client.initialize()
        except TransportError as e:
            msg = str(e)
            if "auth required" in msg:
                self.res.transport = "streamable-http (auth required)"
                self._check("auth_discovery")
                obs = self.client.observations[-1]
                www = obs.headers.get("www-authenticate")
                if not www:
                    self._add("AUTH-01", Severity.MEDIUM, "401/403 without a WWW-Authenticate challenge",
                              f"HTTP {obs.status}, no WWW-Authenticate header", "auth",
                              "MCP clients cannot discover how to authenticate (RFC 9728 / MCP authorization spec 2025-06-18).")
                else:
                    self.res.observations.append({"www_authenticate": www})
                    if "resource_metadata" not in www:
                        self._add("AUTH-02", Severity.LOW, "WWW-Authenticate lacks resource_metadata", www[:120], "auth",
                                  "Per the MCP authorization spec, the challenge should point clients to the protected-resource metadata URL.")
                return False
            self.res.transport = "unreachable"
            self._add("TR-01", Severity.HIGH, "MCP endpoint did not answer initialize", msg[:160], "transport",
                      "Either the URL is not an MCP Streamable-HTTP endpoint, the server uses the legacy SSE transport, or it is down.",
                      f'curl -s -X POST {self.url} -H "Content-Type: application/json" -H "Accept: application/json, text/event-stream" -d \'{{"jsonrpc":"2.0","id":1,"method":"initialize","params":{{"protocolVersion":"2025-06-18","capabilities":{{}},"clientInfo":{{"name":"curl","version":"0"}}}}}}\'')
            return False
        except McpError as e:
            self.res.transport = "streamable-http"
            self._add("HS-01", Severity.HIGH, "initialize returned a JSON-RPC error", f"code={e.code} message={e.message[:100]}", "handshake_version")
            return False
        latency = (time.perf_counter() - t0) * 1000
        self.res.transport = "streamable-http"
        self.res.server_info = self.client.server_info
        self.res.protocol_version = self.client.protocol_version
        self.res.capabilities = self.client.server_capabilities
        if not self.client.protocol_version:
            self._add("HS-02", Severity.MEDIUM, "initialize result has no protocolVersion", "field missing", "handshake_version")
        elif self.client.protocol_version not in SUPPORTED_PROTOCOL_VERSIONS:
            self._add("HS-03", Severity.LOW, "Unrecognised protocolVersion", str(self.client.protocol_version), "handshake_version",
                      f"Known versions: {', '.join(SUPPORTED_PROTOCOL_VERSIONS)}")
        si = self.client.server_info
        if not si.get("name") or not si.get("version"):
            self._add("HS-04", Severity.LOW, "serverInfo missing name or version", f"serverInfo={si!r}"[:120], "handshake_version",
                      "Clients and registries use serverInfo to identify and pin the server.")
        if latency > SLOW_MS:
            self._add("PERF-01", Severity.LOW, "Slow initialize", f"{latency:.0f} ms", "rate_limits_timeouts")
        if self.client.session_id is None:
            self.res.observations.append({"note": "no Mcp-Session-Id issued (stateless server)"})
        return True

    def check_tools(self) -> None:
        self._check("tools_list_schema")
        self._check("description_behaviour")
        self._check("docs_naming")
        self._check("capability_consistency")
        caps = self.res.capabilities
        try:
            result = self.client.request("tools/list") or {}
        except McpError as e:
            if e.code == -32601 and "tools" not in caps:
                self.res.observations.append({"note": "server declares no tools capability; tools/list unsupported"})
                return
            self._add("TL-01", Severity.HIGH, "tools/list failed", f"code={e.code} {e.message[:100]}", "tools_list_schema")
            return
        except TransportError as e:
            self._add("TL-01", Severity.HIGH, "tools/list failed", str(e)[:120], "tools_list_schema")
            return
        obs = self.client.observations[-1]
        if obs.latency_ms > SLOW_MS:
            self._add("PERF-02", Severity.LOW, "Slow tools/list", f"{obs.latency_ms:.0f} ms", "rate_limits_timeouts")
        tools = result.get("tools") or []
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
            label = name or f"<tool #{i}>"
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
                self._add(f"TL-05b.{name}", Severity.LOW, "Tool description is too short to be actionable", f"tool={name} desc={str(desc)[:40]!r}", "description_behaviour")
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
                    req = schema.get("required") or []
                    unknown = [r for r in req if r not in schema["properties"]]
                    if unknown:
                        self._add(f"TL-09.{name}", Severity.MEDIUM, "required lists parameters not in properties", f"tool={name} missing={unknown}", "tools_list_schema")
            if (out := t.get("outputSchema")) is not None:
                self._validate_schema(name, out, "outputSchema")
            ann = t.get("annotations") or {}
            if ann.get("destructiveHint") and ann.get("readOnlyHint"):
                self._add(f"TL-10.{name}", Severity.LOW, "Contradictory annotations (readOnlyHint and destructiveHint)", f"tool={name}", "description_behaviour")
        dups = [n for n, c in names.items() if c > 1]
        if dups:
            self._add("TL-06", Severity.HIGH, "Duplicate tool names", f"{dups}", "docs_naming", "Clients key tools by name; duplicates are undefined behaviour.")
        mutating = [t.get("name") for t in tools if (t.get("annotations") or {}).get("readOnlyHint") is False or (t.get("annotations") or {}).get("destructiveHint")]
        unannotated = [t.get("name") for t in tools if not t.get("annotations")]
        if unannotated:
            self._add("TL-11", Severity.INFO, "Tools without annotations (readOnlyHint/destructiveHint)", f"{len(unannotated)}/{len(tools)} tools", "description_behaviour",
                      "Annotations let agent hosts ask for confirmation before destructive calls.")
        self.res.observations.append({"tools": len(tools), "mutating_annotated": len(mutating), "unannotated": len(unannotated)})

    def _validate_schema(self, tool: str, schema: Any, which: str) -> None:
        if not isinstance(schema, dict):
            self._add(f"TL-03.{tool}.{which}", Severity.HIGH, f"{which} is not a JSON object", f"tool={tool} type={type(schema).__name__}", "tools_list_schema")
            return
        cls = validators.validator_for(schema, default=jsonschema.Draft202012Validator)
        try:
            cls.check_schema(schema)
        except jsonschema.SchemaError as e:
            self._add(f"TL-03.{tool}.{which}", Severity.HIGH, f"{which} is not a valid JSON Schema", f"tool={tool}: {e.message[:100]}", "tools_list_schema",
                      "Strict clients (and most typed SDK generators) reject the tool outright.")

    def check_resources_prompts(self) -> None:
        self._check("resources_prompts_list")
        self._check("capability_consistency")
        self._check("error_hygiene_passive")
        caps = self.res.capabilities
        for method, cap, attr in (("resources/list", "resources", "resources_count"), ("prompts/list", "prompts", "prompts_count")):
            try:
                r = self.client.request(method) or {}
                items = r.get(cap) or []
                setattr(self.res, attr, len(items))
                if cap not in caps and items:
                    self._add(f"CAP-02.{cap}", Severity.LOW, f"{method} returns items but capabilities.{cap} is not declared", f"{len(items)} {cap}", "capability_consistency")
            except McpError as e:
                if cap in caps and e.code != -32601:
                    self._add(f"RP-01.{cap}", Severity.MEDIUM, f"{method} declared but fails", f"code={e.code} {e.message[:80]}", "capability_consistency")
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
            return
        llms = self.client.http_get("/llms.txt")
        if llms is None or llms.status_code >= 400:
            self._add("DOC-01", Severity.INFO, "No /llms.txt on the origin", f"status={getattr(llms, 'status_code', 'n/a')}", "docs_naming",
                      "Optional, but the cheapest way to tell agents what this server is for and how to authenticate.")
        prm = self.client.http_get("/.well-known/oauth-protected-resource")
        self._check("auth_discovery")
        if prm is not None and prm.status_code == 200:
            try:
                meta = prm.json()
                if "authorization_servers" not in meta:
                    self._add("AUTH-03", Severity.LOW, "Protected-resource metadata lacks authorization_servers", str(list(meta))[:100], "auth")
                self.res.observations.append({"oauth_protected_resource": True})
            except ValueError:
                self._add("AUTH-04", Severity.LOW, "/.well-known/oauth-protected-resource is not JSON", prm.headers.get("content-type", ""), "auth")
        elif self.res.transport == "streamable-http" and self.res.tools:
            # Reachable without auth AND exposes tools: state it plainly, severity depends on annotations.
            mutating = [t for t in self.res.tools if (t.get("annotations") or {}).get("readOnlyHint") is False or (t.get("annotations") or {}).get("destructiveHint")]
            sev = Severity.MEDIUM if mutating else Severity.INFO
            self._add("AUTH-05", sev, "Server is reachable without authentication", f"{len(self.res.tools)} tools listed anonymously; {len(mutating)} annotated as mutating", "auth",
                      "Fine for a public read-only server; not fine if any tool changes state or costs money.")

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

    def run(self) -> ScanResult:
        try:
            self.check_tls()
            if self.check_handshake():
                self.check_tools()
                self.check_resources_prompts()
            self.check_docs_and_auth_metadata()
            self.check_secrets_in_responses()
            self.check_rate_limit_headers()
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
        self.res.finished_at = datetime.now(timezone.utc).isoformat()
        return self.res
