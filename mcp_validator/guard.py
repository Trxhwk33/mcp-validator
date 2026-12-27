"""The only egress gate for JSON-RPC methods. Enforced in code, not prompts.

PUBLIC_DISCOVERY_SCAN may send read-only discovery methods and nothing else.
AUTHORIZED_BATTERY may additionally send the methods a *verified, signed* Scope permits, against the
scope's targets, within its window. There is no third mode and no override flag.

Every decision — allowed or refused — is appended to a hash-chained JSONL audit log so the
"zero mutating calls" claim is provable from the log alone.
"""
from __future__ import annotations

import hashlib
import json
from datetime import datetime, timezone
from enum import Enum
from pathlib import Path
from typing import Any, Mapping

from .scope import Scope, ScopeInvalid

# Read-only discovery methods. Closed set; adding to it is a reviewed code change.
PUBLIC_ALLOWLIST: frozenset[str] = frozenset(
    {
        "initialize",
        "notifications/initialized",
        "server/discover",          # MCP 2026-07-28: asks which versions the server speaks, instead of the handshake
        "ping",
        "tools/list",
        "resources/list",
        "resources/templates/list",
        "prompts/list",
    }
)

# Methods that can execute, read, or mutate on the server. Only under a verified scope, and only the
# ones the scope names.
AUTHORIZED_ONLY_METHODS: frozenset[str] = frozenset(
    {
        "tools/call",
        "resources/read",
        "resources/subscribe",
        "resources/unsubscribe",
        "prompts/get",
        "completion/complete",
        "logging/setLevel",
    }
)


RAW_METHOD = "raw/malformed"   # stands in for a request that is broken on purpose


class Mode(str, Enum):
    PUBLIC = "PUBLIC"
    AUTHORIZED = "AUTHORIZED"


class MutatingCallRefused(PermissionError):
    """Raised before any bytes leave the process."""


class AuditLog:
    """Append-only, hash-chained JSONL. Each row's `hash` covers the row (incl. `prev`)."""

    GENESIS = "0" * 64

    def __init__(self, path: Path | str):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._prev = self._tail_hash()

    def _tail_hash(self) -> str:
        if not self.path.exists() or self.path.stat().st_size == 0:
            return self.GENESIS
        last = self.path.read_text(encoding="utf-8").rstrip("\n").splitlines()[-1]
        return json.loads(last)["hash"]

    @staticmethod
    def _hash(body: Mapping[str, Any]) -> str:
        return hashlib.sha256(json.dumps(body, sort_keys=True, separators=(",", ":")).encode()).hexdigest()

    def append(self, **fields: Any) -> str:
        body = {"ts": datetime.now(timezone.utc).isoformat(), "prev": self._prev, **fields}
        h = self._hash(body)
        with self.path.open("a", encoding="utf-8") as f:
            f.write(json.dumps({**body, "hash": h}, sort_keys=True, separators=(",", ":")) + "\n")
        self._prev = h
        return h

    def rows(self) -> list[dict[str, Any]]:
        if not self.path.exists():
            return []
        return [json.loads(l) for l in self.path.read_text(encoding="utf-8").splitlines() if l.strip()]

    def verify_chain(self) -> bool:
        prev = self.GENESIS
        for r in self.rows():
            body = {k: v for k, v in r.items() if k != "hash"}
            if body.get("prev") != prev or self._hash(body) != r["hash"]:
                return False
            prev = r["hash"]
        return True

    def digest(self) -> str:
        """Hash of the last row == hash of the whole chain. Stable across re-reads."""
        rows = self.rows()
        return rows[-1]["hash"] if rows else self.GENESIS

    def summary(self) -> dict[str, Any]:
        rows = self.rows()
        sent = [r["method"] for r in rows if r.get("decision") == "ALLOWED"]
        return {
            "rows": len(rows),
            "allowed": sum(1 for r in rows if r.get("decision") == "ALLOWED"),
            "refused": sum(1 for r in rows if r.get("decision") == "REFUSED"),
            "methods_sent": sorted(set(sent)),
            "mutating_methods_sent": sum(1 for m in sent if m in AUTHORIZED_ONLY_METHODS),
            "chain_valid": self.verify_chain(),
            "digest": self.digest(),
        }


class Guard:
    """Construct once per target. `check()` must be called by the transport before every request."""

    def __init__(self, mode: Mode, *, audit: AuditLog, target: str, scope: Scope | None = None):
        self.mode = Mode(mode)
        self.audit = audit
        self.target = target
        self.scope: Scope | None = None
        if self.mode is Mode.AUTHORIZED:
            if scope is None:
                raise TypeError("AUTHORIZED mode requires a verified Scope (from mcp_validator.scope.verify_scope)")
            if not isinstance(scope, Scope):
                raise ScopeInvalid("scope must be a verified Scope object, not raw data")
            self.scope = scope
        elif scope is not None:
            raise ValueError("PUBLIC mode does not take a scope")

    def _log(self, method: str, params: Mapping[str, Any] | None, decision: str, reason: str) -> None:
        fields: dict[str, Any] = {
            "mode": self.mode.value,
            "target": self.target,
            "method": method,
            "decision": decision,
            "reason": reason,
        }
        if isinstance(params, Mapping) and "name" in params:
            fields["name"] = params["name"]
        if self.scope is not None:
            fields["engagement_id"] = self.scope.engagement_id
            fields["scope_version"] = self.scope.scope_version
        self.audit.append(**fields)

    def _scope_in_force(self, method: str, params: Mapping[str, Any] | None) -> Scope:
        """The scope, once the target and the time window have been checked for this very request."""
        scope = self.scope
        assert scope is not None
        if not scope.covers_target(self.target):
            self._log(method, params, "REFUSED", "target not in scope")
            raise MutatingCallRefused(f"target {self.target!r} is not in scope {scope.engagement_id}")
        if not scope.in_window():
            self._log(method, params, "REFUSED", "outside window")
            raise MutatingCallRefused(f"scope {scope.engagement_id} window is closed")
        return scope

    def check_raw(self, label: str) -> None:
        """Permission to send a deliberately malformed request. It has no method name to check, so the scope
        must permit RAW_METHOD explicitly. A public scan can never send one."""
        params = {"name": label}
        if self.mode is Mode.PUBLIC:
            self._log(RAW_METHOD, params, "REFUSED", "not in PUBLIC allowlist")
            raise MutatingCallRefused("PUBLIC_DISCOVERY_SCAN refuses to send malformed requests")
        scope = self._scope_in_force(RAW_METHOD, params)
        if RAW_METHOD not in scope.permitted_methods:
            self._log(RAW_METHOD, params, "REFUSED", "method not permitted by scope")
            raise MutatingCallRefused(f"method {RAW_METHOD!r} not permitted by scope {scope.engagement_id}")
        self._log(RAW_METHOD, params, "ALLOWED", "permitted by signed scope")

    def check(self, method: str, params: Mapping[str, Any] | None = None) -> None:
        """Raise MutatingCallRefused unless `method` (with `params`) is permitted right now."""
        if self.mode is Mode.PUBLIC:
            if method in PUBLIC_ALLOWLIST:
                self._log(method, params, "ALLOWED", "public allowlist")
                return
            self._log(method, params, "REFUSED", "not in PUBLIC allowlist")
            raise MutatingCallRefused(f"PUBLIC_DISCOVERY_SCAN refuses method {method!r}")

        scope = self._scope_in_force(method, params)
        if method in PUBLIC_ALLOWLIST:
            self._log(method, params, "ALLOWED", "public allowlist under scope")
            return
        if method not in scope.permitted_methods:
            self._log(method, params, "REFUSED", "method not permitted by scope")
            raise MutatingCallRefused(f"method {method!r} not permitted by scope {scope.engagement_id}")
        if method == "tools/call":
            name = (params or {}).get("name")
            if name not in scope.permitted_tools:   # an empty list permits nothing
                self._log(method, params, "REFUSED", "tool not permitted by scope")
                raise MutatingCallRefused(f"tool {name!r} not permitted by scope {scope.engagement_id}")
        self._log(method, params, "ALLOWED", "permitted by signed scope")
