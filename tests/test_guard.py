"""the PUBLIC vs AUTHORIZED split is enforced in code — tests first."""
from __future__ import annotations

import hashlib
import json
from datetime import datetime, timedelta, timezone

import pytest

from mcp_validator.guard import (
    AUTHORIZED_ONLY_METHODS,
    PUBLIC_ALLOWLIST,
    AuditLog,
    Guard,
    Mode,
    MutatingCallRefused,
)
from mcp_validator.scope import Scope, ScopeInvalid, generate_keypair, sign_scope, verify_scope


def _scope(**over) -> dict:
    now = datetime.now(timezone.utc)
    base = {
        "engagement_id": "ENG-0001",
        "scope_version": 1,
        "targets": ["https://mcp.example.test/mcp"],
        "window_start": (now - timedelta(hours=1)).isoformat(),
        "window_end": (now + timedelta(hours=1)).isoformat(),
        "permitted_methods": ["tools/call", "resources/read"],
        "permitted_tools": ["echo"],
        "prohibited": ["real payments", "high-rate"],
        "stop_contact": "owner@example.test",
    }
    base.update(over)
    return base


@pytest.fixture
def keys(tmp_path):
    priv, pub = generate_keypair()
    (tmp_path / "k.key").write_bytes(priv)
    (tmp_path / "k.pub").write_bytes(pub)
    return tmp_path / "k.key", tmp_path / "k.pub"


# ---------- PUBLIC mode ----------

def test_public_allowlist_is_read_only_and_closed():
    assert "tools/call" not in PUBLIC_ALLOWLIST
    assert "resources/read" not in PUBLIC_ALLOWLIST
    assert "prompts/get" not in PUBLIC_ALLOWLIST
    assert {"initialize", "server/discover", "ping", "tools/list", "resources/list", "prompts/list"} <= PUBLIC_ALLOWLIST
    assert PUBLIC_ALLOWLIST.isdisjoint(AUTHORIZED_ONLY_METHODS)


@pytest.mark.parametrize("method", ["tools/call", "resources/read", "prompts/get", "completion/complete", "anything/else"])
def test_public_mode_refuses_every_non_allowlisted_method(tmp_path, method):
    g = Guard(Mode.PUBLIC, audit=AuditLog(tmp_path / "audit.jsonl"), target="https://mcp.example.test/mcp")
    with pytest.raises(MutatingCallRefused) as ei:
        g.check(method, {"name": "echo"})
    assert method in str(ei.value)
    # the refusal itself is on the record
    rows = [json.loads(l) for l in (tmp_path / "audit.jsonl").read_text().splitlines()]
    assert rows[-1]["method"] == method and rows[-1]["decision"] == "REFUSED"


def test_public_mode_allows_allowlisted_and_logs(tmp_path):
    g = Guard(Mode.PUBLIC, audit=AuditLog(tmp_path / "audit.jsonl"), target="https://mcp.example.test/mcp")
    for m in ["initialize", "tools/list", "ping"]:
        g.check(m, {})
    rows = [json.loads(l) for l in (tmp_path / "audit.jsonl").read_text().splitlines()]
    assert [r["method"] for r in rows] == ["initialize", "tools/list", "ping"]
    assert all(r["decision"] == "ALLOWED" for r in rows)


def test_guard_cannot_be_talked_into_authorized_without_scope(tmp_path):
    # No prompt, flag, or kwarg flips the mode: AUTHORIZED requires a verified Scope object.
    with pytest.raises(TypeError):
        Guard(Mode.AUTHORIZED, audit=AuditLog(tmp_path / "a.jsonl"), target="https://x")  # missing scope
    with pytest.raises(ScopeInvalid):
        Guard(Mode.AUTHORIZED, audit=AuditLog(tmp_path / "a.jsonl"), target="https://x", scope=_scope())  # unsigned dict


# ---------- AUTHORIZED mode ----------

def test_authorized_mode_requires_valid_signature(tmp_path, keys):
    priv, pub = keys
    signed = sign_scope(_scope(), priv.read_bytes())
    scope = verify_scope(signed, pub.read_bytes())
    assert isinstance(scope, Scope)
    # tamper → invalid
    bad = dict(signed)
    bad["scope"] = dict(bad["scope"], permitted_methods=["tools/call", "resources/read", "prompts/get"])
    with pytest.raises(ScopeInvalid):
        verify_scope(bad, pub.read_bytes())
    # wrong key → invalid
    _, other_pub = generate_keypair()
    with pytest.raises(ScopeInvalid):
        verify_scope(signed, other_pub)


def test_authorized_mode_refuses_outside_window(tmp_path, keys):
    priv, pub = keys
    past = _scope(window_end=(datetime.now(timezone.utc) - timedelta(minutes=1)).isoformat())
    with pytest.raises(ScopeInvalid, match="window"):
        verify_scope(sign_scope(past, priv.read_bytes()), pub.read_bytes())


def test_authorized_mode_only_permits_scoped_methods_tools_and_targets(tmp_path, keys):
    priv, pub = keys
    scope = verify_scope(sign_scope(_scope(), priv.read_bytes()), pub.read_bytes())
    g = Guard(Mode.AUTHORIZED, audit=AuditLog(tmp_path / "a.jsonl"), target="https://mcp.example.test/mcp", scope=scope)
    g.check("tools/call", {"name": "echo"})                         # permitted method + tool
    with pytest.raises(MutatingCallRefused, match="tool"):
        g.check("tools/call", {"name": "delete_everything"})        # tool not in scope
    with pytest.raises(MutatingCallRefused, match="method"):
        g.check("prompts/get", {"name": "x"})                       # method not in scope
    g2 = Guard(Mode.AUTHORIZED, audit=AuditLog(tmp_path / "b.jsonl"), target="https://other.example.test/mcp", scope=scope)
    with pytest.raises(MutatingCallRefused, match="target"):
        g2.check("tools/list", {})                                  # target not in scope: even reads refuse


def test_authorized_audit_rows_carry_engagement_and_scope_version(tmp_path, keys):
    priv, pub = keys
    scope = verify_scope(sign_scope(_scope(), priv.read_bytes()), pub.read_bytes())
    g = Guard(Mode.AUTHORIZED, audit=AuditLog(tmp_path / "a.jsonl"), target="https://mcp.example.test/mcp", scope=scope)
    g.check("tools/call", {"name": "echo"})
    row = json.loads((tmp_path / "a.jsonl").read_text().splitlines()[-1])
    assert row["engagement_id"] == "ENG-0001" and row["scope_version"] == 1 and row["mode"] == "AUTHORIZED"


# ---------- audit log integrity ----------

def test_audit_log_is_hash_chained_and_digest_is_stable(tmp_path):
    p = tmp_path / "audit.jsonl"
    g = Guard(Mode.PUBLIC, audit=AuditLog(p), target="https://mcp.example.test/mcp")
    g.check("initialize", {})
    g.check("tools/list", {})
    rows = [json.loads(l) for l in p.read_text().splitlines()]
    assert rows[0]["prev"] == "0" * 64
    assert rows[1]["prev"] == rows[0]["hash"]
    # recompute chain independently
    prev = "0" * 64
    for r in rows:
        body = {k: v for k, v in r.items() if k != "hash"}
        assert body["prev"] == prev
        expect = hashlib.sha256(json.dumps(body, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
        assert r["hash"] == expect
        prev = r["hash"]
    d1 = AuditLog(p).digest()
    d2 = AuditLog(p).digest()
    assert d1 == d2 == prev


def test_audit_log_summary_proves_zero_mutating_calls(tmp_path):
    p = tmp_path / "audit.jsonl"
    g = Guard(Mode.PUBLIC, audit=AuditLog(p), target="https://mcp.example.test/mcp")
    g.check("initialize", {})
    g.check("tools/list", {})
    with pytest.raises(MutatingCallRefused):
        g.check("tools/call", {"name": "x"})
    s = AuditLog(p).summary()
    assert s["allowed"] == 2 and s["refused"] == 1
    assert s["mutating_methods_sent"] == 0
    assert set(s["methods_sent"]) == {"initialize", "tools/list"}


# ---------- tightened 2026-12-26, before the paid audit could call anything ----------

def _authorized_guard(tmp_path, keys, **over):
    priv, pub = keys
    scope = verify_scope(sign_scope(_scope(**over), priv.read_bytes()), pub.read_bytes())
    return Guard(Mode.AUTHORIZED, audit=AuditLog(tmp_path / "g.jsonl"), target="https://mcp.example.test/mcp", scope=scope)


def test_a_scope_that_names_no_tools_permits_no_tool(tmp_path, keys):
    """Until 2026-12-26 an empty list meant 'every tool', so a forgotten field gave full permission."""
    g = _authorized_guard(tmp_path, keys, permitted_tools=[])
    with pytest.raises(MutatingCallRefused, match="tool"):
        g.check("tools/call", {"name": "delete_everything"})
    with pytest.raises(MutatingCallRefused, match="tool"):
        g.check("tools/call", {})


def test_malformed_requests_are_never_sent_by_a_public_scan(tmp_path):
    g = Guard(Mode.PUBLIC, audit=AuditLog(tmp_path / "p.jsonl"), target="https://mcp.example.test/mcp")
    with pytest.raises(MutatingCallRefused):
        g.check_raw("not JSON")
    assert AuditLog(tmp_path / "p.jsonl").summary()["refused"] == 1


def test_malformed_requests_need_the_scope_to_say_so(tmp_path, keys):
    with pytest.raises(MutatingCallRefused, match="method"):
        _authorized_guard(tmp_path, keys).check_raw("not JSON")
    g = _authorized_guard(tmp_path, keys, permitted_methods=["tools/call", "raw/malformed"])
    g.check_raw("not JSON")
    row = json.loads((tmp_path / "g.jsonl").read_text().splitlines()[-1])
    assert row["method"] == "raw/malformed" and row["name"] == "not JSON" and row["decision"] == "ALLOWED"


def test_a_closed_window_stops_an_audit_that_is_already_running(tmp_path, keys, monkeypatch):
    g = _authorized_guard(tmp_path, keys)
    g.check("tools/call", {"name": "echo"})
    monkeypatch.setattr(Scope, "in_window", lambda self, now=None: False)
    for attempt in (lambda: g.check("tools/call", {"name": "echo"}), lambda: g.check("tools/list"), lambda: g.check_raw("x")):
        with pytest.raises(MutatingCallRefused, match="window"):
            attempt()
