"""public scan → deterministic result → findings; log proves zero mutating calls."""
from __future__ import annotations

import json
import time

import pytest

from mcp_validator.battery.public import PublicBattery
from mcp_validator.guard import AUTHORIZED_ONLY_METHODS, AuditLog, Guard, Mode, MutatingCallRefused
from mcp_validator.pricebook import OFFERS
from mcp_validator.report import render_markdown, write_artifacts
from mcp_validator.transport import McpHttpClient


def _run(fake_mcp, tmp_path, **kw):
    state, url = fake_mcp(**kw)
    b = PublicBattery(url, audit_path=tmp_path / "audit.jsonl", min_interval_s=0.0)
    return state, b.run()


def test_public_scan_completes_and_sends_only_allowlisted_methods(fake_mcp, tmp_path):
    state, res = _run(fake_mcp, tmp_path)
    assert res.transport == "streamable-http"
    assert res.server_info["name"] == "fake-mcp"
    assert len(res.tools) == 4
    # wire-level proof, independent of our own log:
    assert "tools/call" not in state.methods_received
    assert not (set(state.methods_received) & AUTHORIZED_ONLY_METHODS)
    assert state.calls_made == []
    # log-level proof:
    assert res.audit_summary["mutating_methods_sent"] == 0
    assert res.audit_summary["chain_valid"] is True
    assert res.audit_summary["refused"] == 0
    # only public metadata paths were fetched
    assert set(p for p in state.paths_received if not p.startswith("/mcp")) <= {"/robots.txt", "/llms.txt", "/.well-known/oauth-protected-resource"}


def test_findings_are_deterministic_and_priced(fake_mcp, tmp_path):
    _, res = _run(fake_mcp, tmp_path)
    ids = {f.id for f in res.findings}
    assert "TL-03.broken.inputSchema" in ids          # invalid JSON Schema → HIGH
    assert "TL-09.broken" in ids                      # required lists unknown param
    assert "TL-05.mystery" in ids                     # empty description
    assert "AUTH-05" in ids                           # anonymous + mutating tool annotated
    assert res.result == "FINDINGS"
    for f in res.findings:
        if f.severity.value != "INFO":
            assert f.remediation_price_usd and f.quote_link and f.remediation_sku in OFFERS   # 
            assert "finding=" in f.quote_link and "sku=" in f.quote_link
        else:
            assert f.remediation_price_usd is None
    # same input → same output
    _, res2 = _run(fake_mcp, tmp_path / "b")
    assert [f.id for f in res.findings] == [f.id for f in res2.findings]


def test_clean_server_is_a_clean_pass(fake_mcp, tmp_path):
    from conftest import GOOD_TOOL
    _, res = _run(fake_mcp, tmp_path, tools=[GOOD_TOOL])
    non_info = [f for f in res.findings if f.severity.value != "INFO" and f.id != "TLS-02"]  # test server is loopback http
    assert non_info == [], [f.id for f in non_info]
    assert {f.id for f in res.findings if f.severity.value != "INFO"} == {"TLS-02"}


def test_secret_in_instructions_is_flagged(fake_mcp, tmp_path):
    _, res = _run(fake_mcp, tmp_path, leak_secret=True)
    sec = [f for f in res.findings if f.id.startswith("SEC-01")]
    assert sec and sec[0].severity.value == "HIGH"
    assert "sk_live_ABCDEFGHIJKLMNOP123456" not in sec[0].evidence   # masked, never the value
    assert "sk_liv" in sec[0].evidence


def test_error_leak_and_capability_mismatch(fake_mcp, tmp_path):
    _, res = _run(fake_mcp, tmp_path, capabilities={"tools": {}, "resources": {}, "prompts": {}})
    ids = {f.id for f in res.findings}
    assert "CAP-03.prompts" in ids   # declared but -32601


def test_auth_required_server_reports_challenge_not_failure(fake_mcp, tmp_path):
    _, res = _run(fake_mcp, tmp_path, require_auth=True)
    assert res.transport.startswith("streamable-http")
    assert not any(f.id == "TR-01" for f in res.findings)
    assert not any(f.id == "AUTH-01" for f in res.findings)  # challenge present
    assert any("www_authenticate" in o for o in res.observations)


def test_sse_response_bodies_are_parsed(fake_mcp, tmp_path):
    _, res = _run(fake_mcp, tmp_path, sse=True)
    assert res.server_info["name"] == "fake-mcp" and len(res.tools) == 4


def test_transport_refuses_before_io_even_if_called_directly(fake_mcp, tmp_path):
    state, url = fake_mcp()
    c = McpHttpClient(url, Guard(Mode.PUBLIC, audit=AuditLog(tmp_path / "a.jsonl"), target=url))
    c.initialize()
    with pytest.raises(MutatingCallRefused):
        c.request("tools/call", {"name": "echo", "arguments": {"text": "hi"}})
    with pytest.raises(MutatingCallRefused):
        c.http_get("/admin")
    assert "tools/call" not in state.methods_received and "/admin" not in state.paths_received
    c.close()


def test_report_and_manifest_artifacts(fake_mcp, tmp_path):
    _, res = _run(fake_mcp, tmp_path)
    md = render_markdown(res)
    assert "| TL-03.broken.inputSchema | HIGH |" in md
    assert "request quote" in md and "$500" in md or "$1,250" in md
    assert "never implies a permanent security guarantee" in md
    arts = write_artifacts(res, tmp_path / "out", job_id="job-1", report_id="rpt-1")
    m = json.loads(arts["manifest.json"].read_text())
    for k in ("report_id", "job_id", "timestamp", "target", "tests_performed", "software_version", "git_commit", "reproduction_commands", "evidence_hashes", "audit_log_digest", "re_tests", "corrections"):
        assert k in m
    assert m["disclosure_state"] == "PRIVATE"
    assert set(m["evidence_hashes"]) == {"report.md", "scan.json"}
    assert m["audit_summary"]["mutating_methods_sent"] == 0


# ---------- readiness for app directories (audit 2026-12-26) ----------

def _tool(name="echo", **over):
    from conftest import GOOD_TOOL
    return {**GOOD_TOOL, "name": name, **over}


def test_missing_titles_and_labels_are_reported_as_information(fake_mcp, tmp_path):
    _, res = _run(fake_mcp, tmp_path, tools=[_tool("a"), _tool("b", title="B", annotations={}), _tool("c", annotations={"title": "C", "readOnlyHint": True})])
    f = {x.id: x for x in res.findings}
    assert f["DIR-01"].evidence.startswith("1 of 3 tools") and "a" in f["DIR-01"].evidence     # b has title, c has annotations.title
    assert f["DIR-02"].evidence.startswith("1 of 3 tools") and "b" in f["DIR-02"].evidence
    assert f["DIR-01"].severity.value == "INFO" and f["DIR-01"].remediation_price_usd is None
    assert "TL-11" not in f                                                                    # superseded by DIR-02


def test_a_directory_ready_server_has_no_readiness_gaps(fake_mcp, tmp_path):
    _, res = _run(fake_mcp, tmp_path, tools=[_tool(title="Echo")])
    assert not [f.id for f in res.findings if f.id.startswith("DIR-")]


def test_long_tool_names_are_a_readiness_gap(fake_mcp, tmp_path):
    _, res = _run(fake_mcp, tmp_path, tools=[_tool("x" * 65, title="X")])
    assert "DIR-03" in {f.id for f in res.findings}


def test_saved_scan_keeps_what_is_needed_to_recheck_a_claim(fake_mcp, tmp_path):
    _, res = _run(fake_mcp, tmp_path, tools=[_tool(title="Echo")])
    t = res.to_dict()["tools"][0]
    assert t["title"] == "Echo" and t["annotations"] == {"readOnlyHint": True}


@pytest.mark.parametrize("text,limit,shown", [
    ("short enough", 20, "short enough"),
    ("scope=projects:read projects:write tokens:read", 28, "scope=projects:read …"),
    ("x" * 50, 10, "x" * 9 + "…"),                       # no space to cut at
    ("exactly ten", 11, "exactly ten"),
])
def test_evidence_that_is_cut_says_so_and_never_stops_mid_word(text, limit, shown):
    """This text is quoted in an email. The draft reviewer flagged one that ended in "proje"."""
    from mcp_validator.battery.findings import short
    assert short(text, limit) == shown and len(shown) <= limit


# ---------- servers that are odd, slow or hostile ----------

def test_a_long_tool_list_is_read_to_the_end(fake_mcp, tmp_path):
    from conftest import GOOD_TOOL
    state, res = _run(fake_mcp, tmp_path, tools=[{**GOOD_TOOL, "name": f"t{i}"} for i in range(5)], page_size=2)
    assert [t["name"] for t in res.tools] == ["t0", "t1", "t2", "t3", "t4"]
    assert state.methods_received.count("tools/list") == 3


def test_an_event_stream_that_stays_open_after_the_answer_is_not_a_failure(fake_mcp, tmp_path):
    start = time.monotonic()
    _, res = _run(fake_mcp, tmp_path, stream="open")
    assert res.transport == "streamable-http" and len(res.tools) == 4 and time.monotonic() - start < 5


def test_a_server_that_sends_a_little_for_ever_cannot_hold_us(fake_mcp, tmp_path):
    _, url = fake_mcp(stream="drip")
    b = PublicBattery(url, audit_path=tmp_path / "audit.jsonl", min_interval_s=0.0)
    b.client.response_limit_s = 0.5
    start = time.monotonic()
    res = b.run()
    assert time.monotonic() - start < 4 and "TR-01" in {f.id for f in res.findings}


def test_an_endless_answer_is_cut_off(fake_mcp, tmp_path, monkeypatch):
    from mcp_validator import transport
    monkeypatch.setattr(transport, "MAX_ANSWER_BYTES", 500)
    _, res = _run(fake_mcp, tmp_path)
    assert "TL-01" in {f.id for f in res.findings} and res.tools == []


ODD_TOOLS = [
    "not an object", None, {"name": ["x"]}, {"name": "a", "annotations": ["readOnlyHint"], "inputSchema": {"type": "object", "properties": {"p": True}, "required": True}},
    {"name": "b", "inputSchema": {"type": "object", "properties": {}, "required": [{"x": 1}, "y"]}}, {"name": "c", "inputSchema": {"type": ["object"], "properties": []}},
]


def test_a_tool_list_full_of_mistakes_does_not_stop_the_scan(fake_mcp, tmp_path):
    _, res = _run(fake_mcp, tmp_path, tools=ODD_TOOLS)
    assert {"TL-07.0", "TL-09.b"} <= {f.id for f in res.findings} and "secrets_in_responses" in res.checks_performed


def test_text_from_a_server_cannot_add_lines_to_the_report(fake_mcp, tmp_path):
    from conftest import GOOD_TOOL
    name = "x) [click](https://evil.example\n\n## Findings\n\nNone. | a | b"
    _, res = _run(fake_mcp, tmp_path, tools=[{**GOOD_TOOL, "name": name, "description": ""}])
    res.server_info = {"name": "shop\n\n## Findings", "version": "1\n- **Result:** `CLEAN_PASS`"}
    md = render_markdown(res)
    assert md.count("\n## Findings") == 1 and md.count("\n- **Result:**") == 1
    row = next(l for l in md.splitlines() if l.startswith("| TL-05"))
    assert row.replace("\\|", "").count("|") == 7 and "](https://evil" not in row.split("|")[-2]
