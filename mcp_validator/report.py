"""Report + evidence-manifest rendering."""
from __future__ import annotations

import hashlib
import json
import subprocess
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from . import __version__
from .battery.findings import one_line
from .battery.public import ScanResult

BATTERY_ITEMS = [
    ("handshake_version", "Handshake / protocol version"),
    ("tools_list_schema", "tools/list schema validity"),
    ("description_behaviour", "Description ↔ behaviour consistency (static)"),
    ("auth_discovery", "Auth discovery (401 challenge, protected-resource metadata)"),
    ("error_hygiene_passive", "Error hygiene (passive)"),
    ("rate_limits_timeouts", "Rate limits / timeouts (observed)"),
    ("secrets_in_responses", "Secrets in responses"),
    ("docs_naming", "Docs / naming consistency"),
    ("tls_metadata", "TLS / transport metadata"),
    ("capability_consistency", "Capability declaration consistency"),
    ("directory_readiness", "Connector-directory readiness (titles, read-only/destructive labels, name length)"),
]
AUDIT_ITEMS = [
    ("tool_calls", "Tool calls with valid, missing and wrong input"),
    ("repeat_calls", "The same read-only call twice"),
    ("auth_boundary", "Calls without valid credentials"),
    ("negative_protocol", "Requests for things that do not exist, and malformed requests"),
    ("injection_text", "Descriptions and instructions that could mislead an agent"),
]
NOT_IN_AUDIT = ["Replay of old requests", "Real payments", "High-rate behaviour", "Anything outside the signed scope"]
NOT_IN_PUBLIC = ["Injection surface (active)", "Idempotency", "Auth bypass / boundary", "Replay", "Real payments", "High-rate behaviour"]


def _git_commit() -> str:
    try:
        return subprocess.run(["git", "rev-parse", "--short", "HEAD"], capture_output=True, text=True, timeout=5).stdout.strip() or "unknown"
    except Exception:
        return "unknown"


def sha256_file(p: Path) -> str:
    return hashlib.sha256(p.read_bytes()).hexdigest()


# findings carry a shorter name for two of the checks
_CHECKS = {"auth": "auth_discovery", "error_hygiene": "error_hygiene_passive"}


def _checked_again(f: dict[str, Any], before: dict[str, Any], after: dict[str, Any]) -> bool:
    """Did the second run look at the thing this finding is about? If not, its absence says nothing."""
    if after.get("result") == "INCOMPLETE":
        return False
    check = _CHECKS.get(f["check"], f["check"])
    if check != "transport" and check not in after["checks_performed"]:
        return False

    def tested(scan: dict[str, Any]) -> set[str]:
        return {c["tool"] for c in scan.get("tool_coverage", []) if c.get("tested")}
    if f["id"].startswith(("ERR-01", "SEC-01")):          # these do not say which tool gave them away
        return tested(before) <= tested(after)
    subject = f["id"].partition(".")[2]
    names = {one_line(t.get("name")) for t in before.get("tools", [])}
    if any(subject == n or subject.startswith(n + ".") for n in names):
        now = tested(after) if f["id"].startswith("AT-") else {one_line(t.get("name")) for t in after.get("tools", [])}
        return any(subject == n or subject.startswith(n + ".") for n in now)
    return True


def compare_findings(before: dict[str, Any], after: dict[str, Any]) -> dict[str, list[str]]:
    """Two saved scans of one server (`scan.json` contents) -> finding ids fixed, still there, new, and not
    checked again. Informational notes are left out: they are not something the customer paid to have fixed."""
    a, b = ({f["id"]: f for f in s.get("findings", []) if f.get("severity") != "INFO"} for s in (before, after))
    gone = {i: _checked_again(f, before, after) for i, f in a.items() if i not in b}
    return {"fixed": sorted(i for i, ok in gone.items() if ok), "still_there": sorted(a.keys() & b.keys()), "new": sorted(b.keys() - a.keys()),
            "not_checked": sorted(i for i, ok in gone.items() if not ok)}


def _cell(x: Any) -> str:
    """Text for a table or a line of the report. Much of it comes from the server that is being tested."""
    return one_line(x).replace("|", "\\|").replace("`", "'")


def _retest_lines(retest: dict[str, list[str]]) -> list[str]:
    def line(label: str, ids: list[str]) -> str:
        return f"- {label}: {len(ids)}" + (f" ({', '.join(map(_cell, ids))})" if ids else "")
    out = [line("Fixed since the first audit", retest["fixed"]), line("Still there", retest["still_there"]), line("New", retest["new"])]
    if retest.get("not_checked"):
        out.append(line("Could not be checked again", retest["not_checked"]) + ". This does not mean they are fixed.")
    return out + ["", "We are building scheduled checks that tell you when something changes. They are not open for orders yet; reply if you want to hear when they are.", ""]


def render_markdown(res: ScanResult, *, job_class: str = "PUBLIC_DISCOVERY_SCAN", retest: dict[str, list[str]] | None = None) -> str:
    d = res.to_dict()
    audit = job_class != "PUBLIC_DISCOVERY_SCAN"
    lines = [f"# {'Free compatibility scan' if job_class == 'PUBLIC_DISCOVERY_SCAN' else 'Audit report'} — {res.target}", ""]
    lines += [f"- **Result:** `{res.result}` · **Job class:** `{job_class}` · **Scanned:** {res.started_at} → {res.finished_at}",
              f"- **Transport:** {res.transport} · **Protocol:** {_cell(res.protocol_version or 'n/a')} · **Server:** {_cell(res.server_info.get('name', 'n/a'))} {_cell(res.server_info.get('version', ''))}".rstrip(),
              f"- **Tools listed:** {len(res.tools)} · **Resources:** {res.resources_count if res.resources_count is not None else 'n/a'} · **Prompts:** {res.prompts_count if res.prompts_count is not None else 'n/a'}",
              "- A `CLEAN_PASS` reflects the checks below at the time shown; it never implies a permanent security guarantee or absence of vulnerabilities.",
              ""]
    if res.incomplete:
        lines += [f"**This run is not a finished audit: {_cell(res.incomplete)}.** What it did not reach may still have problems. It does not use up the audit or the re-test you paid for." if audit else
                  f"**This scan is not complete: {_cell(res.incomplete)}.** It covers only what can be seen from outside, so it does not say that the server is fine.", ""]
    lines += ["## Battery performed", ""]
    done = set(res.checks_performed)
    for key, label in BATTERY_ITEMS + (AUDIT_ITEMS if audit else []):
        lines.append(f"- [{'x' if key in done else ' '}] {label}")
    if audit:
        lines += ["", "**Not tested:** " + "; ".join([*NOT_IN_AUDIT, *map(_cell, res.not_tested)]) + ".", ""]
        lines += ["## Tools", "", "| tool | called | note |", "|---|---|---|"]
        lines += [f"| `{_cell(c['tool'])}` | {'yes' if c['called'] else 'no'} | {_cell(c['note'])} |" for c in res.tool_coverage] + [""]
    else:
        lines += ["", "**Not tested in this job class** (requires a signed testing authorization — AUTHORIZED_BATTERY): " + ", ".join(NOT_IN_PUBLIC), ""]
        if res.not_tested:
            lines += ["**Not reached in this scan:** " + "; ".join(map(_cell, res.not_tested)) + ".", ""]
    lines += ["## Findings", ""]
    fs = d["findings"]
    if not fs:
        lines.append("_No findings. See battery list for what was and was not checked._")
    else:
        lines.append("| id | severity | finding | evidence | fixed remediation price | request scoped quote |")
        lines.append("|---|---|---|---|---|---|")
        for f in fs:
            price = f"${f['remediation_price_usd']:,}" if f.get("remediation_price_usd") else "—"
            link = f"[request quote]({f['quote_link']})" if f.get("quote_link") else "—"
            lines.append(f"| {_cell(f['id'])} | {f['severity']} | {_cell(f['title'])} | `{_cell(f['evidence'])}` | {price} | {link} |")
        lines += [""]
        for f in fs:
            if f.get("detail") or f.get("reproduction"):
                lines.append(f"### {_cell(f['id'])} — {_cell(f['title'])}")
                if f.get("detail"):
                    lines.append(f["detail"])
                if f.get("reproduction"):
                    lines += ["", "```", f["reproduction"], "```"]
                lines.append("")
    lines += ["## Re-test", "", *_retest_lines(retest)] if retest is not None else [
        "## Re-test", "", "_Not yet run._ " + ("One re-test is included. Tell us when your changes are live and we run the same tests again." if audit else "A re-test comes with the paid audit."), ""]
    lines += ["## Evidence", "", f"- Audit-log digest (hash-chained; proves which JSON-RPC methods were sent): `{res.audit_digest}`",
              f"- Methods sent: {', '.join(res.audit_summary.get('methods_sent', []))} · "
              + (f"tool calls made under the signed scope: **{res.audit_summary.get('mutating_methods_sent', 0)}**" if audit else f"mutating methods sent: **{res.audit_summary.get('mutating_methods_sent', 0)}**"), ""]
    return "\n".join(lines)


def build_manifest(res: ScanResult, *, artifacts: dict[str, Path], job_id: str, report_id: str, customer_id: str | None = None, payment_ref: str | None = None,
                   job_class: str = "PUBLIC_DISCOVERY_SCAN", engagement: dict[str, Any] | None = None, retest: dict[str, list[str]] | None = None) -> dict[str, Any]:
    """Unsigned manifest body. Signing happens in the control plane."""
    audit = job_class != "PUBLIC_DISCOVERY_SCAN"
    return {
        "format": "second-stone/evidence-manifest/v1",
        **{k: v for k, v in (engagement or {}).items() if k in ("engagement_id", "scope_version", "scope_sha256")},
        "report_id": report_id,
        "job_id": job_id,
        "customer_id": customer_id,
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "target": res.target,
        "job_class": job_class,
        "tests_performed": res.checks_performed,
        "tests_not_performed": [*NOT_IN_AUDIT, *res.not_tested] if audit else [*NOT_IN_PUBLIC, *res.not_tested],
        "model_runtime": "deterministic (no model)",
        "software_version": f"mcp-validator {__version__}",
        "git_commit": _git_commit(),
        "source_links": [res.target],
        "reproduction_commands": [f"mcp-validator authorized {res.target} --scope scope.signed.json --pubkey scope.pub --out ./evidence" if audit else f"mcp-validator public {res.target} --out ./evidence"],
        "evidence_hashes": {name: sha256_file(p) for name, p in artifacts.items()},
        "audit_log_digest": res.audit_digest,
        "audit_summary": res.audit_summary,
        "payment_reference": payment_ref,
        "re_tests": [retest] if retest is not None else [],
        "corrections": [],
        "disclosure_state": "PRIVATE",
    }


def write_artifacts(res: ScanResult, out_dir: Path, *, job_id: str, report_id: str, job_class: str = "PUBLIC_DISCOVERY_SCAN",
                    engagement: dict[str, Any] | None = None, retest: dict[str, list[str]] | None = None) -> dict[str, Path]:
    out_dir.mkdir(parents=True, exist_ok=True)
    md = out_dir / "report.md"
    js = out_dir / "scan.json"
    md.write_text(render_markdown(res, job_class=job_class, retest=retest), encoding="utf-8")
    js.write_text(json.dumps(res.to_dict(), indent=2, ensure_ascii=False), encoding="utf-8")
    artifacts = {"report.md": md, "scan.json": js}
    manifest = build_manifest(res, artifacts=artifacts, job_id=job_id, report_id=report_id, job_class=job_class, engagement=engagement, retest=retest)
    mf = out_dir / "manifest.json"
    mf.write_text(json.dumps(manifest, indent=2, ensure_ascii=False), encoding="utf-8")
    artifacts["manifest.json"] = mf
    return artifacts
