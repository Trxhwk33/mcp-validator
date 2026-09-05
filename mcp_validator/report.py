"""Report + evidence-manifest rendering."""
from __future__ import annotations

import hashlib
import json
import subprocess
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from . import __version__
from .battery.findings import Severity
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
]
NOT_IN_PUBLIC = ["Injection surface (active)", "Idempotency", "Auth bypass / boundary", "Replay", "Real payments", "High-rate behaviour"]


def _git_commit() -> str:
    try:
        return subprocess.run(["git", "rev-parse", "--short", "HEAD"], capture_output=True, text=True, timeout=5).stdout.strip() or "unknown"
    except Exception:
        return "unknown"


def sha256_file(p: Path) -> str:
    return hashlib.sha256(p.read_bytes()).hexdigest()


def render_markdown(res: ScanResult, *, job_class: str = "PUBLIC_DISCOVERY_SCAN") -> str:
    d = res.to_dict()
    lines = [f"# {'Free compatibility scan' if job_class == 'PUBLIC_DISCOVERY_SCAN' else 'Audit report'} — {res.target}", ""]
    lines += [f"- **Result:** `{res.result}` · **Job class:** `{job_class}` · **Scanned:** {res.started_at} → {res.finished_at}",
              f"- **Transport:** {res.transport} · **Protocol:** {res.protocol_version or 'n/a'} · **Server:** {res.server_info.get('name', 'n/a')} {res.server_info.get('version', '')}".rstrip(),
              f"- **Tools listed:** {len(res.tools)} · **Resources:** {res.resources_count if res.resources_count is not None else 'n/a'} · **Prompts:** {res.prompts_count if res.prompts_count is not None else 'n/a'}",
              "- A `CLEAN_PASS` reflects the checks below at the time shown; it never implies a permanent security guarantee or absence of vulnerabilities.",
              ""]
    lines += ["## Battery performed", ""]
    done = set(res.checks_performed)
    for key, label in BATTERY_ITEMS:
        lines.append(f"- [{'x' if key in done else ' '}] {label}")
    lines += ["", "**Not tested in this job class** (requires a signed testing authorization — AUTHORIZED_BATTERY): " + ", ".join(NOT_IN_PUBLIC), ""]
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
            ev = str(f["evidence"]).replace("|", "\\|")
            lines.append(f"| {f['id']} | {f['severity']} | {f['title']} | `{ev}` | {price} | {link} |")
        lines += [""]
        for f in fs:
            if f.get("detail") or f.get("reproduction"):
                lines.append(f"### {f['id']} — {f['title']}")
                if f.get("detail"):
                    lines.append(f["detail"])
                if f.get("reproduction"):
                    lines += ["", "```", f["reproduction"], "```"]
                lines.append("")
    lines += ["## Re-test", "", "_Not yet run._ A monitor offer is made at the re-test moment for both outcomes (regression monitoring after a fix; change detection after a PASS).", ""]
    lines += ["## Evidence", "", f"- Audit-log digest (hash-chained; proves which JSON-RPC methods were sent): `{res.audit_digest}`",
              f"- Methods sent: {', '.join(res.audit_summary.get('methods_sent', []))} · mutating methods sent: **{res.audit_summary.get('mutating_methods_sent', 0)}**", ""]
    return "\n".join(lines)


def build_manifest(res: ScanResult, *, artifacts: dict[str, Path], job_id: str, report_id: str, customer_id: str | None = None, payment_ref: str | None = None) -> dict[str, Any]:
    """Unsigned manifest body. Signing happens in the control plane."""
    return {
        "format": "second-stone/evidence-manifest/v1",
        "report_id": report_id,
        "job_id": job_id,
        "customer_id": customer_id,
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "target": res.target,
        "job_class": "PUBLIC_DISCOVERY_SCAN",
        "tests_performed": res.checks_performed,
        "tests_not_performed": NOT_IN_PUBLIC,
        "model_runtime": "deterministic (no model)",
        "software_version": f"mcp-validator {__version__}",
        "git_commit": _git_commit(),
        "source_links": [res.target],
        "reproduction_commands": [f"mcp-validator public {res.target} --out ./evidence"],
        "evidence_hashes": {name: sha256_file(p) for name, p in artifacts.items()},
        "audit_log_digest": res.audit_digest,
        "audit_summary": res.audit_summary,
        "payment_reference": payment_ref,
        "re_tests": [],
        "corrections": [],
        "disclosure_state": "PRIVATE",
    }


def write_artifacts(res: ScanResult, out_dir: Path, *, job_id: str, report_id: str) -> dict[str, Path]:
    out_dir.mkdir(parents=True, exist_ok=True)
    md = out_dir / "report.md"
    js = out_dir / "scan.json"
    md.write_text(render_markdown(res), encoding="utf-8")
    js.write_text(json.dumps(res.to_dict(), indent=2, ensure_ascii=False), encoding="utf-8")
    artifacts = {"report.md": md, "scan.json": js}
    manifest = build_manifest(res, artifacts=artifacts, job_id=job_id, report_id=report_id)
    mf = out_dir / "manifest.json"
    mf.write_text(json.dumps(manifest, indent=2, ensure_ascii=False), encoding="utf-8")
    artifacts["manifest.json"] = mf
    return artifacts
