"""mcp-validator — checks an MCP server and writes a report.

Exit codes: 0 nothing found, 2 findings, 3 refused, 4 not complete (we could not get in, for example a login).
"""
from __future__ import annotations

import argparse
import json
import sys
import uuid
from importlib.util import find_spec
from pathlib import Path

from .battery.public import PublicBattery, ScanResult
from .guard import MutatingCallRefused
from .report import write_artifacts


def out_dir(a: argparse.Namespace) -> Path:
    out = Path(a.out) if a.out else Path("evidence") / uuid.uuid4().hex[:12]
    out.mkdir(parents=True, exist_ok=True)
    return out


def exit_code(res: ScanResult) -> int:
    return {"CLEAN_PASS": 0, "INCOMPLETE": 4}.get(res.result, 2)


def cmd_public(a: argparse.Namespace) -> int:
    out = out_dir(a)
    b = PublicBattery(a.url, audit_path=out / "audit.jsonl", timeout_s=a.timeout, min_interval_s=a.interval, verify_tls=not a.insecure)
    res = b.run()
    job_id = a.job_id or f"job-{uuid.uuid4().hex[:12]}"
    arts = write_artifacts(res, out, job_id=job_id, report_id=f"rpt-{uuid.uuid4().hex[:12]}")
    if a.json:
        print(json.dumps(res.to_dict(), indent=2, ensure_ascii=False))
    else:
        print((out / "report.md").read_text(encoding="utf-8"))
        print(f"\n[evidence] {out}  files: {', '.join(arts)}  audit_digest={res.audit_digest}")
    return exit_code(res)


def main(argv: list[str] | None = None) -> int:
    for stream in (sys.stdout, sys.stderr):  # Windows consoles default to cp1252; reports contain → and ≤
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(encoding="utf-8", errors="replace")
    p = argparse.ArgumentParser(prog="mcp-validator", description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = p.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("public", help="PUBLIC_DISCOVERY_SCAN")
    s.add_argument("url")
    s.add_argument("--out")
    s.add_argument("--json", action="store_true")
    s.add_argument("--timeout", type=float, default=20.0)
    s.add_argument("--interval", type=float, default=1.0, help="min seconds between requests to the host (default 1.0)")
    s.add_argument("--insecure", action="store_true", help="do not verify TLS (still reported as a finding)")
    s.add_argument("--job-id")
    s.set_defaults(fn=cmd_public)

    if find_spec(f"{__package__}.cli_private"):      # commands that are not part of the public package
        from .cli_private import register
        register(sub)

    args = list(sys.argv[1:] if argv is None else argv)
    if args and args[0] not in sub.choices and "://" in args[0]:
        args.insert(0, "public")  # `mcp-validator https://host/mcp` == `... public https://host/mcp`
    a = p.parse_args(args)
    try:
        return a.fn(a)
    except MutatingCallRefused as e:
        print(f"REFUSED: {e}", file=sys.stderr)
        return 3


if __name__ == "__main__":
    sys.exit(main())
