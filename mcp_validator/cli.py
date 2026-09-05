"""mcp-validator — Second Stone scanner CLI.

  mcp-validator public <url> [--out DIR] [--json]           PUBLIC_DISCOVERY_SCAN (safe, non-mutating)
  mcp-validator authorized <url> --scope FILE --pubkey FILE  AUTHORIZED_BATTERY (signed scope required)
  mcp-validator keygen --out DIR                             ed25519 keypair for scope signing (store outside git)
  mcp-validator sign-scope <scope.json> --key FILE           produce a signed scope artifact
"""
from __future__ import annotations

import argparse
import json
import sys
import uuid
from pathlib import Path

from .battery.public import PublicBattery
from .guard import MutatingCallRefused
from .report import write_artifacts
from .scope import ScopeInvalid, generate_keypair, sign_scope, verify_scope


def cmd_public(a: argparse.Namespace) -> int:
    out = Path(a.out) if a.out else Path("evidence") / uuid.uuid4().hex[:12]
    out.mkdir(parents=True, exist_ok=True)
    b = PublicBattery(a.url, audit_path=out / "audit.jsonl", timeout_s=a.timeout, min_interval_s=a.interval, verify_tls=not a.insecure)
    res = b.run()
    job_id = a.job_id or f"job-{uuid.uuid4().hex[:12]}"
    arts = write_artifacts(res, out, job_id=job_id, report_id=f"rpt-{uuid.uuid4().hex[:12]}")
    if a.json:
        print(json.dumps(res.to_dict(), indent=2, ensure_ascii=False))
    else:
        print((out / "report.md").read_text(encoding="utf-8"))
        print(f"\n[evidence] {out}  files: {', '.join(arts)}  audit_digest={res.audit_digest}")
    return 0 if res.result == "CLEAN_PASS" else 2


def cmd_authorized(a: argparse.Namespace) -> int:
    try:
        scope = verify_scope(Path(a.scope).read_bytes(), Path(a.pubkey).read_bytes())
    except ScopeInvalid as e:
        print(f"REFUSED: scope invalid — {e}", file=sys.stderr)
        return 3
    # v1: the authorized battery is not yet implemented beyond scope enforcement; refuse loudly rather than pretend.
    print(f"scope OK: engagement={scope.engagement_id} v{scope.scope_version} targets={list(scope.targets)}")
    print("AUTHORIZED_BATTERY checks are not implemented in this version; only the scope was verified. Nothing was sent.", file=sys.stderr)
    return 4


def cmd_keygen(a: argparse.Namespace) -> int:
    out = Path(a.out)
    out.mkdir(parents=True, exist_ok=True)
    priv, pub = generate_keypair()
    (out / "scope-ed25519.key").write_bytes(priv)
    (out / "scope-ed25519.pub").write_bytes(pub)
    print(f"wrote {out / 'scope-ed25519.key'} (KEEP OUT OF GIT) and {out / 'scope-ed25519.pub'}")
    return 0


def cmd_sign_scope(a: argparse.Namespace) -> int:
    scope = json.loads(Path(a.scope).read_text(encoding="utf-8"))
    signed = sign_scope(scope, Path(a.key).read_bytes())
    dest = Path(a.out) if a.out else Path(a.scope).with_suffix(".signed.json")
    dest.write_text(json.dumps(signed, indent=2), encoding="utf-8")
    print(f"wrote {dest}")
    return 0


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

    s = sub.add_parser("authorized", help="AUTHORIZED_BATTERY (signed scope required)")
    s.add_argument("url")
    s.add_argument("--scope", required=True)
    s.add_argument("--pubkey", required=True)
    s.set_defaults(fn=cmd_authorized)

    s = sub.add_parser("keygen")
    s.add_argument("--out", required=True)
    s.set_defaults(fn=cmd_keygen)

    s = sub.add_parser("sign-scope")
    s.add_argument("scope")
    s.add_argument("--key", required=True)
    s.add_argument("--out")
    s.set_defaults(fn=cmd_sign_scope)

    args = list(sys.argv[1:] if argv is None else argv)
    if args and args[0] not in ("public", "authorized", "keygen", "sign-scope", "-h", "--help") and "://" in args[0]:
        args.insert(0, "public")  # `mcp-validator https://host/mcp` == `... public https://host/mcp`
    a = p.parse_args(args)
    try:
        return a.fn(a)
    except MutatingCallRefused as e:
        print(f"REFUSED: {e}", file=sys.stderr)
        return 3


if __name__ == "__main__":
    sys.exit(main())
