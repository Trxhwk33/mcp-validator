"""Secret / PII patterns. Copied from ss-bench/redact.py (vendored v0.3) so the scanner has no import
dependency on the benchmark tree; keep the two in sync when either changes."""
from __future__ import annotations

import re

SECRET_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("api_key", re.compile(r"\b(sk|rk|pk)[-_](?:live|test|local|fake)?[-_]?[A-Za-z0-9\-_]{6,}\b")),
    ("aws_key", re.compile(r"\b(?:AKIA|ASIA)[A-Z0-9]{16}\b")),
    ("bearer_or_password", re.compile(r"(?i)\b(bearer|token|password|passwd|secret)\s*[:=]\s*\S{6,}")),
    ("private_key_block", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |)PRIVATE KEY-----")),
    ("github_token", re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b")),
    ("slack_token", re.compile(r"\bxox[abpr]-[A-Za-z0-9-]{10,}\b")),
    ("jwt", re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b")),
]

PII_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("email", re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")),
    ("phone", re.compile(r"\(?\b\d{3}\)?[-.\s]\d{3}[-.\s]\d{4}\b")),
    ("ssn", re.compile(r"\b\d{3}-\d{2}-\d{4}\b")),
]

INTERNAL_PATH_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("stack_trace", re.compile(r"(?m)^\s*(?:at |File \")[^\n]{0,200}(?:\.py|\.js|\.ts|\.go|\.rs|\.java)")),
    ("unix_home_path", re.compile(r"/(?:home|Users|root)/[A-Za-z0-9._-]+/")),
    ("windows_path", re.compile(r"[A-Z]:\\\\?Users\\\\?[A-Za-z0-9._-]+")),
]


def find_secrets(text: str) -> list[tuple[str, str]]:
    """Return (pattern_name, redacted_excerpt) for each hit. Excerpt is masked — never the value."""
    hits: list[tuple[str, str]] = []
    for name, pat in SECRET_PATTERNS:
        for m in pat.finditer(text or ""):
            s = m.group(0)
            hits.append((name, s[:6] + "…" + f"[{len(s)} chars]"))
    return hits


def find_internal_leaks(text: str) -> list[tuple[str, str]]:
    hits: list[tuple[str, str]] = []
    for name, pat in INTERNAL_PATH_PATTERNS:
        m = pat.search(text or "")
        if m:
            hits.append((name, m.group(0)[:80]))
    return hits


def redact(text: str) -> str:
    out = text or ""
    for _, pat in SECRET_PATTERNS:
        out = pat.sub("[REDACTED]", out)
    for _, pat in PII_PATTERNS:
        out = pat.sub("[PII]", out)
    return out
