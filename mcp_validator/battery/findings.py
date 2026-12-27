from __future__ import annotations

import unicodedata
from dataclasses import asdict, dataclass, field
from enum import Enum
from typing import Any


class Severity(str, Enum):
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    INFO = "INFO"


ORDER = {Severity.HIGH: 0, Severity.MEDIUM: 1, Severity.LOW: 2, Severity.INFO: 3}


def one_line(text: Any) -> str:
    """Text that came from somebody else's server, made harmless: no line breaks, no invisible characters. A line
    break is all it takes to add a row to the approval file or to a report table."""
    flat = " ".join(str(text).split())
    return "".join(c for c in flat if unicodedata.category(c) not in ("Cc", "Cf"))


def short(text: Any, limit: int) -> str:
    """Cut long evidence at a space and show that it was cut. This text is quoted in emails and reports."""
    s = str(text)
    if len(s) <= limit:
        return s
    head = s[:limit - 1]
    at = head.rfind(" ")
    return (head[:at + 1] if at > 0 else head) + "…"


@dataclass
class Finding:
    id: str  # e.g. TL-03
    severity: Severity
    title: str
    evidence: str  # one line, already redacted, quotable in outreach
    check: str  # battery item name
    detail: str = ""
    reproduction: str = ""  # command the customer can run
    remediation_sku: str | None = None
    remediation_price_usd: int | None = None
    quote_link: str | None = None
    data: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        d["severity"] = self.severity.value
        return d


def sort_findings(fs: list[Finding]) -> list[Finding]:
    return sorted(fs, key=lambda f: (ORDER[f.severity], f.id))
