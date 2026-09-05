from __future__ import annotations

from dataclasses import asdict, dataclass, field
from enum import Enum
from typing import Any


class Severity(str, Enum):
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    INFO = "INFO"


ORDER = {Severity.HIGH: 0, Severity.MEDIUM: 1, Severity.LOW: 2, Severity.INFO: 3}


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
