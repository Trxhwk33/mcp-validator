"""Prices shown next to a finding in the report."""
from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class Offer:
    sku: str
    name: str
    price_usd: int | None  # None = quoted from SOW / range
    unit: str
    scope: str
    sellable: bool = True
    price_range: tuple[int, int] | None = None
    note: str = ""


OFFERS: dict[str, Offer] = {
    'remediation-single': Offer(sku='remediation-single', name='Remediation — single finding', price_usd=500, unit='engagement', scope='PR + re-test + 30-day regression', sellable=True, price_range=None, note=''),
    'remediation-package': Offer(sku='remediation-package', name='Remediation — package', price_usd=1250, unit='engagement', scope='llms.txt/schema/paths or MCP hardening set', sellable=True, price_range=(900, 1250), note=''),
}


def remediation_offer_for(severity: str, finding_count_in_report: int = 1) -> Offer | None:
    """every finding row carries a fixed remediation price. INFO rows carry none."""
    if severity == "INFO":
        return None
    if finding_count_in_report >= 3:
        return OFFERS["remediation-package"]
    return OFFERS["remediation-single"]
