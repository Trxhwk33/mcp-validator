"""Price book of record. Every number here is a *published price*, not an internal target.
Monitor and bundle SKUs are built ahead of their commercial gate and stay `sellable=False` until lane
selection is recorded in the decision log. Changing any price is Class 4: decision row first.
"""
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
    o.sku: o
    for o in [
        Offer("scan-free", "Free compatibility scan", 0, "scan", "PUBLIC_DISCOVERY_SCAN, one finding surfaced"),
        Offer("audit-pilot", "Pilot MCP audit", 249, "audit", "≤5 tools, one transport, report + one re-test", note="founding slots $199, first 5, published deadline"),
        Offer("audit-pilot-founding", "Pilot MCP audit — founding slot", 199, "audit", "≤5 tools, one transport, report + one re-test", note="first 5 customers only; deadline published on the offers page"),
        Offer("audit-standard", "Standard MCP audit", 449, "audit", "≤15 tools, auth/error/injection review, one re-test"),
        Offer("audit-agent-readiness", "Agent-readiness site/API audit", 349, "audit", "discovery → usage path → engineer-ready findings"),
        Offer("x402-endpoint", "x402 / MPP endpoint conformance", 39, "endpoint", "real-payment battery under authorized scope"),
        Offer("remediation-single", "Remediation — single finding", 500, "engagement", "PR + re-test + 30-day regression"),
        Offer("remediation-package", "Remediation — package", 1250, "engagement", "llms.txt/schema/paths or MCP hardening set", price_range=(900, 1250)),
        Offer("remediation-integration", "Remediation — integration", None, "engagement", "x402/MPP integration or auth redesign", price_range=(1500, 2500), note="quoted from SOW"),
        Offer("monitor-weekly", "Monitor — weekly", 49, "month", "weekly checks, badge, monthly report", sellable=False),
        Offer("monitor-daily", "Monitor — daily", 149, "month", "daily checks, alerts, monthly regression report, priority re-test", sellable=False, note="no hourly promise"),
        Offer("bundle-audit-monitor", "Bundle: Audit + 3 months daily monitor", 549, "bundle", "pilot audit + daily monitor prepaid 3 months", sellable=False),
        Offer("bundle-fix-monitor", "Bundle: Fix & Monitor", None, "bundle", "remediation package + $99/mo × 6 prepaid", sellable=False, note="remediation price + 594"),
        Offer("local-visibility-single", "Local-business AI-visibility audit", 249, "audit", "public surfaces only; ranked findings; agency handoff"),
        Offer("local-visibility-multi", "Local-business AI-visibility audit — multi-location", 449, "audit", "public surfaces only; ranked findings; agency handoff"),
        Offer("paid-question", "Paid question", 2, "answer", "permanent answer page", note="acquisition; modelled at $0 revenue"),
    ]
}

CAPACITY_LADDER_STANDARD_PRICE = 549  # >85% utilization two consecutive weeks
CAPACITY_LADDER_LEAD_TIME_BDAYS = 10

FOUNDING_SLOTS = 5


def remediation_offer_for(severity: str, finding_count_in_report: int = 1) -> Offer | None:
    """every finding row carries a fixed remediation price. INFO rows carry none."""
    if severity == "INFO":
        return None
    if finding_count_in_report >= 3:
        return OFFERS["remediation-package"]
    return OFFERS["remediation-single"]


def sellable_offers() -> list[Offer]:
    return [o for o in OFFERS.values() if o.sellable]
