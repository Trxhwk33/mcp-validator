"""price book matches no $99 tier; Gate-2 SKUs not sellable yet."""
from mcp_validator.pricebook import FOUNDING_SLOTS, OFFERS, remediation_offer_for, sellable_offers


def test_plan_section_3_prices():
    assert OFFERS["audit-pilot"].price_usd == 249
    assert OFFERS["audit-pilot-founding"].price_usd == 199
    assert OFFERS["audit-standard"].price_usd == 449
    assert OFFERS["audit-agent-readiness"].price_usd == 349
    assert OFFERS["x402-endpoint"].price_usd == 39
    assert OFFERS["remediation-single"].price_usd == 500
    assert OFFERS["remediation-package"].price_range == (900, 1250)
    assert OFFERS["remediation-integration"].price_range == (1500, 2500)
    assert OFFERS["monitor-weekly"].price_usd == 49 and OFFERS["monitor-daily"].price_usd == 149
    assert OFFERS["bundle-audit-monitor"].price_usd == 549
    assert OFFERS["local-visibility-single"].price_usd == 249 and OFFERS["local-visibility-multi"].price_usd == 449
    assert FOUNDING_SLOTS == 5


def test_no_99_dollar_tier():
    assert all(o.price_usd != 99 for o in OFFERS.values())


def test_gate2_skus_not_sellable_until_w3_e1():
    not_sellable = {o.sku for o in OFFERS.values() if not o.sellable}
    assert not_sellable == {"monitor-weekly", "monitor-daily", "bundle-audit-monitor", "bundle-fix-monitor"}
    assert "audit-pilot" in {o.sku for o in sellable_offers()}


def test_remediation_pricing_rule():
    assert remediation_offer_for("INFO") is None
    assert remediation_offer_for("HIGH", 1).sku == "remediation-single"
    assert remediation_offer_for("MEDIUM", 3).sku == "remediation-package"
