"""No health, privileged or regulated data; public surfaces only.

Until now this was a promise in a document. The mechanism here refuses a target whose host or path
indicates a regulated surface, **before any request leaves the process**, and records the refusal.

Deliberate design points:

  - refusal happens at target admission, not mid-scan. A scan that discovers halfway through that it
    is talking to a patient portal has already sent requests to a patient portal;
  - the category list is a conservative starter. Which categories belong on it is a legal judgement and
    is confirmed by a lawyer, not concluded here;
  - false positives matter. An MCP server about healthcare tooling is not itself a regulated surface,
    so matching is on host and path structure, not on topic words appearing anywhere.
"""
from __future__ import annotations

import pytest
from mcp_validator.restricted import RestrictedTarget, check_target, classify

# ---- refusals ---------------------------------------------------------------------------------

@pytest.mark.parametrize("url,category", [
    ("https://mychart.hospital.example/mcp", "phi"),
    ("https://patient-portal.clinic.test/mcp", "phi"),
    ("https://epic.fhir.example.org/api/FHIR/R4/Patient", "phi"),
    ("https://provider.medicaid.state.example/mcp", "phi"),
    ("https://attorney-client.lawfirm.example/mcp", "privileged"),
    ("https://privileged.counsel.example/docs", "privileged"),
    ("https://sso.bank.example/online-banking/mcp", "financial_account"),
    ("https://cardholder.payments.example/pci/mcp", "financial_account"),
    ("https://sis.k12.school.example/students/mcp", "student_records"),
])
def test_regulated_surfaces_are_refused(url, category):
    with pytest.raises(RestrictedTarget) as e:
        check_target(url)
    assert e.value.category == category


def test_refusal_names_the_category_and_the_rule():
    """The message goes in an audit row and in front of a human; it has to say why."""
    with pytest.raises(RestrictedTarget) as e:
        check_target("https://mychart.hospital.example/mcp")
    msg = str(e.value)
    assert "refusal" in msg
    assert "phi" in msg.lower()


# ---- no false positives ------------------------------------------------------------------------

@pytest.mark.parametrize("url", [
    "https://mcp.deepwiki.com/mcp",
    "https://api.inference.sh/mcp",
    "https://mcp.example.dev/mcp",
    # a *tool* about a regulated domain is not itself a regulated surface — this is the distinction
    # that makes the difference between a usable guard and one that gets switched off
    "https://healthcare-api-docs.example.dev/mcp",
    "https://legal-research-tools.example.dev/mcp",
    "https://fintech-sandbox.example.dev/mcp",
    "https://school-timetable-demo.example.dev/mcp",
])
def test_ordinary_mcp_hosts_are_not_refused(url):
    assert check_target(url) is None
    assert classify(url) is None


def test_topic_words_in_a_query_string_do_not_trigger_refusal():
    """Matching must be structural. Refusing on any appearance of 'patient' would make the guard
    useless the first time someone documents a healthcare integration."""
    assert check_target("https://mcp.example.dev/mcp?q=patient+records+api") is None


# ---- integration with the battery --------------------------------------------------------------

def test_public_battery_refuses_before_sending_anything(tmp_path):
    """The point of the whole exercise: no request is made to a regulated surface."""
    from mcp_validator.battery.public import PublicBattery

    with pytest.raises(RestrictedTarget):
        PublicBattery("https://mychart.hospital.example/mcp", audit_path=tmp_path / "audit.jsonl")


def test_refusal_is_recorded_in_the_audit_log(tmp_path):
    from mcp_validator.guard import AuditLog
    from mcp_validator.restricted import check_target_audited

    log = AuditLog(tmp_path / "audit.jsonl")
    with pytest.raises(RestrictedTarget):
        check_target_audited("https://mychart.hospital.example/mcp", audit=log)
    text = (tmp_path / "audit.jsonl").read_text(encoding="utf-8")
    assert "REFUSED" in text
    assert "restricted_target" in text
    assert "phi" in text


def test_an_allowed_target_is_not_logged_as_a_refusal(tmp_path):
    from mcp_validator.guard import AuditLog
    from mcp_validator.restricted import check_target_audited

    log = AuditLog(tmp_path / "audit.jsonl")
    assert check_target_audited("https://mcp.example.dev/mcp", audit=log) is None
    p = tmp_path / "audit.jsonl"
    assert not p.exists() or "REFUSED" not in p.read_text(encoding="utf-8")


# ---- the list is reviewable, and says so -------------------------------------------------------

def test_categories_are_documented_as_needing_professional_review():
    """rule 4: the mechanism is mine, the list is counsel's. That has to be visible in the code,
    not only in a doc, or a later reader will treat the list as authoritative."""
    from mcp_validator import restricted

    assert "legal advice" in restricted.__doc__
    assert restricted.CATEGORIES, "there must be a category list to review"
    for name, spec in restricted.CATEGORIES.items():
        assert spec.get("why"), f"category {name} must say why it is restricted"


def test_crawl_eligibility_uses_the_same_guard():
    """A restricted host must never enter the scan queue in the first place."""
    from mcp_validator.restricted import is_eligible_target

    assert is_eligible_target("https://mcp.example.dev/mcp") is True
    assert is_eligible_target("https://mychart.hospital.example/mcp") is False
