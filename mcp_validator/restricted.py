"""Refuse regulated surfaces before any request is sent.

Health records, privileged legal material and regulated data sets are not scanned. The refusal happens when
a target is admitted, and it is recorded.

**The mechanism is engineering. The list is not.** What legally counts as protected, privileged or regulated
is for a lawyer to say. `CATEGORIES` below is a deliberately conservative *starter* list. It is not
legal advice and not a compliance boundary.

Why match on structure rather than topic: a server that documents a healthcare integration is not
itself a patient portal. Refusing anything containing "patient" would make the guard useless the first
time a legitimate prospect writes about healthcare, and a guard that gets switched off protects
nothing. So matching is on host labels and path segments that indicate the surface *is* the regulated
system — `mychart.`, `/api/FHIR/`, `patient-portal.` — not on subject matter.

False negatives are expected and accepted: this catches the obvious cases so a human is not relying on
memory. It is a seatbelt, not a compliance programme.
"""
from __future__ import annotations

import re
from collections.abc import Mapping
from typing import Any
from urllib.parse import urlsplit

# Each category: host-label patterns, path-segment patterns, and why it is restricted.
# Patterns are matched case-insensitively against the host's dot-separated labels and the path's
# slash-separated segments — never against the whole URL, and never against the query string.
CATEGORIES: dict[str, dict[str, Any]] = {
    "phi": {
        "why": "Protected health information — HIPAA. We handle none.",
        "hosts": [r"^mychart$", r"^patient[-_]?portal$", r"^patients?$", r"^fhir$", r"^ehr$", r"^emr$",
                  r"^medicaid$", r"^medicare$", r"^healthvault$"],
        "paths": [r"^fhir$", r"^r4$", r"^patient$", r"^patients$", r"^ehr$", r"^medicalrecords?$",
                  r"^phi$"],
    },
    "privileged": {
        "why": "Attorney-client privileged material. Not touched.",
        "hosts": [r"^attorney[-_]?client$", r"^privileged$", r"^counsel$", r"^legalhold$"],
        "paths": [r"^privileged$", r"^attorney[-_]?client$", r"^legal[-_]?hold$"],
    },
    "financial_account": {
        "why": "Cardholder data / account access — PCI-DSS and GLBA surfaces.",
        "hosts": [r"^online[-_]?banking$", r"^cardholder$", r"^netbanking$"],
        "paths": [r"^online[-_]?banking$", r"^pci$", r"^cardholder(data)?$", r"^accounts?/statements?$"],
    },
    "student_records": {
        "why": "Education records — FERPA.",
        "hosts": [r"^sis$", r"^studentportal$", r"^gradebook$"],
        "paths": [r"^students?$", r"^gradebook$", r"^transcripts?$"],
    },
}


class RestrictedTarget(Exception):
    """Raised instead of scanning. Carries the category so the refusal can be recorded and explained."""

    def __init__(self, url: str, category: str, matched: str):
        self.url = url
        self.category = category
        self.matched = matched
        why = CATEGORIES[category]["why"]
        super().__init__(
            f"refusal: {url!r} looks like a {category} surface (matched {matched!r}). {why} "
            f"No request was sent. If this is a false positive, the category list is a "
            f"professional-review item — do not edit it to unblock a scan."
        )


def _labels(url: str) -> tuple[list[str], list[str]]:
    parts = urlsplit(url if "//" in url else "//" + url)
    host = (parts.hostname or "").lower()
    # query string is deliberately excluded: `?q=patient+records` is a search, not a surface
    path = [s.lower() for s in parts.path.split("/") if s]
    return [l for l in host.split(".") if l], path


def classify(url: str) -> tuple[str, str] | None:
    """Returns (category, matched_token) when the target looks regulated, else None."""
    labels, path = _labels(url)
    joined_path = ["/".join(path[i:i + 2]) for i in range(len(path))] + path
    for name, spec in CATEGORIES.items():
        for pat in spec["hosts"]:
            for label in labels:
                if re.match(pat, label, re.IGNORECASE):
                    return name, label
        for pat in spec["paths"]:
            for seg in joined_path:
                if re.match(pat, seg, re.IGNORECASE):
                    return name, seg
    return None


def check_target(url: str) -> None:
    """Raise RestrictedTarget if the target is a regulated surface. Returns None when allowed."""
    hit = classify(url)
    if hit:
        raise RestrictedTarget(url, hit[0], hit[1])


def check_target_audited(url: str, *, audit: Any) -> None:
    """Same, but records the refusal on the hash-chained audit log first. A refusal nobody can prove
    happened is not evidence."""
    hit = classify(url)
    if hit:
        audit.append(mode="PUBLIC", target=url, method="restricted_target", decision="REFUSED",
                     reason=f"{hit[0]}: matched {hit[1]!r}", category=hit[0])
        raise RestrictedTarget(url, hit[0], hit[1])


def is_eligible_target(url: str) -> bool:
    """For the crawler's eligibility filter — a restricted host should never enter the queue at all."""
    return classify(url) is None


def restricted_reason(url: str) -> str | None:
    hit = classify(url)
    return f"{hit[0]}: matched {hit[1]!r}" if hit else None


def describe(fields: Mapping[str, Any] | None = None) -> dict[str, Any]:
    """The list, for review. For the legal review and anything that shows what is enforced."""
    return {name: {"why": spec["why"], "host_patterns": spec["hosts"], "path_patterns": spec["paths"]}
            for name, spec in CATEGORIES.items()}
