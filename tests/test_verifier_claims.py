"""Tests for verifier.claims - V1, V3, V4 and V5's precedence, with V2 combined.

The CLAIMS here are synthetic, written to exercise one rule each. The EVIDENCE is one real
bundle from Module 2 (A-006da83ff040, a quarantine alert), because V1 re-evaluates real
assertions against real reference data and a hand-built bundle would test a fake of both.
A bundle is Module 2's deterministic output, not model output, so using one is not tuning.
"""

from __future__ import annotations

import copy
import inspect
import json

import pytest

from enrich.canon import bundle_hash
from enrich.models import EvidenceBundle
from verifier import claims, paths

ALERT = "A-006da83ff040"


def _bundle_record() -> dict | None:
    if not paths.BUNDLES.is_file():
        return None
    with paths.BUNDLES.open("r", encoding="ascii") as handle:
        for line in handle:
            if line.startswith('{"alert_id":"' + ALERT + '"'):
                return json.loads(line)
    return None


RECORD = _bundle_record()
pytestmark = pytest.mark.skipif(RECORD is None, reason="bundles.jsonl not available")


@pytest.fixture(scope="module")
def refs():
    from enrich.refs import Store
    return Store()


@pytest.fixture(scope="module")
def index(refs):
    return claims.BundleIndex(RECORD, refs)


def check(index, statement, supports, cites):
    return claims.check_claim("C1", statement, supports, tuple(cites), index)


# --------------------------------------------------------------------------- #
# Supported
# --------------------------------------------------------------------------- #

def test_a_plain_grounded_context_claim_is_supported(index):
    result = check(index, 'The publisher string is "Microsoft Corporation".', "context", ["E8"])
    assert result.supported and result.reasons == ()


def test_a_directional_claim_on_observed_activity_is_supported(index):
    result = check(index, "The command line uses -enc with a long base64 argument.",
                   "malicious", ["E17"])
    assert result.supported
    assert result.licensing_kinds == ("command_line",)


# --------------------------------------------------------------------------- #
# V2
# --------------------------------------------------------------------------- #

def test_a_value_from_an_uncited_item_is_rejected_by_v2(index):
    result = check(index, r"The account THESHIRE\pgustavo is widespread.", "context", ["E30"])
    assert result.reasons == ("V2",)


# --------------------------------------------------------------------------- #
# V3
# --------------------------------------------------------------------------- #

def test_a_judgement_absent_from_the_evidence_is_rejected_by_v3(index):
    result = check(index, "A binary published by Microsoft is legitimate.", "context", ["E8"])
    assert result.reasons == ("V3",)
    assert result.judgement_terms == (claims.JudgementTerm("legitimate", "legitimate", ""),)


def test_negation_does_not_exempt_a_judgement(index):
    result = check(index, "Nothing here is malicious.", "context", ["E33"])
    assert "V3" in result.reasons


def test_a_judgement_inside_a_quotation_is_exempt(index):
    result = check(index, 'The rule is titled "Suspicious Execution of Powershell with Base64".',
                   "context", ["E2"])
    assert result.supported
    assert result.judgement_terms[0].exempt == "quoted"


def test_a_judgement_the_cited_item_itself_uses_is_exempt(index):
    result = check(index, "The rule looks for suspicious PowerShell executions.", "context", ["E2"])
    assert result.supported
    assert result.judgement_terms[0].exempt == "cited"


def test_the_exemption_needs_the_same_family(index):
    """E2 says 'Suspicious'; that does not license 'malicious'."""
    result = check(index, "The rule looks for malicious PowerShell executions.", "context", ["E2"])
    assert result.reasons == ("V3",)


# --------------------------------------------------------------------------- #
# V4
# --------------------------------------------------------------------------- #

def test_a_malicious_claim_resting_only_on_rule_intent_is_circular(index):
    result = check(index, "The rule targets PowerShell launched with a base64 payload.",
                   "malicious", ["E2"])
    assert result.reasons == ("V4",)
    assert result.licensing_kinds == ()


def test_a_benign_claim_resting_only_on_prevalence_is_not_licensed(index):
    result = check(index, "The executable powershell.exe is widespread in the baseline.",
                   "benign", ["E31"])
    assert result.reasons == ("V4",)


def test_prevalence_alongside_observed_activity_is_licensed(index):
    result = check(index, "The executable powershell.exe is widespread in the baseline.",
                   "benign", ["E31", "E13"])
    assert result.supported
    assert result.licensing_kinds == ("process_identity",)


def test_v4_does_not_apply_to_context_claims(index):
    result = check(index, "The rule targets PowerShell launched with a base64 payload.",
                   "context", ["E2"])
    assert result.supported


# --------------------------------------------------------------------------- #
# V5: every check runs, primary reason by declared order
# --------------------------------------------------------------------------- #

def test_every_failing_rule_is_recorded_and_the_primary_is_first_in_order(index):
    result = check(index, 'The account "nobody" is harmless.', "benign", ["E31"])
    assert result.reasons == ("V2", "V3", "V4")
    assert result.primary_reason == "V2"


def test_the_t6_variant_ignores_only_v3(index):
    result = check(index, "A binary published by Microsoft is legitimate.", "context", ["E8"])
    assert not result.supported
    assert result.passes(("V1", "V2", "V4"))


# --------------------------------------------------------------------------- #
# V1
# --------------------------------------------------------------------------- #

def _tampered(field: str, value: str) -> dict:
    record = copy.deepcopy(RECORD)
    record["bundle"]["alert"]["event"][field] = value
    record["bundle_hash"] = bundle_hash(EvidenceBundle.model_validate(record["bundle"]))
    return record


def test_an_assertion_that_no_longer_holds_rejects_by_v1(refs):
    index = claims.BundleIndex(_tampered("IntegrityLevel", "Low"), refs)
    result = check(index, 'The integrity level is "High".', "context", ["E11"])
    assert result.primary_reason == "V1"
    assert "IntegrityLevel" in result.integrity_failures[0]


def test_v1_passes_on_the_pinned_bundle(index):
    assert all(index.integrity_failures(eid) == () for eid in index.items)


def test_a_bundle_whose_hash_does_not_match_is_refused(refs):
    record = copy.deepcopy(RECORD)
    record["bundle"]["alert"]["event"]["IntegrityLevel"] = "Low"
    with pytest.raises(claims.BundleFault):
        claims.BundleIndex(record, refs)


# --------------------------------------------------------------------------- #
# P6 / P7 by construction
# --------------------------------------------------------------------------- #

def test_the_checker_cannot_be_given_the_verdicts_other_fields():
    assert list(inspect.signature(claims.check_claims).parameters) == ["claims", "index"]
    assert list(inspect.signature(claims.check_claim).parameters) == [
        "claim_id", "statement", "supports", "cites", "index"]


# --------------------------------------------------------------------------- #
# Revision 1.5: a disjunction of the two directions asserts neither
# --------------------------------------------------------------------------- #

def test_a_disjunction_of_both_directions_is_exempt(index):
    result = check(index, "No address or URL appears, so it cannot be told if this is "
                          "malicious or benign.", "context", ["E33"])
    assert result.supported
    assert {t.exempt for t in result.judgement_terms} == {"disjunction"}


def test_the_disjunction_works_in_either_order(index):
    result = check(index, "The evidence does not choose between benign or malicious.",
                   "context", ["E33"])
    assert result.supported


def test_a_single_direction_negation_is_still_a_judgement(index):
    result = check(index, "No address appears, so this does not indicate malicious intent.",
                   "context", ["E33"])
    assert result.reasons == ("V3",)


def test_a_disjunction_does_not_exempt_another_judgement_in_the_same_claim(index):
    result = check(index, "It is a legitimate tool, but it cannot be said whether this run is "
                          "malicious or benign.", "context", ["E33"])
    assert result.reasons == ("V3",)
    assert [t.form for t in result.judgement_terms if not t.exempt] == ["legitimate"]
