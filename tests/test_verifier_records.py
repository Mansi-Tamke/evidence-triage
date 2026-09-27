"""Tests for verifier.records - the decision record (spec section 8), P1, P6-P8, X1, X2, X4.

Synthetic run records and claims; one real Module 2 bundle (A-006da83ff040) so V1 re-evaluates
real assertions. No model output is used.
"""

from __future__ import annotations

import json
from types import SimpleNamespace

import pytest

from enrich.canon import canonical_json
from llm.models import Configuration, Decision, Failure, FailureKind, Support
from verifier import claims, records
from verifier.records import EVIDENCE_VIEW_CONFIGURATIONS

from verifier import paths

ALERT = "A-006da83ff040"


def _bundle_record() -> dict | None:
    if not paths.BUNDLES.is_file():
        return None
    with paths.BUNDLES.open("r", encoding="ascii") as handle:
        for line in handle:
            if line.startswith('{"alert_id":"' + ALERT + '"'):
                return json.loads(line)
    return None


BUNDLE_RECORD = _bundle_record()

pytestmark = pytest.mark.skipif(BUNDLE_RECORD is None, reason="bundles.jsonl not available")


@pytest.fixture(scope="module")
def index():
    from enrich.refs import Store
    return claims.BundleIndex(BUNDLE_RECORD, Store())


def claim(cid, statement, supports, cites):
    return SimpleNamespace(claim_id=cid, statement=statement, supports=Support(supports),
                           cites=tuple(cites))


GOOD_M = claim("C1", "The command line uses -enc with a long base64 argument.", "malicious", ["E17"])
CIRCULAR_M = claim("C2", "The rule targets PowerShell with a base64 payload.", "malicious", ["E2"])
CONTEXT = claim("C3", 'The publisher string is "Microsoft Corporation".', "context", ["E8"])


def run_record(claims_, decision="malicious", reason=None, confidence=0.7, notes="NOTE-TEXT",
               configuration="evidence", failure=None):
    verdict = None if failure else SimpleNamespace(
        model_decision=Decision(decision), confidence=confidence, notes=notes,
        abstain_reason=None if reason is None else SimpleNamespace(value=reason),
        claims=tuple(claims_))
    return SimpleNamespace(
        alert_id="A-006da83ff040", configuration=Configuration(configuration), run_index=0,
        identity_sha256="1" * 64, cache_key="2" * 64, response_sha256="3" * 64,
        bundle_hash=BUNDLE_RECORD["bundle_hash"], failure=failure, verdict=verdict)


def by_config(decisions):
    return {d["configuration"]: d for d in decisions}


# --------------------------------------------------------------------------- #
# P8: one evidence record stands for three configurations
# --------------------------------------------------------------------------- #

def test_an_evidence_record_yields_three_marked_decisions(index):
    out = by_config(records.decision_records(run_record([GOOD_M]), index,
                                             EVIDENCE_VIEW_CONFIGURATIONS))
    assert set(out) == {"evidence", "verified", "full"}
    assert out["evidence"]["derived_from_configuration"] is None
    assert out["verified"]["derived_from_configuration"] == "evidence"
    assert out["full"]["derived_from_configuration"] == "evidence"


def test_evidence_is_not_verified_and_carries_no_claim_checks(index):
    out = by_config(records.decision_records(run_record([CIRCULAR_M]), index,
                                             EVIDENCE_VIEW_CONFIGURATIONS))
    assert out["evidence"]["verifier_applied"] is False
    assert out["evidence"]["claims"] == []
    assert out["evidence"]["final_decision"] == "malicious"


def test_verified_and_full_carry_identical_claim_checks(index):
    out = by_config(records.decision_records(run_record([GOOD_M, CIRCULAR_M]), index,
                                             EVIDENCE_VIEW_CONFIGURATIONS))
    assert out["verified"]["claims"] == out["full"]["claims"]
    assert [c["status"] for c in out["full"]["claims"]] == ["supported", "rejected"]


def test_a_bare_record_cannot_stand_for_another_configuration(index):
    with pytest.raises(ValueError):
        records.decision_records(run_record([CONTEXT], configuration="bare"), None,
                                 ("verified",))


# --------------------------------------------------------------------------- #
# The policy, end to end
# --------------------------------------------------------------------------- #

def test_clean_support_commits_in_verified_and_full(index):
    out = by_config(records.decision_records(run_record([GOOD_M, CONTEXT]), index,
                                             EVIDENCE_VIEW_CONFIGURATIONS))
    assert out["verified"]["final_decision"] == out["full"]["final_decision"] == "malicious"


def test_a_rejected_same_side_claim_taints_full_only(index):
    out = by_config(records.decision_records(run_record([GOOD_M, CIRCULAR_M]), index,
                                             EVIDENCE_VIEW_CONFIGURATIONS))
    assert out["verified"]["final_decision"] == "malicious"
    assert (out["full"]["final_decision"], out["full"]["policy_reason"]) == (
        "abstain", "tainted_support")


def test_only_circular_support_is_withdrawn_in_verified(index):
    out = by_config(records.decision_records(run_record([CIRCULAR_M]), index,
                                             EVIDENCE_VIEW_CONFIGURATIONS))
    assert (out["verified"]["final_decision"], out["verified"]["policy_reason"]) == (
        "abstain", "decision_unsupported")


# --------------------------------------------------------------------------- #
# P1, X2: a failure is never a decision
# --------------------------------------------------------------------------- #

def test_a_failed_record_carries_its_failure_and_no_decision(index):
    failure = Failure(kind=FailureKind.NOT_JSON, detail="broken")
    for d in records.decision_records(run_record([], failure=failure), None,
                                      EVIDENCE_VIEW_CONFIGURATIONS):
        assert d["failure"]["kind"] == "not_json"
        assert "final_decision" not in d


def test_x2_refuses_a_record_with_both_or_neither():
    with pytest.raises(ValueError, match="X2"):
        records.validated({"failure": {"kind": "timeout"}, "final_decision": "abstain"})
    with pytest.raises(ValueError, match="X2"):
        records.validated({"failure": None})


def test_x1_refuses_a_forbidden_key_at_any_depth():
    with pytest.raises(ValueError, match="X1"):
        records.validated({"failure": None, "final_decision": "abstain",
                           "claims": [{"quarantine": True}]})


# --------------------------------------------------------------------------- #
# P6, P7: blind to confidence, the model's reason, and notes - by replacement
# --------------------------------------------------------------------------- #

def _decisions_only(decisions):
    return [(d["configuration"], d["final_decision"], d["policy_reason"], json.dumps(d["claims"]))
            for d in decisions]


def test_replacing_confidence_reason_and_notes_changes_no_decision(index):
    base = records.decision_records(
        run_record([GOOD_M, CIRCULAR_M], "abstain", "insufficient_evidence", 0.7, "a"),
        index, EVIDENCE_VIEW_CONFIGURATIONS)
    other = records.decision_records(
        run_record([GOOD_M, CIRCULAR_M], "abstain", "conflicting_evidence", 0.01, "zzz"),
        index, EVIDENCE_VIEW_CONFIGURATIONS)
    assert _decisions_only(base) == _decisions_only(other)


def test_confidence_is_copied_and_notes_never_appear(index):
    out = records.decision_records(run_record([GOOD_M], confidence=0.42, notes="NOTE-TEXT"),
                                   index, EVIDENCE_VIEW_CONFIGURATIONS)
    text = canonical_json(out)
    assert all(d["confidence"] == 0.42 for d in out)
    assert "NOTE-TEXT" not in text and '"notes"' not in text


def test_the_model_reason_is_compared_not_used(index):
    out = by_config(records.decision_records(
        run_record([GOOD_M, claim("C2", "It ran from System32.", "benign", ["E24"])],
                   "abstain", "insufficient_evidence"),
        index, EVIDENCE_VIEW_CONFIGURATIONS))
    assert out["full"]["shape_all"] == "conflicting"
    assert out["full"]["reason_agrees"] == "false"


# --------------------------------------------------------------------------- #
# X4: deterministic
# --------------------------------------------------------------------------- #

def test_two_builds_are_byte_identical(index):
    first = canonical_json(records.decision_records(run_record([GOOD_M, CIRCULAR_M, CONTEXT]),
                                                    index, EVIDENCE_VIEW_CONFIGURATIONS))
    second = canonical_json(records.decision_records(run_record([GOOD_M, CIRCULAR_M, CONTEXT]),
                                                     index, EVIDENCE_VIEW_CONFIGURATIONS))
    assert first == second


def test_every_record_names_the_spec_version_and_tables_digest(index):
    from verifier import tables
    for d in records.decision_records(run_record([GOOD_M]), index, EVIDENCE_VIEW_CONFIGURATIONS):
        assert d["verifier_spec_version"] == tables.TABLES_VERSION
        assert d["tables_sha256"] == tables.PINNED_TABLES_SHA256[tables.TABLES_VERSION]
