"""Tests for verifier.policy - rules P2-P7 and Q1-Q3. Synthetic claim statuses only."""

from __future__ import annotations

import inspect
import itertools
from dataclasses import dataclass

import pytest

from verifier import policy


@dataclass(frozen=True)
class C:
    """A claim check reduced to what the policy may see."""
    supports: str
    reasons: tuple[str, ...] = ()

    def passes(self, rules):
        return not any(r in rules for r in self.reasons)


OK_M, OK_B, OK_X = C("malicious"), C("benign"), C("context")
BAD_M, BAD_B, BAD_X = C("malicious", ("V2",)), C("benign", ("V2",)), C("context", ("V2",))
V3_M = C("malicious", ("V3",))            # rejected by V3 alone


def final(config, model, checks, variant="strict"):
    d = policy.decide(config, model, checks, variant)
    return d.final_decision, d.policy_reason


# --------------------------------------------------------------------------- #
# P2
# --------------------------------------------------------------------------- #

@pytest.mark.parametrize("config", ["bare", "evidence"])
def test_bare_and_evidence_keep_the_model_decision_whatever_the_claims(config):
    d = policy.decide(config, "malicious", [BAD_M, BAD_B])
    assert (d.final_decision, d.policy_reason, d.verifier_applied, d.policy_applied) == (
        "malicious", None, False, False)


# --------------------------------------------------------------------------- #
# P3
# --------------------------------------------------------------------------- #

def test_verified_keeps_a_decision_one_supported_claim_points_to():
    assert final("verified", "malicious", [OK_M, BAD_M, OK_B]) == ("malicious", None)


def test_verified_withdraws_a_decision_no_supported_claim_points_to():
    assert final("verified", "malicious", [BAD_M, OK_X, OK_B]) == ("abstain", "decision_unsupported")


def test_verified_keeps_an_abstention():
    assert final("verified", "abstain", [OK_M]) == ("abstain", "model_abstained")


# --------------------------------------------------------------------------- #
# P4 and its reason order
# --------------------------------------------------------------------------- #

def test_full_commits_on_clean_one_sided_support():
    d = policy.decide("full", "benign", [OK_B, OK_X, BAD_X])
    assert (d.final_decision, d.policy_reason, d.policy_applied) == ("benign", None, True)


def test_full_abstains_on_supported_counter_evidence():
    assert final("full", "malicious", [OK_M, OK_B]) == ("abstain", "conflicting_support")


def test_full_abstains_on_a_rejected_claim_on_its_own_side():
    assert final("full", "malicious", [OK_M, BAD_M]) == ("abstain", "tainted_support")


def test_a_rejected_opposing_claim_is_not_conflict():
    assert final("full", "malicious", [OK_M, BAD_B]) == ("malicious", None)


def test_full_reason_order_unsupported_before_conflict():
    assert final("full", "malicious", [BAD_M, OK_B]) == ("abstain", "decision_unsupported")


def test_full_reason_order_conflict_before_taint():
    assert final("full", "malicious", [OK_M, BAD_M, OK_B]) == ("abstain", "conflicting_support")


def test_full_keeps_an_abstention():
    assert final("full", "abstain", [OK_M]) == ("abstain", "model_abstained")


# --------------------------------------------------------------------------- #
# P5, exhaustively over small verdicts
# --------------------------------------------------------------------------- #

CLAIMS = [OK_M, OK_B, OK_X, BAD_M, BAD_B, BAD_X, V3_M]
VERDICTS = [list(combo) for n in range(1, 4)
            for combo in itertools.combinations_with_replacement(CLAIMS, n)]


@pytest.mark.parametrize("variant", ["strict", "lenient"])
def test_monotone_and_nested_over_every_small_verdict(variant):
    """P5, and the ablation's ordering: whatever full commits, verified commits; whatever
    verified commits, evidence commits. Module 4 can only lower coverage."""
    checked = 0
    for model in ("malicious", "benign", "abstain"):
        for claims in VERDICTS:
            out = {c: policy.decide(c, model, claims, variant).final_decision
                   for c in ("evidence", "verified", "full")}
            assert set(out.values()) <= {model, "abstain"}
            if out["full"] != "abstain":
                assert out["verified"] == out["full"]
            if out["verified"] != "abstain":
                assert out["evidence"] == out["verified"]
            checked += 1
    assert checked == 3 * len(VERDICTS)


# --------------------------------------------------------------------------- #
# T6
# --------------------------------------------------------------------------- #

def test_lenient_counts_a_claim_rejected_only_by_v3_as_supported():
    assert final("verified", "malicious", [V3_M]) == ("abstain", "decision_unsupported")
    assert final("verified", "malicious", [V3_M], "lenient") == ("malicious", None)


def test_there_is_exactly_one_declared_variant_besides_the_headline():
    assert set(policy.VARIANTS) == {"strict", "lenient"}
    assert policy.VARIANTS["lenient"] == ("V1", "V2", "V4")


# --------------------------------------------------------------------------- #
# P6, P7 by construction
# --------------------------------------------------------------------------- #

def test_decide_cannot_be_given_confidence_reason_or_notes():
    assert list(inspect.signature(policy.decide).parameters) == [
        "configuration", "model_decision", "checks", "variant"]


def test_an_unknown_configuration_or_decision_is_refused():
    with pytest.raises(ValueError):
        policy.decide("verifier", "malicious", [OK_M])
    with pytest.raises(ValueError):
        policy.decide("full", "suspicious", [OK_M])


# --------------------------------------------------------------------------- #
# Q1-Q3
# --------------------------------------------------------------------------- #

@pytest.mark.parametrize("supports, expected", [
    (["malicious", "benign", "context"], "conflicting"),
    (["malicious", "context"], "one_sided_malicious"),
    (["benign"], "one_sided_benign"),
    (["context", "context"], "descriptive"),
])
def test_shape(supports, expected):
    assert policy.shape(supports) == expected


def test_derived_reason_is_conflicting_only_for_conflict():
    assert policy.derived_reason("conflicting") == "conflicting_evidence"
    for other in ("one_sided_malicious", "one_sided_benign", "descriptive"):
        assert policy.derived_reason(other) == "insufficient_evidence"


def test_reason_cross_check():
    assert policy.reason_agrees("abstain", "conflicting_evidence", "conflicting") == "true"
    assert policy.reason_agrees("abstain", "insufficient_evidence", "conflicting") == "false"
    assert policy.reason_agrees("abstain", "outside_scope", "descriptive") == "not_comparable"
    assert policy.reason_agrees("malicious", None, "one_sided_malicious") is None


def test_structure_uses_all_claims_for_the_cross_check_and_supported_for_the_derivation():
    """A model that wrote conflicting claims said conflicting when it said conflicting, even if
    the verifier later rejects one side - so the cross-check reads every claim."""
    s = policy.structure("abstain", "conflicting_evidence", [OK_M, BAD_B])
    assert (s.shape_all, s.shape_supported) == ("conflicting", "one_sided_malicious")
    assert s.derived_reason == "insufficient_evidence"
    assert s.reason_agrees == "true"
