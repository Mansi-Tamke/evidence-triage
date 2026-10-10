"""Tests for Study 2's wiring (docs/study2-spec.md): Module 4 pointed at prompt t5 without
changing a rule, and Module 5's Table S2-1 with its paired bootstrap.

No test here writes under data/: the production pass is exercised through `build`, which
returns decisions rather than writing them.
"""

from __future__ import annotations

import pytest

from corpus.score import Outcome

from scoring import study2
from scoring.inputs import ScoringError
from verifier import paths as vpaths
from verifier import production
from verifier.check import frozen_runs


def outcomes(pairs: list[tuple[str, str]]) -> list[Outcome]:
    return [Outcome(alert_id=f"A-{i:012d}", truth=truth, decision=decision)
            for i, (truth, decision) in enumerate(pairs)]


# --------------------------------------------------------------------------- #
# Module 4: Study 1 unchanged, Study 2 reachable
# --------------------------------------------------------------------------- #

def test_study_1_is_still_the_default_everywhere():
    assert vpaths.FROZEN_PROMPT_VERSION == "t4"
    assert vpaths.STUDY_PROMPT_VERSIONS == {"1": "t4", "2": "t5"}
    import inspect
    assert inspect.signature(production.run).parameters["study"].default == "1"
    assert inspect.signature(frozen_runs).parameters["version"].default == "t4"


def test_the_verifier_is_not_unfrozen_for_study_2():
    """Study 2 spec section 3: V1-V4 and P2-P5 stay at verifier spec 1.7."""
    assert production.FROZEN_SPEC_VERSION == "1.7"
    production.check_frozen()


def test_frozen_runs_separates_the_two_studies():
    t4 = [name for name, _ in frozen_runs("t4")]
    t5 = [name for name, _ in frozen_runs("t5")]
    if not t5:
        pytest.skip("no Study 2 run recorded yet")
    assert all(name.startswith("t4-") for name in t4)
    assert all(name.startswith("t5-") for name in t5)
    assert not set(t4) & set(t5)


def test_complete_alerts_refuses_an_alert_with_one_arm():
    records = {("A-1", "bare"): None, ("A-1", "evidence"): None, ("A-2", "bare"): None}
    with pytest.raises(production.ProductionError, match="one arm but not the other"):
        production.complete_alerts(records)
    del records[("A-2", "bare")]
    assert production.complete_alerts(records) == ["A-1"]


def test_study_2_decisions_follow_the_frozen_policy():
    """On the recorded t5 run: bare and evidence keep the model's lean (P2), verified and full
    only ever keep it or withdraw it (P5), and nothing abstains on the model's own account."""
    runs = frozen_runs("t5")
    if not runs:
        pytest.skip("no Study 2 run recorded yet")
    run_dir = vpaths.RUNS / runs[0][0]
    records = production.load_records(run_dir)
    decisions = production.build(run_dir, production.complete_alerts(records))
    assert decisions
    for d in decisions:
        if d.get("failure"):
            continue
        assert d["model_decision"] in ("malicious", "benign")
        if d["configuration"] in ("bare", "evidence"):
            assert d["final_decision"] == d["model_decision"]
        else:
            assert d["final_decision"] in (d["model_decision"], "abstain")
            assert d["policy_reason"] != "model_abstained"


# --------------------------------------------------------------------------- #
# Table S2-1: the paired bootstrap
# --------------------------------------------------------------------------- #

def test_the_paired_difference_is_after_minus_before():
    before = outcomes([("malicious", "malicious"), ("benign", "malicious")] * 10)  # precision 0.5
    after = outcomes([("malicious", "malicious"), ("benign", "abstain")] * 10)     # precision 1.0
    d = study2.paired_difference(after, before)
    assert d["point"] == 0.5
    assert d["ci95_low"] > 0
    assert study2.verdict(d) == "supported"


def test_the_paired_bootstrap_is_reproducible():
    before = outcomes([("malicious", "malicious"), ("benign", "malicious"),
                       ("malicious", "benign")] * 7)
    after = outcomes([("malicious", "malicious"), ("benign", "abstain"),
                      ("malicious", "benign")] * 7)
    assert study2.paired_difference(after, before) == study2.paired_difference(after, before)


def test_identical_arms_are_not_distinguishable():
    arm = outcomes([("malicious", "malicious"), ("benign", "malicious")] * 10)
    d = study2.paired_difference(arm, arm)
    assert d["point"] == 0 and d["ci95_low"] == 0 and d["ci95_high"] == 0
    assert study2.verdict(d) == "not distinguishable at this sample size"


def test_a_worse_arm_is_reported_as_the_opposite_direction():
    """before abstains on the five benign alerts; after commits on them as malicious."""
    before = outcomes([("benign", "abstain")] * 5 + [("malicious", "malicious")] * 15)
    after = outcomes([("benign", "malicious")] * 5 + [("malicious", "malicious")] * 15)
    d = study2.paired_difference(after, before)
    assert d["point"] == -0.25
    assert study2.verdict(d) == "opposite direction"


def test_an_undefined_precision_is_not_estimable():
    abstained = outcomes([("malicious", "abstain")] * 10)
    decided = outcomes([("malicious", "malicious")] * 10)
    assert study2.paired_difference(abstained, decided) is None
    assert study2.verdict(None) == "not estimable"


def test_the_arms_must_be_over_the_same_alerts():
    a = outcomes([("malicious", "malicious")] * 3)
    b = list(reversed(a))
    with pytest.raises(ScoringError, match="same alerts"):
        study2.paired_difference(a, b)


def test_withdrawn_counts_split_by_whether_the_decision_was_right():
    before = outcomes([("malicious", "malicious"), ("benign", "malicious"), ("benign", "benign")])
    after = outcomes([("malicious", "abstain"), ("benign", "abstain"), ("benign", "benign")])
    assert study2.withdrawn(after, before) == {"withdrawn_correct": 1, "withdrawn_wrong": 1,
                                               "newly_committed": 0}


def test_table_s2_1_declares_all_three_hypotheses():
    hypotheses = {h for _, _, _, h in study2.COMPARISONS if h}
    assert hypotheses == {"H1", "H2", "H3"}


def test_a_study_1_run_gets_no_study_2_table():
    from pathlib import Path

    from scoring.paths import DEFAULT
    assert not study2.is_study_2(DEFAULT, Path("data/decisions/t4-qwen3-4b-5c13b42cc24f"))
