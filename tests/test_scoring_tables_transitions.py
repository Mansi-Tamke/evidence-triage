"""Tests for Table 6 of the scoring spec: transitions between configurations, counted by hand.

The fixture's test split (tests/scoring_fixtures.py):
    r3 malicious   t0 benign   r4 benign   t1 malicious   r5 malicious   r6 malicious
"""

from __future__ import annotations

import pytest
from scoring_fixtures import RUN_ID, World

from scoring.inputs import ScoringError, load
from scoring.tables import OUTCOMES, table6_transitions, transition

# evidence commits on five alerts: three right (r3, r4, r5), two wrong (t0, r6); t1 abstains.
EVIDENCE = {"r3": "malicious", "t0": "malicious", "r4": "benign", "t1": "abstain",
            "r5": "malicious", "r6": "benign"}
# verified withdraws one right (r5) and one wrong (t0); keeps r3, r4 right and r6 wrong.
VERIFIED = {**EVIDENCE, "r5": "abstain", "t0": "abstain"}
# full also withdraws r6 (wrong): it keeps r3, r4, both right.
FULL = {**VERIFIED, "r6": "abstain"}
# bare: different prompt; r3 wrong, t0 missing (failed), the rest abstain.
BARE = {"r3": "benign", "r4": "abstain", "t1": "abstain", "r5": "abstain", "r6": "abstain"}


@pytest.fixture
def world(tmp_path) -> World:
    w = World(tmp_path)
    w.write_decisions()
    for name, decisions in (("bare", BARE), ("evidence", EVIDENCE), ("verified", VERIFIED),
                            ("full", FULL)):
        w.write_predictions(name, decisions)
    return w


def table(world):
    return table6_transitions(load(world.paths, "test", world.paths.decisions / RUN_ID))


def test_evidence_to_verified_by_hand(world):
    step = table(world)["steps"]["evidence->verified"]
    assert step["withdrawn"] == {"correct": 1, "wrong": 1}
    assert step["kept"] == {"correct": 2, "wrong": 1}
    assert step["newly_committed"] == 0 and step["direction_changed"] == 0


def test_verified_to_full_by_hand(world):
    step = table(world)["steps"]["verified->full"]
    assert step["withdrawn"] == {"correct": 0, "wrong": 1}
    assert step["kept"] == {"correct": 2, "wrong": 0}


def test_evidence_to_full_is_the_whole_system(world):
    step = table(world)["steps"]["evidence->full"]
    assert step["withdrawn"] == {"correct": 1, "wrong": 2}
    assert step["kept"] == {"correct": 2, "wrong": 0}
    assert step["matrix"]["abstained"]["abstained"] == 1          # t1 abstained throughout


def test_bare_to_evidence_counts_missing_and_direction(world):
    step = table(world)["steps"]["bare->evidence"]
    m = step["matrix"]
    assert m["missing"]["wrong"] == 1                 # t0: failed under bare, wrong under evidence
    assert m["wrong"]["correct"] == 1                 # r3: benign under bare, malicious under evidence
    assert step["direction_changed"] == 1
    assert step["newly_committed"] == 4               # t0, r4, r5, r6 were not covered under bare


@pytest.mark.parametrize("name", ["bare->evidence", "evidence->verified", "verified->full",
                                  "evidence->full"])
def test_every_matrix_sums_to_the_split(world, name):
    step = table(world)["steps"][name]
    assert step["alerts"] == 6
    assert sum(step["matrix"][b][a] for b in OUTCOMES for a in OUTCOMES) == 6


def test_a_missing_alert_after_a_step_is_counted_not_hidden():
    step = transition({"x": "correct", "y": "wrong"}, {"x": "missing", "y": "abstained"})
    assert step["committed_then_missing"] == 1
    assert step["withdrawn"] == {"correct": 0, "wrong": 1}


def test_table6_needs_a_run(world):
    with pytest.raises(ScoringError, match="no run directory"):
        table6_transitions(load(world.paths, "test"))
