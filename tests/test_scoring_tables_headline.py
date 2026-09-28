"""Tests for scoring.measure and Tables 3-5, against numbers counted by hand.

The fixture's test split (tests/scoring_fixtures.py):
    r3 malicious   t0 benign   r4 benign   t1 malicious   r5 malicious   r6 malicious
"""

from __future__ import annotations

import sys

import pytest
from scoring_fixtures import World

from corpus import score as corpus_score
from scoring import measure
from scoring.inputs import ScoringError, load
from scoring.paths import CONFIGURATIONS, LENIENT, PROJECT_ROOT, Paths
from scoring.tables import table3_headline, table4_lenient, table5_baselines

# One of everything: TP, FP, TN, an abstention, a missing prediction, FN.
MIXED = {"r3": "malicious", "t0": "malicious", "r4": "benign", "t1": "abstain", "r6": "benign"}


@pytest.fixture
def world(tmp_path) -> World:
    w = World(tmp_path)
    w.write_decisions()
    for name in CONFIGURATIONS + LENIENT:
        w.write_predictions(name, MIXED)
    return w


def headline(world, name="full"):
    return table3_headline(load(world.paths, "test", world.paths.decisions / "t4-fixture-000000000000"))["rows"][name]


# ---- M1-M4 by hand --------------------------------------------------------------------------

def test_counts_by_hand(world):
    row = headline(world)
    assert (row["alerts"], row["covered"], row["abstained"], row["missing_predictions"]) == (6, 4, 1, 1)
    assert row["confusion_on_covered"] == {"tp": 1, "fp": 1, "tn": 1, "fn": 1}
    assert row["errors_including_missing"] == 3          # FP, FN and the missing r5


def test_rates_carry_numerator_and_denominator(world):
    r = headline(world)["rates"]
    assert r["coverage"] == {"value": 0.6667, "numerator": 4, "denominator": 6}
    assert r["precision"] == {"value": 0.5, "numerator": 1, "denominator": 2}
    assert r["benign_precision"] == {"value": 0.5, "numerator": 1, "denominator": 2}      # M2
    assert r["recall_covered"] == {"value": 0.5, "numerator": 1, "denominator": 2}
    assert r["recall_overall"] == {"value": 0.25, "numerator": 1, "denominator": 4}
    assert r["selective_risk"] == {"value": 0.5, "numerator": 2, "denominator": 4}


def test_m4_a_configuration_that_covers_nothing_has_undefined_precision(world):
    world.write_predictions("full", {n: "abstain" for n in ("r3", "t0", "r4", "t1", "r5", "r6")})
    r = headline(world)["rates"]
    assert r["precision"] == {"value": None, "numerator": 0, "denominator": 0}
    assert r["benign_precision"] == {"value": None, "numerator": 0, "denominator": 0}
    assert r["coverage"]["value"] == 0.0                 # coverage is defined: 0 of 6


def test_f1_is_not_in_the_row(world):
    row = headline(world)
    assert "f1_covered" not in row and "f1_covered" not in row["rates"]      # M6


def test_a_missing_prediction_is_an_error_not_an_abstention(world):
    row = headline(world)
    assert row["abstained"] == 1                         # t1 only; r5 is not counted here
    assert row["missing_predictions"] == 1


def test_an_absent_file_means_every_alert_is_missing(world):
    (world.paths.decisions / "t4-fixture-000000000000" / "predictions-full.jsonl").unlink()
    row = headline(world)
    assert row["missing_predictions"] == 6 and row["errors_including_missing"] == 6
    assert row["rates"]["coverage"]["value"] == 0.0


# ---- E4, E5 ---------------------------------------------------------------------------------

def test_e5_a_file_carrying_another_configuration_is_refused(world):
    world.write_predictions("full", MIXED, config="verified")
    with pytest.raises(ScoringError, match="E5"):
        headline(world)


def test_predictions_outside_the_split_are_ignored(world):
    world.write_predictions("full", {**MIXED, "r0": "malicious", "r7": "malicious"})
    assert headline(world)["confusion_on_covered"] == {"tp": 1, "fp": 1, "tn": 1, "fn": 1}


def test_e4_every_prediction_file_is_hashed(world):
    table = table3_headline(load(world.paths, "test", world.paths.decisions / "t4-fixture-000000000000"))
    assert set(table["prediction_sha256"]) == {f"predictions-{c}.jsonl" for c in CONFIGURATIONS}
    assert all(len(h) == 64 for h in table["prediction_sha256"].values())


# ---- M5 -------------------------------------------------------------------------------------

def test_intervals_are_the_scorers_own_and_reproduce(world):
    first, second = headline(world)["ci95"], headline(world)["ci95"]
    assert first == second
    assert set(first) == {"precision", "benign_precision", "recall_covered", "coverage"}
    low, high = first["coverage"]["low"], first["coverage"]["high"]
    assert 0.0 <= low <= 0.6667 <= high <= 1.0


def test_an_interval_that_cannot_be_estimated_is_none(world):
    world.write_predictions("full", {n: "abstain" for n in ("r3", "t0", "r4", "t1", "r5", "r6")})
    assert headline(world)["ci95"]["precision"] is None


def test_the_row_matches_corpus_score_run_on_the_same_file(world, monkeypatch):
    """Scoring spec Section 9.2: every figure re-derives from score() on the prediction file."""
    monkeypatch.setattr(corpus_score, "REAL_PATH", world.paths.real)
    monkeypatch.setattr(corpus_score, "LOOKALIKE_PATH", world.paths.lookalike)
    monkeypatch.setattr(corpus_score, "LABELS_PATH", world.paths.labels)
    path = world.paths.decisions / "t4-fixture-000000000000" / "predictions-full.jsonl"
    report = corpus_score.score(path, "test")
    row = headline(world)
    assert row["rates"]["precision"]["value"] == report["overall"]["precision"]
    assert row["confusion_on_covered"] == report["overall"]["confusion_on_covered"]
    ci = report["confidence_intervals"]["precision"]
    assert (row["ci95"]["precision"]["low"], row["ci95"]["precision"]["high"]) == (ci["ci95_low"], ci["ci95_high"])


# ---- Table 4 --------------------------------------------------------------------------------

def test_table4_is_secondary_and_names_what_it_varies(world):
    table = table4_lenient(load(world.paths, "test", world.paths.decisions / "t4-fixture-000000000000"))
    assert table["secondary"] is True
    assert table["varies"] == {"verified-lenient": "verified", "full-lenient": "full"}
    assert set(table["rows"]) == set(LENIENT)


# ---- Table 5 --------------------------------------------------------------------------------

def test_table5_baselines_by_arithmetic(world):
    rows = table5_baselines(load(world.paths, "test"))["rows"]
    everything = rows["all-malicious"]["rates"]
    assert everything["precision"] == {"value": 0.6667, "numerator": 4, "denominator": 6}
    assert everything["coverage"]["value"] == 1.0
    assert rows["all-benign"]["rates"]["benign_precision"] == {"value": 0.3333, "numerator": 2, "denominator": 6}
    assert rows["always-abstain"]["rates"]["coverage"]["value"] == 0.0
    assert rows["always-abstain"]["missing_predictions"] == 0      # an abstention is not missing
    assert set(rows) == {"all-malicious", "all-benign", "always-abstain", "random", "rule-severity"}


def test_table5_matches_corpus_baselines_order_and_seed(world):
    from corpus import baselines
    loaded = load(world.paths, "test")
    table = table5_baselines(loaded)
    direct = {p["alert_id"]: p for p in baselines.predict("random", list(loaded.alerts.values()))}
    assert table["rows"]["random"] == measure.row(loaded, direct)


def test_the_split_keeps_file_order(world):
    ids = list(load(world.paths, "test").alerts)
    assert ids == [world.id[n] for n in ("r3", "r4", "r5", "r6", "t0", "t1")]


# ---- rule D2 --------------------------------------------------------------------------------

def test_nothing_here_opens_the_real_label_file(world):
    real_labels = str(Paths(PROJECT_ROOT).labels.resolve())
    opened = []
    sys.addaudithook(lambda event, args: opened.append(args[0])
                     if event == "open" and args and str(args[0]) == real_labels else None)
    loaded = load(world.paths, "test", world.paths.decisions / "t4-fixture-000000000000")
    table3_headline(loaded), table4_lenient(loaded), table5_baselines(loaded)
    assert opened == []
