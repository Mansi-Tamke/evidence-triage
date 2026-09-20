"""Tests for corpus.score - the measurement rules, on hand-computed cases."""

from __future__ import annotations

import json

import pytest

from corpus import score
from corpus.score import Outcome


def outcome(truth="malicious", decision="malicious", confidence=None, origin="real",
            alert_id=None, template=None, level="high") -> Outcome:
    return Outcome(alert_id=alert_id or f"A-{abs(hash((truth, decision, confidence, origin, template))) % 10**12:012d}",
                   truth=truth, decision=decision, confidence=confidence, origin=origin,
                   template_id=template, level=level)


def alert(alert_id: str, origin="real", parent=None) -> dict:
    return {"alert_id": alert_id, "origin": origin,
            "rule": {"rule_id": "r1", "title": "Rule", "level": "high", "tags": []},
            "timestamp": "2020-10-18T19:50:09Z", "host": "h", "user": "u",
            "event": {"CommandLine": alert_id},
            "provenance": {"dataset": "d", "source_file": "f", "record_index": 0,
                           "template_id": "LT-01" if origin == "lookalike" else None,
                           "derived_from": parent}}


def label(alert_id: str, value="malicious", split="test") -> dict:
    return {"alert_id": alert_id, "label": value, "label_source": "manual_review",
            "rationale": "Protocol R3: decided from the command line and its parent",
            "attack_techniques": [], "pair_id": None, "split": split,
            "labelled_by": "mansi", "labelled_at": "2026-09-19T00:00:00Z"}


# ---- confusion and the basic rates -------------------------------------------

def test_confusion_counts_are_hand_checkable():
    outcomes = ([outcome("malicious", "malicious")] * 3      # 3 TP
                + [outcome("benign", "malicious")] * 1       # 1 FP
                + [outcome("benign", "benign")] * 4          # 4 TN
                + [outcome("malicious", "benign")] * 2)      # 2 FN
    assert score.confusion(outcomes) == {"tp": 3, "fp": 1, "tn": 4, "fn": 2}
    result = score.metrics(outcomes)
    assert result["precision"] == 0.75          # 3 / 4
    assert result["recall_covered"] == 0.6      # 3 / 5
    assert result["accuracy_covered"] == 0.7    # 7 / 10
    assert result["false_positive_rate"] == 0.2  # 1 / 5


def test_abstention_lowers_coverage_and_never_counts_as_right_or_wrong():
    outcomes = [outcome("malicious", "malicious"), outcome("malicious", "abstain"),
                outcome("benign", "abstain"), outcome("benign", "benign")]
    result = score.metrics(outcomes)
    assert result["coverage"] == 0.5 and result["abstention_rate"] == 0.5
    assert result["confusion_on_covered"] == {"tp": 1, "fp": 0, "tn": 1, "fn": 0}
    assert result["precision"] == 1.0
    assert result["recall_covered"] == 1.0      # perfect on what it answered
    assert result["recall_overall"] == 0.5      # but it missed half the malicious alerts


def test_a_missing_prediction_is_an_error_not_an_abstention():
    outcomes = [outcome("malicious", "missing"), outcome("malicious", "malicious")]
    result = score.metrics(outcomes)
    assert result["missing_predictions"] == 1
    assert result["abstained"] == 0
    assert result["errors_including_missing"] == 1
    assert result["recall_overall"] == 0.5


def test_a_system_that_answers_nothing_has_no_precision():
    outcomes = [outcome("malicious", "abstain"), outcome("benign", "abstain")]
    result = score.metrics(outcomes)
    assert result["coverage"] == 0.0 and result["precision"] is None
    assert result["selective_risk"] is None


def test_never_saying_malicious_leaves_precision_undefined_not_zero():
    outcomes = [outcome("malicious", "benign"), outcome("benign", "benign")]
    result = score.metrics(outcomes)
    assert result["precision"] is None and result["recall_covered"] == 0.0


# ---- pairs -------------------------------------------------------------------

def test_pair_metrics_separate_getting_both_right_from_guessing_one_way():
    alerts = [alert("A-000000000001"), alert("A-000000000002", "lookalike", "A-000000000001"),
              alert("A-000000000003"), alert("A-000000000004", "lookalike", "A-000000000003")]
    outcomes = [
        outcome("malicious", "malicious", alert_id="A-000000000001"),
        outcome("benign", "benign", alert_id="A-000000000002"),        # pair 1: both right
        outcome("malicious", "malicious", alert_id="A-000000000003"),
        outcome("benign", "malicious", alert_id="A-000000000004"),     # pair 2: same call twice
    ]
    pairs = score.pair_consistency(outcomes, alerts)
    assert pairs["pairs_scored"] == 2
    assert pairs["pair_accuracy"] == 0.5
    assert pairs["failed_to_distinguish_rate"] == 0.5


def test_pairs_with_an_abstention_are_counted_separately():
    alerts = [alert("A-000000000001"), alert("A-000000000002", "lookalike", "A-000000000001")]
    outcomes = [outcome("malicious", "abstain", alert_id="A-000000000001"),
                outcome("benign", "benign", alert_id="A-000000000002")]
    pairs = score.pair_consistency(outcomes, alerts)
    assert pairs["pairs_with_an_abstention"] == 1 and pairs["both_correct"] == 0


# ---- slices ------------------------------------------------------------------

def test_slices_report_real_and_lookalike_separately():
    outcomes = [outcome("malicious", "malicious", origin="real"),
                outcome("benign", "malicious", origin="lookalike", template="LT-01")]
    result = score.slices(outcomes)
    assert result["origin"]["real"]["precision"] == 1.0
    assert result["origin"]["lookalike"]["precision"] == 0.0
    assert "LT-01" in result["template"]


# ---- intervals and curves ----------------------------------------------------

def test_bootstrap_is_deterministic_and_brackets_the_point_estimate():
    outcomes = [outcome("malicious", "malicious") for _ in range(15)] + \
               [outcome("benign", "malicious", alert_id=f"A-{n:012d}") for n in range(5)]
    first = score.bootstrap_interval(outcomes, lambda o: score.metrics(o)["precision"])
    second = score.bootstrap_interval(outcomes, lambda o: score.metrics(o)["precision"])
    assert first == second
    assert first["ci95_low"] <= first["point"] <= first["ci95_high"]


def test_risk_coverage_needs_confidences():
    outcomes = [outcome("malicious", "malicious") for _ in range(4)]
    assert score.risk_coverage(outcomes)["available"] is False


def test_risk_coverage_puts_confident_answers_first():
    # The three wrong answers are the least confident, so risk at low coverage is 0.
    outcomes = ([outcome("malicious", "malicious", confidence=0.9, alert_id=f"A-{n:012d}") for n in range(7)]
                + [outcome("benign", "malicious", confidence=0.2, alert_id=f"B-{n:012d}") for n in range(3)])
    curve = score.risk_coverage(outcomes)
    assert curve["available"] is True
    assert curve["curve"][0]["selective_risk"] == 0.0
    assert curve["curve"][-1]["selective_risk"] == 0.3


# ---- reading predictions -----------------------------------------------------

def test_an_unknown_decision_is_rejected(tmp_path):
    path = tmp_path / "p.jsonl"
    path.write_text(json.dumps({"alert_id": "A-000000000001", "decision": "maybe"}) + "\n",
                    encoding="utf-8")
    with pytest.raises(ValueError, match="decision must be one of"):
        score.read_predictions(path)


def test_predictions_are_matched_to_the_requested_split_only():
    alerts = [alert("A-000000000001"), alert("A-000000000002")]
    labels = {"A-000000000001": label("A-000000000001", split="test"),
              "A-000000000002": label("A-000000000002", split="dev")}
    predictions = {"A-000000000001": {"decision": "malicious"},
                   "A-000000000002": {"decision": "benign"}}
    outcomes = score.build_outcomes(alerts, labels, predictions, "test")
    assert [o.alert_id for o in outcomes] == ["A-000000000001"]


def test_an_alert_with_no_prediction_still_appears_as_missing():
    alerts = [alert("A-000000000001")]
    labels = {"A-000000000001": label("A-000000000001")}
    outcomes = score.build_outcomes(alerts, labels, {}, None)
    assert outcomes[0].decision == "missing" and outcomes[0].errored