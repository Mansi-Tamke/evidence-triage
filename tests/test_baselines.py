"""Tests for corpus.baselines - the baselines themselves and the scorer calibration."""

from __future__ import annotations

from corpus import baselines


def alert(alert_id: str, level: str = "high") -> dict:
    return {"alert_id": alert_id, "origin": "real",
            "rule": {"rule_id": "r1", "title": "Rule", "level": level, "tags": []},
            "timestamp": "2020-10-18T19:50:09Z", "host": "h", "user": "u",
            "event": {"CommandLine": alert_id},
            "provenance": {"dataset": "d", "source_file": "f", "record_index": 0,
                           "template_id": None, "derived_from": None}}


def overall(**fields) -> dict:
    base = {"coverage": 1.0, "recall_covered": 1.0, "recall_overall": 1.0, "precision": 0.5,
            "abstention_rate": 0.0, "missing_predictions": 0,
            "confusion_on_covered": {"tp": 5, "fp": 5, "tn": 0, "fn": 0}}
    base.update(fields)
    return {"overall": base}


def reports(**overrides) -> dict:
    built = {
        "all-malicious": overall(),
        "all-benign": overall(precision=None, recall_covered=0.0, recall_overall=0.0,
                              confusion_on_covered={"tp": 0, "fp": 0, "tn": 5, "fn": 5}),
        "always-abstain": overall(coverage=0.0, abstention_rate=1.0, precision=None,
                                  recall_covered=None, recall_overall=0.0,
                                  confusion_on_covered={"tp": 0, "fp": 0, "tn": 0, "fn": 0}),
        "random": overall(precision=0.5),
        "rule-severity": overall(precision=0.5),
    }
    for name, changes in overrides.items():
        built[name.replace("_", "-")] = overall(**changes)
    return built


# ---- the baselines themselves -------------------------------------------------

def test_every_baseline_answers_every_alert():
    alerts = [alert(f"A-{n:012d}") for n in range(7)]
    for name in baselines.BASELINES:
        rows = baselines.predict(name, alerts)
        assert len(rows) == len(alerts)
        assert {row["alert_id"] for row in rows} == {a["alert_id"] for a in alerts}
        assert {row["config"] for row in rows} == {name}


def test_the_extremes_do_what_their_names_say():
    alerts = [alert("A-000000000001"), alert("A-000000000002")]
    assert {r["decision"] for r in baselines.predict("all-malicious", alerts)} == {"malicious"}
    assert {r["decision"] for r in baselines.predict("all-benign", alerts)} == {"benign"}
    assert {r["decision"] for r in baselines.predict("always-abstain", alerts)} == {"abstain"}


def test_the_rule_severity_baseline_escalates_only_high_and_critical():
    alerts = [alert("A-000000000001", "critical"), alert("A-000000000002", "high"),
              alert("A-000000000003", "medium"), alert("A-000000000004", "low")]
    decisions = {r["alert_id"]: r["decision"] for r in baselines.predict("rule-severity", alerts)}
    assert decisions == {"A-000000000001": "malicious", "A-000000000002": "malicious",
                         "A-000000000003": "benign", "A-000000000004": "benign"}


def test_the_random_baseline_is_seeded_so_results_reproduce():
    alerts = [alert(f"A-{n:012d}") for n in range(50)]
    first = baselines.predict("random", alerts)
    second = baselines.predict("random", alerts)
    assert first == second
    assert {r["decision"] for r in first} == {"malicious", "benign"}


def test_an_unknown_baseline_is_refused():
    try:
        baselines.predict("wishful-thinking", [alert("A-000000000001")])
    except ValueError as exc:
        assert "unknown baseline" in str(exc)
    else:
        raise AssertionError("an unknown baseline should not silently produce predictions")


# ---- calibration of the scorer ------------------------------------------------

def test_a_correct_scorer_passes_every_calibration_check():
    checks = baselines.calibration_checks(reports(), malicious_share=0.5)
    assert checks and all(check["ok"] for check in checks)


def test_calibration_catches_a_scorer_that_counts_abstentions_as_answers():
    broken = reports(always_abstain={"coverage": 1.0, "abstention_rate": 0.0, "precision": 0.5,
                                     "recall_covered": 0.5, "recall_overall": 0.5,
                                     "confusion_on_covered": {"tp": 5, "fp": 5, "tn": 0, "fn": 0}})
    failed = [c for c in baselines.calibration_checks(broken, 0.5) if not c["ok"]]
    assert any("coverage 0.0" in c["expectation"] for c in failed)


def test_calibration_catches_precision_reported_as_zero_instead_of_undefined():
    broken = reports(all_benign={"precision": 0.0, "recall_covered": 0.0, "recall_overall": 0.0,
                                 "confusion_on_covered": {"tp": 0, "fp": 0, "tn": 5, "fn": 5}})
    failed = [c for c in baselines.calibration_checks(broken, 0.5) if not c["ok"]]
    assert any("undefined" in c["expectation"] for c in failed)


def test_calibration_catches_a_precision_that_does_not_match_the_class_balance():
    failed = [c for c in baselines.calibration_checks(reports(), malicious_share=0.8) if not c["ok"]]
    assert any("malicious share" in c["expectation"] for c in failed)


def test_calibration_catches_a_baseline_that_skipped_alerts():
    broken = reports(random={"precision": 0.5, "missing_predictions": 3})
    failed = [c for c in baselines.calibration_checks(broken, 0.5) if not c["ok"]]
    assert any("answered every alert" in c["expectation"] for c in failed)