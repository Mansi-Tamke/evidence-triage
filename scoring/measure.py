"""One row of Tables 3-5: every quantity of scoring spec Section 5 for one set of predictions.

Nothing here defines a metric of its own except M2, and even M2 is a ratio of two counts
corpus/score.py produces. Everything else is corpus/score.py's, called as a library (rule E1):
  build_outcomes, metrics, confusion, bootstrap_interval, read_predictions.

  M1  corpus/score.py's metrics, as it defines them (F1 dropped from the row: M6)
  M2  benign-decision precision = TN / (TN + FN)
  M3  every rate carries its numerator and denominator
  M4  a zero denominator gives value None, rendered "undefined (0 / 0)" - never 0 or 1
  M5  95% bootstrap intervals from score.bootstrap_interval (2,000 resamples, its seed) for
      precision, benign-decision precision, recall on covered alerts and coverage
"""

from __future__ import annotations

import hashlib
from pathlib import Path

from corpus import score as corpus_score

from scoring.inputs import Inputs, ScoringError

ROUND = 4                        # corpus/score.py rounds every ratio to 4 places


def ratio(numerator: int, denominator: int) -> dict:
    """M3 and M4 in one object."""
    value = round(numerator / denominator, ROUND) if denominator else None
    return {"value": value, "numerator": numerator, "denominator": denominator}


def benign_precision(outcomes: list) -> float | None:
    counts = corpus_score.confusion(outcomes)
    denominator = counts["tn"] + counts["fn"]
    return round(counts["tn"] / denominator, ROUND) if denominator else None


# M5: the statistics, each a function of a list of outcomes, as bootstrap_interval wants.
INTERVAL_STATISTICS = {
    "precision": lambda o: corpus_score.metrics(o)["precision"],
    "benign_precision": benign_precision,
    "recall_covered": lambda o: corpus_score.metrics(o)["recall_covered"],
    "coverage": lambda o: corpus_score.metrics(o)["coverage"],
}


def read_prediction_file(path: Path, expected_config: str) -> tuple[dict[str, dict], str | None]:
    """E4 and E5. Returns the predictions and the file's SHA-256, or ({}, None) when the file is
    absent - legitimate only when every record of that configuration failed, which PRE5 checks.
    corpus/score.py's own reader validates every decision value."""
    if not path.is_file():
        return {}, None
    predictions = corpus_score.read_predictions(path)
    wrong = sorted({str(p.get("config")) for p in predictions.values()} - {expected_config})
    if wrong:
        raise ScoringError(f"E5: {path.name} carries config {wrong[0]!r}, "
                           f"expected {expected_config!r}")
    return predictions, hashlib.sha256(path.read_bytes()).hexdigest()


def outcomes_for(inputs: Inputs, predictions: dict[str, dict]) -> list:
    """corpus/score.py's own join of predictions to truth, on this split's alerts only.
    A missing prediction becomes decision "missing" - an error, never an abstention (E4)."""
    outcomes = corpus_score.build_outcomes(list(inputs.alerts.values()), inputs.labels,
                                           predictions, inputs.split)
    if len(outcomes) != len(inputs.alerts):
        raise ScoringError(f"{len(inputs.alerts) - len(outcomes)} alert(s) in {inputs.split} "
                           "were dropped by the join")
    if {o.alert_id for o in outcomes} & inputs.quarantined:
        raise ScoringError("E3: a quarantined alert reached the scorer")
    return outcomes


def row(inputs: Inputs, predictions: dict[str, dict], intervals: bool = True) -> dict:
    return row_from_outcomes(outcomes_for(inputs, predictions), intervals)


def row_from_outcomes(outcomes: list, intervals: bool = True) -> dict:
    """M1-M4 for any list of outcomes (a whole split, or one slice of it for Table 8), and the
    M5 intervals when asked for. Tables 3-5 ask; Table 8's slices do not (spec Table 8)."""
    m = corpus_score.metrics(outcomes)
    c = m["confusion_on_covered"]
    tp, fp, tn, fn = c["tp"], c["fp"], c["tn"], c["fn"]
    covered, alerts = m["covered"], m["alerts"]
    malicious_total = sum(1 for o in outcomes if o.truth == corpus_score.POSITIVE)

    rates = {
        "coverage": ratio(covered, alerts),
        "abstention_rate": ratio(m["abstained"], alerts),
        "precision": ratio(tp, tp + fp),
        "benign_precision": ratio(tn, tn + fn),                       # M2
        "recall_covered": ratio(tp, tp + fn),
        "recall_overall": ratio(tp, malicious_total),
        "false_positive_rate": ratio(fp, fp + tn),
        "selective_risk": ratio(fp + fn, covered),
    }
    # Our ratios are rebuilt from score.py's counts; they must equal score.py's own values.
    for name in ("coverage", "abstention_rate", "precision", "recall_covered", "recall_overall",
                 "false_positive_rate", "selective_risk"):
        if rates[name]["value"] != m[name]:
            raise ScoringError(f"{name}: {rates[name]['value']} from counts, "
                               f"{m[name]} from corpus/score.py")

    result = {
        "alerts": alerts,
        "covered": covered,
        "abstained": m["abstained"],
        "missing_predictions": m["missing_predictions"],
        "confusion_on_covered": {"tp": tp, "fp": fp, "tn": tn, "fn": fn},
        "errors_including_missing": m["errors_including_missing"],
        "rates": rates,
    }
    if intervals:
        ci95 = {}
        for name, statistic in INTERVAL_STATISTICS.items():
            interval = corpus_score.bootstrap_interval(outcomes, statistic)
            ci95[name] = ({"low": interval["ci95_low"], "high": interval["ci95_high"]}
                          if interval else None)                       # None: not estimable
        result["ci95"] = ci95
        result["bootstrap"] = {"samples": corpus_score.BOOTSTRAP_SAMPLES,
                               "seed": corpus_score.BOOTSTRAP_SEED}
    return result
