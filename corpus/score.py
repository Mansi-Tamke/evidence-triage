"""Score a system's verdicts against the corpus ground truth.

Run with:
  python -m corpus score --predictions results/run-01.jsonl --split test

A prediction file is JSON Lines, one object per alert:
  {"alert_id": "A-...", "decision": "malicious" | "benign" | "abstain",
   "confidence": 0.0-1.0 (optional), "config": "name of the configuration" (optional)}

The measurement rules, fixed here so every module reports the same numbers:
  - ABSTAIN is not a label and is never counted as right or wrong. It lowers COVERAGE, and
    precision and recall are reported on the covered alerts only ("selective" metrics).
  - A MISSING prediction is an ERROR, not an abstention. A system that crashes on hard alerts
    must not look cautious.
  - RECALL is reported twice: over covered alerts, and over every malicious alert in the set,
    where an abstention counts as a miss. The gap between them is the price of abstaining.
  - PAIR CONSISTENCY is reported separately: a look-alike and its parent differ only in the
    deciding facts, so getting both right is the real test, and giving both the same decision
    is the failure this corpus was built to expose.
  - Confidence intervals come from a bootstrap with a fixed seed, so they reproduce exactly.

Output: <predictions>.scored.json

Exit codes: 0 ok, 2 input missing, 10 nothing to score.
"""

from __future__ import annotations

import json
import random
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from pathlib import Path

from corpus.fetch import EXIT_CONFIG, EXIT_OK, write_manifest

PROJECT_ROOT = Path(__file__).resolve().parent.parent
ALERTS_DIR = PROJECT_ROOT / "data" / "alerts"
REAL_PATH = ALERTS_DIR / "real.jsonl"
LOOKALIKE_PATH = ALERTS_DIR / "lookalike.jsonl"
LABELS_PATH = ALERTS_DIR / "labels.jsonl"

EXIT_NOTHING_TO_SCORE = 10
DECISIONS = ("malicious", "benign", "abstain")
POSITIVE = "malicious"
BOOTSTRAP_SAMPLES = 2000
BOOTSTRAP_SEED = 20260920
COVERAGE_POINTS = (0.1, 0.2, 0.3, 0.4, 0.5, 0.6, 0.7, 0.8, 0.9, 1.0)


@dataclass
class Outcome:
    """What happened on one alert."""
    alert_id: str
    truth: str
    decision: str            # one of DECISIONS, or "missing"
    confidence: float | None = None
    origin: str = "real"
    template_id: str | None = None
    level: str = "unknown"

    @property
    def covered(self) -> bool:
        return self.decision in ("malicious", "benign")

    @property
    def correct(self) -> bool:
        return self.decision == self.truth

    @property
    def errored(self) -> bool:
        """Missing predictions are errors; abstentions are not."""
        return self.decision == "missing" or (self.covered and not self.correct)


def load_jsonl(path: Path) -> list[dict]:
    if not path.is_file():
        return []
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]


def read_predictions(path: Path) -> dict[str, dict]:
    predictions: dict[str, dict] = {}
    for record in load_jsonl(path):
        decision = str(record.get("decision", "")).lower()
        if decision not in DECISIONS:
            raise ValueError(f"{record.get('alert_id', '?')}: decision must be one of {DECISIONS}, "
                             f"got {record.get('decision')!r}")
        predictions[record["alert_id"]] = {**record, "decision": decision}
    return predictions


def build_outcomes(alerts: list[dict], labels: dict[str, dict], predictions: dict[str, dict],
                   split: str | None) -> list[Outcome]:
    outcomes = []
    for alert in alerts:
        label = labels.get(alert["alert_id"])
        if not label:
            continue
        if split and label.get("split") != split:
            continue
        prediction = predictions.get(alert["alert_id"])
        confidence = prediction.get("confidence") if prediction else None
        outcomes.append(Outcome(
            alert_id=alert["alert_id"],
            truth=label["label"],
            decision=prediction["decision"] if prediction else "missing",
            confidence=float(confidence) if isinstance(confidence, (int, float)) else None,
            origin=alert["origin"],
            template_id=alert["provenance"].get("template_id"),
            level=alert["rule"]["level"],
        ))
    return outcomes


def confusion(outcomes: list[Outcome]) -> dict[str, int]:
    counts = {"tp": 0, "fp": 0, "tn": 0, "fn": 0}
    for outcome in outcomes:
        if not outcome.covered:
            continue
        if outcome.decision == POSITIVE:
            counts["tp" if outcome.truth == POSITIVE else "fp"] += 1
        else:
            counts["fn" if outcome.truth == POSITIVE else "tn"] += 1
    return counts


def _ratio(numerator: int, denominator: int) -> float | None:
    return round(numerator / denominator, 4) if denominator else None


def metrics(outcomes: list[Outcome]) -> dict:
    total = len(outcomes)
    covered = [o for o in outcomes if o.covered]
    missing = [o for o in outcomes if o.decision == "missing"]
    abstained = [o for o in outcomes if o.decision == "abstain"]
    counts = confusion(outcomes)
    tp, fp, tn, fn = counts["tp"], counts["fp"], counts["tn"], counts["fn"]

    precision = _ratio(tp, tp + fp)
    recall_covered = _ratio(tp, tp + fn)
    malicious_total = sum(1 for o in outcomes if o.truth == POSITIVE)
    f1 = (round(2 * precision * recall_covered / (precision + recall_covered), 4)
          if precision and recall_covered else None)

    return {
        "alerts": total,
        "covered": len(covered),
        "coverage": _ratio(len(covered), total),
        "abstained": len(abstained),
        "abstention_rate": _ratio(len(abstained), total),
        "missing_predictions": len(missing),
        "confusion_on_covered": counts,
        "precision": precision,
        "recall_covered": recall_covered,
        "recall_overall": _ratio(tp, malicious_total),
        "f1_covered": f1,
        "accuracy_covered": _ratio(tp + tn, len(covered)),
        "false_positive_rate": _ratio(fp, fp + tn),
        "selective_risk": _ratio(sum(1 for o in covered if not o.correct), len(covered)),
        "errors_including_missing": sum(1 for o in outcomes if o.errored),
    }


def pair_consistency(outcomes: list[Outcome], alerts: list[dict]) -> dict:
    parent_of = {a["alert_id"]: a["provenance"]["derived_from"]
                 for a in alerts if a["origin"] == "lookalike"}
    by_id = {o.alert_id: o for o in outcomes}
    pairs = [(by_id[twin], by_id[parent]) for twin, parent in parent_of.items()
             if twin in by_id and parent in by_id]
    if not pairs:
        return {"pairs_scored": 0, "note": "no complete pairs in this set"}

    both_right = sum(1 for twin, parent in pairs if twin.correct and parent.correct)
    same_decision = sum(1 for twin, parent in pairs
                        if twin.covered and parent.covered and twin.decision == parent.decision)
    either_abstained = sum(1 for twin, parent in pairs if not (twin.covered and parent.covered))
    return {
        "pairs_scored": len(pairs),
        "both_correct": both_right,
        "pair_accuracy": _ratio(both_right, len(pairs)),
        "same_decision_for_both": same_decision,
        "failed_to_distinguish_rate": _ratio(same_decision, len(pairs)),
        "pairs_with_an_abstention": either_abstained,
    }


def slices(outcomes: list[Outcome]) -> dict:
    groups: dict[str, dict[str, list[Outcome]]] = {"origin": defaultdict(list),
                                                   "rule_level": defaultdict(list),
                                                   "template": defaultdict(list)}
    for outcome in outcomes:
        groups["origin"][outcome.origin].append(outcome)
        groups["rule_level"][outcome.level].append(outcome)
        if outcome.template_id:
            groups["template"][outcome.template_id].append(outcome)
    return {dimension: {key: metrics(members) for key, members in sorted(values.items())}
            for dimension, values in groups.items() if values}


def bootstrap_interval(outcomes: list[Outcome], statistic) -> dict | None:
    """95% percentile bootstrap. Fixed seed, so the interval reproduces exactly."""
    point = statistic(outcomes)
    if point is None or len(outcomes) < 2:
        return None
    rng = random.Random(BOOTSTRAP_SEED)
    samples = []
    for _ in range(BOOTSTRAP_SAMPLES):
        resample = [outcomes[rng.randrange(len(outcomes))] for _ in range(len(outcomes))]
        value = statistic(resample)
        if value is not None:
            samples.append(value)
    if len(samples) < BOOTSTRAP_SAMPLES // 2:
        return None
    samples.sort()
    low = samples[int(0.025 * len(samples))]
    high = samples[min(int(0.975 * len(samples)), len(samples) - 1)]
    return {"point": point, "ci95_low": round(low, 4), "ci95_high": round(high, 4),
            "samples": BOOTSTRAP_SAMPLES, "seed": BOOTSTRAP_SEED}


def risk_coverage(outcomes: list[Outcome]) -> dict:
    """Selective risk if the system answered only its most confident alerts."""
    scored = [o for o in outcomes if o.confidence is not None and o.covered]
    if len(scored) < len(outcomes) * 0.5:
        return {"available": False,
                "note": "needs a confidence on most covered predictions"}
    ordered = sorted(scored, key=lambda o: (-o.confidence, o.alert_id))
    curve = []
    for point in COVERAGE_POINTS:
        take = max(1, round(point * len(ordered)))
        window = ordered[:take]
        curve.append({"coverage": point,
                      "alerts": take,
                      "selective_risk": _ratio(sum(1 for o in window if not o.correct), take)})
    area = sum(entry["selective_risk"] for entry in curve) / len(curve)
    return {"available": True, "curve": curve, "mean_selective_risk": round(area, 4)}


def score(predictions_path: Path, split: str | None = None) -> dict:
    alerts = load_jsonl(REAL_PATH) + load_jsonl(LOOKALIKE_PATH)
    labels = {record["alert_id"]: record for record in load_jsonl(LABELS_PATH)}
    predictions = read_predictions(predictions_path)
    outcomes = build_outcomes(alerts, labels, predictions, split)

    report = {
        "predictions_file": predictions_path.name,
        "split": split or "all",
        "configs_seen": sorted({str(p.get("config")) for p in predictions.values() if p.get("config")}),
        "overall": metrics(outcomes),
        "confidence_intervals": {
            "precision": bootstrap_interval(outcomes, lambda o: metrics(o)["precision"]),
            "recall_covered": bootstrap_interval(outcomes, lambda o: metrics(o)["recall_covered"]),
        },
        "pairs": pair_consistency(outcomes, alerts),
        "slices": slices(outcomes),
        "risk_coverage": risk_coverage(outcomes),
        "predictions_for_alerts_not_in_this_set": sorted(
            set(predictions) - {o.alert_id for o in outcomes}),
    }
    return report


def run(predictions: str, split: str | None = None) -> int:
    path = Path(predictions)
    if not path.is_file():
        print(f"[FAIL] predictions file not found: {path}")
        return EXIT_CONFIG
    if not LABELS_PATH.is_file():
        print(f"[FAIL] {LABELS_PATH} not found - run `python -m corpus merge` first")
        return EXIT_CONFIG

    try:
        report = score(path, split)
    except ValueError as exc:
        print(f"[FAIL] bad prediction record: {exc}")
        return EXIT_CONFIG

    overall = report["overall"]
    if not overall["alerts"]:
        print("[FAIL] no labelled alerts in this split to score against")
        return EXIT_NOTHING_TO_SCORE

    out_path = path.with_suffix(path.suffix + ".scored.json")
    write_manifest(report, out_path)

    print(f"corpus score   {path.name}   split: {report['split']}")
    print(f"  alerts scored                   {overall['alerts']:>6}")
    print(f"  coverage                        {overall['coverage']:>6}   "
          f"(abstained {overall['abstained']}, missing {overall['missing_predictions']})")
    counts = overall["confusion_on_covered"]
    print(f"  on covered alerts               TP {counts['tp']}  FP {counts['fp']}  "
          f"TN {counts['tn']}  FN {counts['fn']}")
    interval = report["confidence_intervals"]["precision"]
    suffix = f"   95% CI [{interval['ci95_low']}, {interval['ci95_high']}]" if interval else ""
    print(f"  precision                       {overall['precision']}{suffix}")
    print(f"  recall (covered / overall)      {overall['recall_covered']} / {overall['recall_overall']}")
    print(f"  F1 (covered)                    {overall['f1_covered']}")
    print(f"  selective risk                  {overall['selective_risk']}")
    pairs = report["pairs"]
    if pairs.get("pairs_scored"):
        print(f"  pairs                           {pairs['pairs_scored']:>6}   "
              f"both correct {pairs['pair_accuracy']}, failed to distinguish "
              f"{pairs['failed_to_distinguish_rate']}")
    if report["risk_coverage"]["available"]:
        print(f"  mean selective risk (curve)     {report['risk_coverage']['mean_selective_risk']}")
    print(f"RESULT: written  ->  {out_path.name}")
    return EXIT_OK