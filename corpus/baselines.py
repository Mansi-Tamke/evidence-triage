"""Trivial baselines, and a calibration check that the scorer reports them correctly.

Run with:
  python -m corpus baselines --split test

Two jobs in one command:

1. BASELINES to compare every later system against:
     all-malicious      escalate everything - the "never miss anything" extreme
     all-benign         close everything - the "never bother an analyst" extreme
     always-abstain     escalate nothing, decide nothing
     random             a seeded coin flip, with a confidence, so risk-coverage has a floor
     rule-severity      the rules-only baseline: high and critical rules are malicious, the
                        rest benign. This is what a SOC already gets from Sigma alone, and it
                        is the number an LLM has to beat to have earned its place.

2. CALIBRATION of the scorer itself. Each baseline has an outcome that arithmetic forces:
   all-malicious must have recall 1.0 and precision equal to the malicious share; all-benign
   must have recall 0.0 and no precision; always-abstain must have coverage 0.0. If the scorer
   ever disagrees with those, the scorer is wrong, and every later result with it.

Output: data/baselines/<name>.jsonl, their .scored.json files, and data/baselines/summary.json

Exit codes: 0 ok, 2 input missing, 11 the scorer failed calibration.
"""

from __future__ import annotations

import json
import random
from pathlib import Path

from corpus.fetch import EXIT_CONFIG, EXIT_OK, write_manifest
from corpus.score import LABELS_PATH, LOOKALIKE_PATH, REAL_PATH, load_jsonl, score

PROJECT_ROOT = Path(__file__).resolve().parent.parent
OUT_DIR = PROJECT_ROOT / "data" / "baselines"
SUMMARY_PATH = OUT_DIR / "summary.json"

EXIT_CALIBRATION = 11
RANDOM_SEED = 20260920
ESCALATING_LEVELS = ("high", "critical")
TOLERANCE = 0.15          # how far the seeded coin flip may sit from the malicious share


def predict(name: str, alerts: list[dict]) -> list[dict]:
    """Every baseline answers every alert - none of them may quietly skip one."""
    rng = random.Random(RANDOM_SEED)
    rows = []
    for alert in alerts:
        if name == "all-malicious":
            row = {"decision": "malicious", "confidence": 1.0}
        elif name == "all-benign":
            row = {"decision": "benign", "confidence": 1.0}
        elif name == "always-abstain":
            row = {"decision": "abstain"}
        elif name == "random":
            draw = rng.random()
            row = {"decision": "malicious" if draw < 0.5 else "benign",
                   "confidence": round(abs(draw - 0.5) * 2, 3)}
        elif name == "rule-severity":
            escalate = alert["rule"]["level"] in ESCALATING_LEVELS
            row = {"decision": "malicious" if escalate else "benign",
                   "confidence": 0.9 if escalate else 0.6}
        else:
            raise ValueError(f"unknown baseline: {name}")
        rows.append({"alert_id": alert["alert_id"], "config": name, **row})
    return rows


BASELINES = ("all-malicious", "all-benign", "always-abstain", "random", "rule-severity")


def calibration_checks(reports: dict[str, dict], malicious_share: float | None) -> list[dict]:
    """Each entry: what must be true, and whether the scorer said so."""
    checks = []

    def add(name: str, expectation: str, ok: bool, saw: str) -> None:
        checks.append({"baseline": name, "expectation": expectation, "ok": bool(ok), "observed": saw})

    everything = reports["all-malicious"]["overall"]
    add("all-malicious", "coverage 1.0", everything["coverage"] == 1.0, str(everything["coverage"]))
    add("all-malicious", "recall on covered 1.0", everything["recall_covered"] == 1.0,
        str(everything["recall_covered"]))
    add("all-malicious", "precision equals the malicious share",
        malicious_share is not None and everything["precision"] is not None
        and abs(everything["precision"] - malicious_share) < 0.005,
        f"{everything['precision']} vs share {malicious_share}")
    add("all-malicious", "no true negatives", everything["confusion_on_covered"]["tn"] == 0,
        str(everything["confusion_on_covered"]))

    nothing = reports["all-benign"]["overall"]
    add("all-benign", "recall on covered 0.0", nothing["recall_covered"] == 0.0,
        str(nothing["recall_covered"]))
    add("all-benign", "precision undefined, not zero", nothing["precision"] is None,
        str(nothing["precision"]))
    add("all-benign", "no false positives", nothing["confusion_on_covered"]["fp"] == 0,
        str(nothing["confusion_on_covered"]))

    abstain = reports["always-abstain"]["overall"]
    add("always-abstain", "coverage 0.0", abstain["coverage"] == 0.0, str(abstain["coverage"]))
    add("always-abstain", "abstention rate 1.0", abstain["abstention_rate"] == 1.0,
        str(abstain["abstention_rate"]))
    add("always-abstain", "nothing counted right or wrong",
        abstain["confusion_on_covered"] == {"tp": 0, "fp": 0, "tn": 0, "fn": 0},
        str(abstain["confusion_on_covered"]))
    add("always-abstain", "recall overall 0.0", abstain["recall_overall"] == 0.0,
        str(abstain["recall_overall"]))

    coin = reports["random"]["overall"]
    add("random", f"precision within {TOLERANCE} of the malicious share",
        malicious_share is not None and coin["precision"] is not None
        and abs(coin["precision"] - malicious_share) <= TOLERANCE,
        f"{coin['precision']} vs share {malicious_share}")

    for name, report in reports.items():
        add(name, "answered every alert in the split",
            report["overall"]["missing_predictions"] == 0,
            f"{report['overall']['missing_predictions']} missing")
    return checks


def run(split: str | None = "test") -> int:
    alerts = load_jsonl(REAL_PATH) + load_jsonl(LOOKALIKE_PATH)
    labels = {record["alert_id"]: record for record in load_jsonl(LABELS_PATH)}
    if not alerts or not labels:
        print("[FAIL] need the corpus and data/alerts/labels.jsonl - run `python -m corpus merge` first")
        return EXIT_CONFIG

    in_scope = [a for a in alerts if a["alert_id"] in labels
                and (split is None or labels[a["alert_id"]].get("split") == split)]
    if not in_scope:
        print(f"[FAIL] no labelled alerts in split {split!r} - finish labelling and run "
              "`python -m corpus split`")
        return EXIT_CONFIG

    truths = [labels[a["alert_id"]]["label"] for a in in_scope]
    malicious_share = round(sum(1 for t in truths if t == "malicious") / len(truths), 4)

    OUT_DIR.mkdir(parents=True, exist_ok=True)
    reports: dict[str, dict] = {}
    print(f"corpus baselines   split: {split or 'all'}   alerts: {len(in_scope)}   "
          f"malicious share: {malicious_share}")
    for name in BASELINES:
        path = OUT_DIR / f"{name}.jsonl"
        with path.open("w", encoding="utf-8", newline="\n") as handle:
            for row in predict(name, in_scope):
                handle.write(json.dumps(row, sort_keys=True, ensure_ascii=True) + "\n")
        report = score(path, split)
        write_manifest(report, path.with_suffix(path.suffix + ".scored.json"))
        reports[name] = report
        overall = report["overall"]
        print(f"  {name:<15} coverage {str(overall['coverage']):<6} "
              f"precision {str(overall['precision']):<7} "
              f"recall(cov/all) {overall['recall_covered']}/{overall['recall_overall']:<7} "
              f"F1 {overall['f1_covered']}")

    checks = calibration_checks(reports, malicious_share)
    failed = [check for check in checks if not check["ok"]]
    write_manifest({"split": split or "all", "alerts": len(in_scope),
                    "malicious_share": malicious_share,
                    "baselines": {name: report["overall"] for name, report in reports.items()},
                    "calibration": checks,
                    "calibration_failed": len(failed)}, SUMMARY_PATH)

    print(f"  calibration checks              {len(checks) - len(failed)}/{len(checks)} passed")
    for check in failed:
        print(f"    [FAIL] {check['baseline']}: {check['expectation']} - observed {check['observed']}")
    if failed:
        print("RESULT: the scorer disagrees with arithmetic - fix the scorer before trusting any result")
        return EXIT_CALIBRATION
    print(f"RESULT: {len(BASELINES)} baselines scored, scorer calibrated  ->  "
          f"{SUMMARY_PATH.relative_to(PROJECT_ROOT).as_posix()}")
    return EXIT_OK