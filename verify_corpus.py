"""Rebuild and re-check the whole corpus, end to end, in one command.

    python verify_corpus.py            full chain, offline (no downloads)
    python verify_corpus.py --quick    skip the slow detection pass

Every step runs as the real command a reader would run, and its exit code is checked against
what that step is supposed to return. Steps that cannot run yet - because labelling is still in
progress - are reported PENDING rather than passed over in silence.

Exit codes: 0 everything that could run passed, 1 a step failed.
"""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent
ALERTS = ROOT / "data" / "alerts"

# name, command, exit codes that mean "fine", exit codes that mean "not ready yet"
STEPS = [
    ("environment", ["check"], (0,), ()),
    ("pinned datasets", ["fetch", "--offline"], (0,), ()),
    ("pinned Sigma rules", ["rules", "--offline"], (0,), ()),
    ("detection", ["detect"], (0,), ()),
    ("normalisation", ["normalise"], (0,), ()),
    ("label proposals", ["propose"], (0,), ()),
    ("merge labellers", ["merge"], (0,), (7,)),
    ("look-alike twins", ["lookalike"], (0,), (6,)),
    ("merge again", ["merge"], (0,), (7,)),
    ("frozen split", ["split"], (0,), (8,)),
    ("validation", ["validate"], (0,), ()),
    ("baselines + scorer calibration", ["baselines", "--split", "test"], (0,), (2,)),
]


def run_step(command: list[str]) -> tuple[int, str]:
    started = time.time()
    process = subprocess.run([sys.executable, "-m", "corpus", *command],
                             cwd=ROOT, capture_output=True, text=True)
    return process.returncode, f"{time.time() - started:4.1f}s"


def read_json(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8")) if path.is_file() else {}


def headline_numbers() -> list[str]:
    lines = []
    validation = read_json(ALERTS / "validation.json")
    if validation:
        counts = validation["counts"]
        lines.append(f"  alerts: {counts['real_alerts']} real + {counts['lookalike_alerts']} look-alike, "
                     f"{counts['labels']} labelled")
        lines.append("  validation: " + ", ".join(f"{status} {n}" for status, n in validation["status"].items() if n))
    agreement = read_json(ALERTS / "agreement.json").get("agreement", {})
    if agreement.get("cohens_kappa") is not None:
        lines.append(f"  inter-labeller agreement: raw {agreement['raw_agreement']}, "
                     f"kappa {agreement['cohens_kappa']}")
    split = read_json(ALERTS / "split.json")
    if split:
        dev, test = split["counts"]["dev"], split["counts"]["test"]
        lines.append(f"  split: dev {dev['total']} / test {test['total']}, "
                     f"malicious share {split['malicious_share']['dev']} / {split['malicious_share']['test']}")
        lines.append(f"  frozen test set: {split['test_set_sha256'][:32]}")
    baselines = read_json(ROOT / "data" / "baselines" / "summary.json")
    if baselines:
        rule = baselines["baselines"].get("rule-severity", {})
        lines.append(f"  rules-only baseline: precision {rule.get('precision')}, "
                     f"recall {rule.get('recall_covered')}, F1 {rule.get('f1_covered')}")
        lines.append(f"  scorer calibration: {len(baselines['calibration']) - baselines['calibration_failed']}"
                     f"/{len(baselines['calibration'])} checks passed")
    return lines


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--quick", action="store_true", help="skip the slow detection pass")
    args = parser.parse_args()

    print("verify_corpus: rebuilding and re-checking the corpus")
    failures, pending = 0, 0
    for name, command, ok_codes, pending_codes in STEPS:
        if args.quick and command[0] == "detect":
            print(f"  [SKIP   ] {name:<32} --quick")
            continue
        code, elapsed = run_step(command)
        if code in ok_codes:
            status = "OK"
        elif code in pending_codes:
            status, pending = "PENDING", pending + 1
        else:
            status, failures = "FAIL", failures + 1
        print(f"  [{status:<7}] {name:<32} {elapsed}   exit {code}")

    print("\ncorpus as it stands:")
    for line in headline_numbers():
        print(line)

    print()
    if failures:
        print(f"RESULT: {failures} step(s) failed - the corpus is not trustworthy until they pass")
        return 1
    if pending:
        print(f"RESULT: every step that could run passed; {pending} step(s) waiting on labelling")
        return 0
    print("RESULT: the whole corpus rebuilds and re-validates from its pinned sources")
    return 0


if __name__ == "__main__":
    sys.exit(main())