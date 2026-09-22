"""Rebuild and re-check the whole evidence layer, end to end, in one command.

    python verify_evidence.py            build from the pinned inputs, then validate
    python verify_evidence.py --quick    skip the rebuild and the fresh-process check

The companion to verify_corpus.py: that one establishes that the corpus rebuilds
from its sources, this one that the evidence rebuilds from the corpus. Every step
runs as the real command a reader would run, and its exit code is checked against
what that step is supposed to return.

The order is the argument. Preflight confirms the inputs are present; `refs
--verify` re-hashes the pinned reference data without rebuilding it; `build`
regenerates bundles.jsonl and views.jsonl from scratch; `validate` then reads
those files back as a stranger would and tries to reproduce every claim they
make, including a second rebuild in a process with a different hash seed;
`leakage` asks the one question none of the others can - whether any of it
predicts the answer; and `health` reports how much evidence each alert actually
got, which is what decides where Module 3 should be abstaining.

Exit codes: 0 everything passed, 1 a step failed.
"""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent
EVIDENCE = ROOT / "data" / "evidence"

# name, command, exit codes that mean "fine", skipped by --quick
STEPS: list[tuple[str, list[str], tuple[int, ...], bool]] = [
    ("preflight", ["check"], (0,), False),
    ("pinned reference data", ["refs", "--verify"], (0,), False),
    ("build bundles and views", ["build"], (0,), True),
    ("validate", ["validate"], (0,), False),
    ("leakage audit", ["leakage"], (0,), False),
    ("coverage report", ["health"], (0,), False),
]


def run_step(command: list[str], quick: bool) -> tuple[int, str, str]:
    started = time.time()
    if quick and command[0] in ("validate", "leakage"):
        command = [*command, "--quick" if command[0] == "validate" else "--skip-runtime"]
    process = subprocess.run([sys.executable, "-m", "enrich", *command],
                             cwd=ROOT, capture_output=True, text=True)
    return process.returncode, f"{time.time() - started:5.1f}s", process.stdout + process.stderr


def read_json(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8")) if path.is_file() else {}


def headline_numbers() -> list[str]:
    lines: list[str] = []
    manifest = read_json(EVIDENCE / "manifest.json")
    if manifest:
        stats = manifest["statistics"]
        items = stats["items"]
        outputs = manifest["outputs"]
        lines.append(f"  bundles:  {stats['bundles']}, {items['total']} evidence items "
                     f"(min {items['min']}, median {items['median']}, max {items['max']})")
        lines.append(f"  views:    bare and evidence for every alert, "
                     f"{outputs['views']['bytes']:,} bytes")
        lines.append(f"  hashes:   bundles {outputs['bundles']['sha256'][:12]}, "
                     f"views {outputs['views']['sha256'][:12]}")
        withheld = stats["withheld"]
        lines.append(f"  budget:   {withheld['items']} item(s) withheld from "
                     f"{withheld['bundles']} bundle(s)"
                     + (", all disclosed" if withheld["items"] else ""))
    health = read_json(EVIDENCE / "health-report.json")
    if health:
        derived = health["coverage"]["event_derived_items"]
        thin = health["coverage"]["thin"]
        lines.append(f"  coverage: event-derived evidence per alert, median {derived['median']}, "
                     f"min {derived['min']}")
        lines.append(f"            {thin['count']} alert(s) thin ({thin['share']:.1%}) - "
                     "Module 3 should abstain there")
    report = read_json(EVIDENCE / "leakage-report.json")
    if report:
        binary = report["separability"]["binary"]
        numeric = report["separability"]["numeric"]
        counts = report["separability"]["counts"]
        lines.append(f"  leakage:  {counts['real']} real vs {counts['lookalike']} look-alike; "
                     f"{binary['features_tested']} binary and {numeric['features_tested']} "
                     f"numeric features tested")
        lines.append(f"            {len(binary['perfect_separators'])} perfect separator(s), "
                     f"{len(numeric['disjoint_ranges'])} disjoint range(s), "
                     f"{binary['look_alike_only_added_by_enrichment']} one-sided feature(s) "
                     "added by enrichment")
    return lines


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--quick", action="store_true",
                        help="skip the rebuild, the fresh-process check and the file audit")
    parser.add_argument("--show-output", action="store_true",
                        help="print each step's own output, not just its verdict")
    args = parser.parse_args()

    failures = 0
    print(f"verifying the evidence layer in {ROOT}\n")
    for name, command, ok_codes, skippable in STEPS:
        if args.quick and skippable:
            print(f"  [SKIP   ] {name:<28} --quick")
            continue
        code, elapsed, output = run_step(command, args.quick)
        verdict = "ok" if code in ok_codes else "FAILED"
        print(f"  [{verdict:<7}] {name:<28} {elapsed}  exit {code}")
        if code not in ok_codes:
            failures += 1
            print("\n".join(f"            {line}" for line in output.splitlines()[-25:]))
        elif args.show_output:
            print("\n".join(f"            {line}" for line in output.splitlines()))

    numbers = headline_numbers()
    if numbers:
        print()
        print("\n".join(numbers))

    print()
    if failures:
        print(f"RESULT: {failures} step(s) failed - this evidence is not trustworthy "
              "until they pass")
        return 1
    if args.quick:
        print("RESULT: every step that ran passed; --quick skipped the rebuild")
        return 0
    print("RESULT: the whole evidence layer rebuilds from its pinned sources and "
          "re-validates from the files it wrote")
    return 0


if __name__ == "__main__":
    sys.exit(main())
