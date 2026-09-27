"""Re-check the whole triage layer, end to end, in one command.

    python verify_triage.py               every step
    python verify_triage.py --quick       skip the cache re-hash of every entry

The third of the three: verify_corpus.py establishes that the corpus rebuilds from its
sources, verify_evidence.py that the evidence rebuilds from the corpus, and this one that
the recorded model runs are what they claim to be.

It cannot rebuild what it checks, and that difference is the point. A corpus and an
evidence layer are deterministic functions of their inputs, so the strongest check is to
regenerate them and compare. A model response is not: re-running it costs hours and, on a
different machine or a different build of the runtime, may not reproduce at all. So the
response bytes are the artefact, the cache is where they live, and every claim made ABOUT
them is re-derived from the record's own fields instead - which is what `validate` does.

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
RUNS = ROOT / "data" / "runs"

# name, command, exit codes that mean "fine", skipped by --quick
STEPS: list[tuple[str, list[str], tuple[int, ...], bool]] = [
    ("preflight", ["check"], (0,), False),
    ("cache integrity", ["cache", "--verify"], (0,), True),
    ("re-derive every record", ["validate"], (0,), False),
    ("conformance report", ["conformance"], (0,), False),
]


def run_step(command: list[str]) -> tuple[int, str, str]:
    started = time.time()
    process = subprocess.run([sys.executable, "-m", "llm", *command],
                             cwd=ROOT, capture_output=True, text=True)
    return process.returncode, f"{time.time() - started:5.1f}s", process.stdout + process.stderr


def read_json(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8")) if path.is_file() else {}


def headline_numbers() -> list[str]:
    """What the run artefacts say, read back rather than remembered."""
    lines: list[str] = []
    for directory in sorted(RUNS.glob("*/manifest.json")):
        manifest = read_json(directory)
        if not manifest:
            continue
        counts = manifest["counts"]
        configurations = ", ".join(
            f"{name} {inner['records']}" for name, inner in sorted(
                counts["by_configuration"].items()))
        lines.append(f"  {directory.parent.name}")
        lines.append(f"    prompt {manifest['prompt']['version']}, model "
                     f"{manifest['model']['id']} @ {manifest['model']['digest'][:12]}")
        lines.append(f"    {counts['records']} record(s): {configurations}; "
                     f"parsed {counts['parsed']}, failed {counts['failed']}")
        report = read_json(directory.parent / "conformance.json")
        if report:
            cost = report.get("cost", {})
            seconds = cost.get("seconds", {})
            if seconds.get("n"):
                excluded = cost.get("retried_calls_excluded", 0)
                lines.append(f"    cost {seconds['total']:.0f}s over "
                             f"{cost.get('first_attempt_calls', seconds['n'])} first attempt(s)"
                             + (f", {excluded} retried call(s) excluded" if excluded else ""))
    return lines


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--quick", action="store_true",
                        help="skip re-hashing every cache entry")
    parser.add_argument("--show-output", action="store_true",
                        help="print each step's own output, not just its verdict")
    args = parser.parse_args()

    failures = 0
    print(f"verifying the triage layer in {ROOT}\n")
    for name, command, ok_codes, skippable in STEPS:
        if args.quick and skippable:
            print(f"  [SKIP   ] {name:<28} --quick")
            continue
        code, elapsed, output = run_step(command)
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
        print(f"RESULT: {failures} step(s) failed - these runs are not trustworthy until they pass")
        return 1
    if args.quick:
        print("RESULT: every step that ran passed; --quick skipped the cache re-hash")
        return 0
    print("RESULT: every recorded run re-derives from its own fields, every cache entry "
          "re-hashes, and no forbidden input was opened")
    return 0


if __name__ == "__main__":
    sys.exit(main())
