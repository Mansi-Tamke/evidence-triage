"""The preconditions of docs/scoring-spec.md, Section 3, checked before any split is scored.

  PRE1  the specification exists and is the version this code implements
  PRE2  every scoreable alert is labelled             (Module 1's own check, reused)
  PRE3  labels made blind to model output             (a declaration - no code can check it)
  PRE4  the split is built, frozen and leak-free      (Module 1's own check, reused)
  PRE5  Module 4's production pass exists and `python -m verifier validate` passes
  PRE6  the scorer was calibrated on dev              (data/baselines/summary.json)
  PRE7  label changes after the freeze are logged     (reported, never blocking)

PRE2 and PRE4 deliberately call corpus.validate rather than re-implementing it: the number
`python -m scoring check` reports and the number `python -m corpus validate` reports must be the
same number, computed once.

Statuses: PASS, FAIL, PENDING (not done yet, nothing wrong), DECLARED (true only by a person's
word, disclosed in the results datasheet). Ready means no FAIL and no PENDING.
"""

from __future__ import annotations

import hashlib
import json
import re
import subprocess
import sys
from collections import Counter
from dataclasses import dataclass
from pathlib import Path
from typing import Callable
from unittest import mock

from scoring import SPEC_VERSION
from scoring.paths import CONFIGURATIONS, LENIENT, PREDICTION_NAMES, Paths

PASS, FAIL, PENDING, DECLARED = "PASS", "FAIL", "PENDING", "DECLARED"
BLOCKING = (FAIL, PENDING)

# The one baseline check that is statistical rather than arithmetic (scoring spec PRE6).
STATISTICAL_BASELINE = "random"


@dataclass(frozen=True)
class Check:
    rule: str
    title: str
    status: str
    detail: str


def sha256_of(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def load_jsonl(path: Path) -> list[dict]:
    if not path.is_file():
        return []
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()
            if line.strip()]


# ---- PRE1 --------------------------------------------------------------------------------

def pre1_spec(paths: Paths) -> Check:
    title = "specification committed first"
    if not paths.spec.is_file():
        return Check("PRE1", title, FAIL, f"{paths.relative(paths.spec)} not found")
    text = paths.spec.read_text(encoding="utf-8")
    found = re.search(r"^\*\*Version:\*\*\s*([0-9.]+)", text, re.MULTILINE)
    version = found.group(1) if found else None
    if version != SPEC_VERSION:
        return Check("PRE1", title, FAIL,
                     f"document says version {version}, code implements {SPEC_VERSION}")
    return Check("PRE1", title, PASS,
                 f"version {version}, sha256 {sha256_of(paths.spec)[:16]} "
                 "(commit order is shown by git history)")


# ---- PRE2 and PRE4: Module 1's checks, pointed at these paths ------------------------------

def _corpus_checks(paths: Paths):
    """Run corpus.validate's label and split checks against `paths`, not the module defaults."""
    from corpus import quarantine as quarantine_module
    from corpus import validate

    alerts = load_jsonl(paths.real) + load_jsonl(paths.lookalike)
    label_records = load_jsonl(paths.labels)
    labels = {record["alert_id"]: record for record in label_records}
    frozen_quarantine = quarantine_module.quarantined_ids(paths.quarantine)
    with mock.patch.object(quarantine_module, "quarantined_ids", lambda *a, **k: frozen_quarantine), \
         mock.patch.object(validate, "SPLIT_PATH", paths.split):
        label_results = validate.check_labels(alerts, label_records)
        split_results = validate.check_split(alerts, labels)
    return label_results, split_results


_STATUS_FROM_VALIDATE = {"PASS": PASS, "FAIL": FAIL, "PENDING": PENDING, "WARN": PASS}


def pre2_labels(paths: Paths) -> Check:
    title = "every scoreable alert labelled"
    label_results, _ = _corpus_checks(paths)
    by_name = {r.name: r for r in label_results}
    schema, coverage = by_name.get("label schema"), by_name.get("label coverage")
    if schema and schema.status == "FAIL":
        return Check("PRE2", title, FAIL, schema.detail)
    return Check("PRE2", title, _STATUS_FROM_VALIDATE[coverage.status], coverage.detail)


def pre3_blind() -> Check:
    return Check("PRE3", "labels made blind to model output", DECLARED,
                 "cannot be checked by code; each labeller declares it in the results datasheet")


def pre4_split(paths: Paths) -> Check:
    title = "split built, frozen and leak-free"
    if not paths.split.is_file():
        return Check("PRE4", title, PENDING, "no split yet - run `python -m corpus split`")
    _, split_results = _corpus_checks(paths)
    failed = [r for r in split_results if r.status != "PASS"]
    if failed:
        return Check("PRE4", title, _STATUS_FROM_VALIDATE[failed[0].status],
                     "; ".join(f"{r.name}: {r.detail}" for r in failed))
    return Check("PRE4", title, PASS, "; ".join(r.detail for r in split_results))


# ---- PRE5 --------------------------------------------------------------------------------

def run_verifier_validate(root: Path) -> tuple[int, str]:
    """Module 4's gate, in its own process: its audit hook forbids the label files this
    package reads, so it must not share our interpreter."""
    done = subprocess.run([sys.executable, "-m", "verifier", "validate"], cwd=root,
                          capture_output=True, text=True)
    lines = [line for line in (done.stdout + done.stderr).splitlines() if line.strip()]
    return done.returncode, (lines[-1].strip() if lines else "no output")


def decision_runs(paths: Paths) -> list[Path]:
    if not paths.decisions.is_dir():
        return []
    return sorted(p for p in paths.decisions.iterdir()
                  if p.is_dir() and (p / "decisions.jsonl").is_file())


def expected_prediction_counts(decisions: list[dict]) -> Counter:
    """How many rows verifier/production.py:predictions writes per file. A file with zero rows
    is never written, so a missing file is legitimate exactly when this count is zero."""
    counts: Counter = Counter()
    for d in decisions:
        if d.get("final_decision") is None:
            continue
        counts[d["configuration"]] += 1
        if d.get("verifier_applied"):
            counts[f"{d['configuration']}-lenient"] += 1
    return counts


def pre5_decisions(paths: Paths, run_id: str | None = None,
                   validator: Callable[[Path], tuple[int, str]] = run_verifier_validate) -> Check:
    title = "Module 4 production pass validated"
    runs = decision_runs(paths)
    if run_id is not None:
        runs = [r for r in runs if r.name == run_id]
        if not runs:
            return Check("PRE5", title, FAIL, f"no decisions.jsonl under data/decisions/{run_id}/")
    if not runs:
        return Check("PRE5", title, PENDING,
                     "no production pass yet - run `python -m verifier run` once the batch is complete")
    if len(runs) > 1:
        return Check("PRE5", title, FAIL,
                     f"{len(runs)} runs under data/decisions/; name one with --run")
    run_dir = runs[0]
    expected = expected_prediction_counts(load_jsonl(run_dir / "decisions.jsonl"))
    problems = []
    for name in PREDICTION_NAMES:
        path = run_dir / f"predictions-{name}.jsonl"
        if not path.is_file():
            if expected[name]:
                problems.append(f"predictions-{name}.jsonl missing ({expected[name]} decisions)")
            continue
        rows = load_jsonl(path)
        if len(rows) != expected[name]:
            problems.append(f"predictions-{name}.jsonl has {len(rows)} rows, "
                            f"decisions.jsonl implies {expected[name]}")
    if problems:
        return Check("PRE5", title, FAIL, f"{run_dir.name}: " + "; ".join(problems))
    code, last = validator(paths.root)
    if code != 0:
        return Check("PRE5", title, FAIL,
                     f"`python -m verifier validate` exited {code}: {last}")
    return Check("PRE5", title, PASS, f"run {run_dir.name}; verifier validate: {last}")


# ---- PRE6 --------------------------------------------------------------------------------

def pre6_calibration(paths: Paths) -> Check:
    title = "scorer calibrated on dev"
    if not paths.baselines_summary.is_file():
        return Check("PRE6", title, PENDING, "run `python -m corpus baselines --split dev`")
    summary = json.loads(paths.baselines_summary.read_text(encoding="utf-8"))
    if summary.get("split") != "dev":
        return Check("PRE6", title, FAIL,
                     f"data/baselines/summary.json is for split {summary.get('split')!r}; "
                     "re-run `python -m corpus baselines --split dev`")
    failed = [c for c in summary.get("calibration", []) if not c.get("ok")]
    arithmetic = [c for c in failed if c.get("baseline") != STATISTICAL_BASELINE]
    if arithmetic:
        first = arithmetic[0]
        return Check("PRE6", title, FAIL,
                     f"{len(arithmetic)} arithmetic check(s) failed, first: {first['baseline']} "
                     f"{first['expectation']} - observed {first['observed']}")
    passed = len(summary.get("calibration", [])) - len(failed)
    note = (f"; the statistical '{STATISTICAL_BASELINE}' check failed "
            f"({failed[0]['observed']}) - recorded, not blocking" if failed else "")
    return Check("PRE6", title, PASS,
                 f"{passed}/{len(summary.get('calibration', []))} checks passed on "
                 f"{summary.get('alerts')} dev alerts{note}")


# ---- PRE7 --------------------------------------------------------------------------------

def pre7_changelog(paths: Paths) -> Check:
    title = "post-freeze label changes logged"
    if not paths.changelog.is_file():
        return Check("PRE7", title, PASS, "no docs/label-changelog.md: no label changed after the freeze")
    entries = [line for line in paths.changelog.read_text(encoding="utf-8").splitlines()
               if line.startswith("|") and not set(line) <= set("|-: ")]
    changes = max(0, len(entries) - 1)                  # minus the header row
    return Check("PRE7", title, PASS,
                 f"{changes} logged change(s); if test was already scored, rule D5 applies")


# ---- all of them ---------------------------------------------------------------------------

def evaluate(paths: Paths, run_id: str | None = None,
             validator: Callable[[Path], tuple[int, str]] = run_verifier_validate) -> list[Check]:
    return [pre1_spec(paths), pre2_labels(paths), pre3_blind(), pre4_split(paths),
            pre5_decisions(paths, run_id, validator), pre6_calibration(paths),
            pre7_changelog(paths)]


def ready(checks: list[Check]) -> bool:
    return not any(c.status in BLOCKING for c in checks)
