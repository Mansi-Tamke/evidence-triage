"""Tests for scoring.preconditions - scoring spec Section 3.

Every test builds its own tiny project in a temporary directory. None of them reads the real
data/alerts/labels.jsonl (scoring spec, rule D2), and the last test proves it.
"""

from __future__ import annotations

import json
import sys
from datetime import datetime, timezone
from pathlib import Path

import pytest

from corpus import split as corpus_split
from corpus.models import compute_alert_id
from scoring import SPEC_VERSION, preconditions
from scoring.__main__ import EXIT_FAILED, EXIT_NOT_READY, EXIT_OK, check
from scoring.paths import PREDICTION_NAMES, PROJECT_ROOT, Paths

TS = datetime(2020, 10, 18, 19, 50, 9, tzinfo=timezone.utc)
OK_VALIDATOR = lambda root: (0, "RESULT: all checks passed")          # noqa: E731
BAD_VALIDATOR = lambda root: (1, "RESULT: 2 check(s) failed")          # noqa: E731


# ---- a tiny project ------------------------------------------------------------------------

def alert(n: int) -> dict:
    event = {"CommandLine": f"tool.exe --run {n}"}
    return {"alert_id": compute_alert_id("r1", TS, "WKST-01", event), "origin": "real",
            "rule": {"rule_id": "r1", "title": "Rule", "level": "high", "tags": []},
            "timestamp": "2020-10-18T19:50:09Z", "host": "WKST-01", "user": "frodo",
            "event": event,
            "provenance": {"dataset": "SDWIN-201018195009", "source_file": "events.json",
                           "record_index": n, "template_id": None, "derived_from": None}}


def label(alert_id: str, split: str = "unassigned") -> dict:
    return {"alert_id": alert_id, "label": "malicious", "label_source": "manual_review",
            "rationale": "Protocol R3: decided from the command line and its parent process",
            "attack_techniques": [], "pair_id": None, "split": split,
            "labelled_by": "mansi", "labelled_at": "2026-09-19T00:00:00Z"}


def write_jsonl(path: Path, rows: list[dict]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("".join(json.dumps(r) + "\n" for r in rows), encoding="utf-8")


def write_json(path: Path, obj: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(obj), encoding="utf-8")


@pytest.fixture
def project(tmp_path: Path) -> Paths:
    """Four real alerts; alert 3 quarantined; no labels, split, decisions or baselines yet."""
    paths = Paths(tmp_path)
    alerts = [alert(n) for n in range(4)]
    write_jsonl(paths.real, alerts)
    write_jsonl(paths.lookalike, [])
    write_json(paths.quarantine, {"alert_ids": [alerts[3]["alert_id"]]})
    paths.spec.parent.mkdir(parents=True, exist_ok=True)
    paths.spec.write_text(f"# Scoring Specification\n\n**Version:** {SPEC_VERSION} (see Section 11)\n",
                          encoding="utf-8")
    return paths


def ids(paths: Paths) -> list[str]:
    return [a["alert_id"] for a in preconditions.load_jsonl(paths.real)]


def label_all(paths: Paths, with_split: bool = False) -> None:
    a = ids(paths)
    sides = {a[0]: "dev", a[1]: "test", a[2]: "test", a[3]: "quarantine"}
    write_jsonl(paths.labels, [label(i, sides[i] if with_split else "unassigned") for i in a[:3]])
    if with_split:
        assignment = {i: sides[i] for i in a}
        write_json(paths.split, {"assignment": assignment, "held_out_templates": [],
                                 "test_set_sha256": corpus_split.test_fingerprint(assignment)})


def decisions_run(paths: Paths, run_id: str = "t4-run", finals=("malicious", "abstain", None)) -> Path:
    """A decision file in Module 4's shape, and the prediction files production.py would write."""
    run_dir = paths.decisions / run_id
    a = ids(paths)
    decisions = []
    for config in ("bare", "evidence", "verified", "full"):
        for alert_id, final in zip(a, finals):
            record = {"alert_id": alert_id, "configuration": config,
                      "verifier_applied": config in ("verified", "full")}
            record.update({"final_decision": final} if final else {"failure": {"kind": "not_json"}})
            decisions.append(record)
    write_jsonl(run_dir / "decisions.jsonl", decisions)
    for name, count in preconditions.expected_prediction_counts(decisions).items():
        base = name.replace("-lenient", "")
        rows = [{"alert_id": d["alert_id"], "decision": d["final_decision"], "confidence": 0.7,
                 "config": name} for d in decisions
                if d["configuration"] == base and d.get("final_decision")]
        write_jsonl(run_dir / f"predictions-{name}.jsonl", rows)
    return run_dir


# ---- PRE1 ----------------------------------------------------------------------------------

def test_pre1_passes_on_the_declared_version(project):
    assert preconditions.pre1_spec(project).status == preconditions.PASS


def test_pre1_fails_without_the_document(project):
    project.spec.unlink()
    assert preconditions.pre1_spec(project).status == preconditions.FAIL


def test_pre1_fails_when_document_and_code_disagree(project):
    project.spec.write_text("**Version:** 9.9\n", encoding="utf-8")
    check_ = preconditions.pre1_spec(project)
    assert check_.status == preconditions.FAIL and "9.9" in check_.detail


def test_the_real_spec_is_the_version_the_code_implements():
    assert preconditions.pre1_spec(Paths(PROJECT_ROOT)).status == preconditions.PASS


# ---- PRE2 ----------------------------------------------------------------------------------

def test_pre2_is_pending_while_alerts_are_unlabelled(project):
    write_jsonl(project.labels, [label(ids(project)[0])])
    check_ = preconditions.pre2_labels(project)
    assert check_.status == preconditions.PENDING
    assert "2 of 3 scoreable alerts are still unlabelled" in check_.detail


def test_pre2_does_not_require_the_quarantined_alert(project):
    label_all(project)
    check_ = preconditions.pre2_labels(project)
    assert check_.status == preconditions.PASS, check_.detail


def test_pre2_fails_on_a_label_for_an_alert_that_does_not_exist(project):
    label_all(project)
    rows = preconditions.load_jsonl(project.labels) + [label("A-000000000000")]
    write_jsonl(project.labels, rows)
    assert preconditions.pre2_labels(project).status == preconditions.FAIL


# ---- PRE3 ----------------------------------------------------------------------------------

def test_pre3_is_a_declaration_and_never_blocks():
    check_ = preconditions.pre3_blind()
    assert check_.status == preconditions.DECLARED
    assert preconditions.ready([check_])


# ---- PRE4 ----------------------------------------------------------------------------------

def test_pre4_is_pending_without_a_split(project):
    label_all(project)
    assert preconditions.pre4_split(project).status == preconditions.PENDING


def test_pre4_passes_on_a_frozen_leak_free_split(project):
    label_all(project, with_split=True)
    check_ = preconditions.pre4_split(project)
    assert check_.status == preconditions.PASS, check_.detail


def test_pre4_fails_when_the_test_set_hash_does_not_match(project):
    label_all(project, with_split=True)
    frozen = json.loads(project.split.read_text(encoding="utf-8"))
    frozen["test_set_sha256"] = "0" * 64
    write_json(project.split, frozen)
    assert preconditions.pre4_split(project).status == preconditions.FAIL


def test_pre4_fails_when_a_label_has_no_split(project):
    label_all(project, with_split=True)
    rows = preconditions.load_jsonl(project.labels)
    rows[0]["split"] = "unassigned"
    write_jsonl(project.labels, rows)
    check_ = preconditions.pre4_split(project)
    assert check_.status == preconditions.FAIL and "no split" in check_.detail


# ---- PRE5 ----------------------------------------------------------------------------------

def test_pre5_is_pending_before_the_production_pass(project):
    assert preconditions.pre5_decisions(project, validator=OK_VALIDATOR).status == preconditions.PENDING


def test_pre5_passes_on_a_complete_validated_run(project):
    decisions_run(project)
    check_ = preconditions.pre5_decisions(project, validator=OK_VALIDATOR)
    assert check_.status == preconditions.PASS, check_.detail


def test_pre5_fails_when_verifier_validate_fails(project):
    decisions_run(project)
    check_ = preconditions.pre5_decisions(project, validator=BAD_VALIDATOR)
    assert check_.status == preconditions.FAIL and "exited 1" in check_.detail


def test_pre5_fails_when_a_prediction_file_is_missing(project):
    run_dir = decisions_run(project)
    (run_dir / "predictions-full.jsonl").unlink()
    check_ = preconditions.pre5_decisions(project, validator=OK_VALIDATOR)
    assert check_.status == preconditions.FAIL and "predictions-full.jsonl missing" in check_.detail


def test_pre5_accepts_a_missing_file_when_every_record_of_it_failed(project):
    # production.py writes no file for a configuration with no decision at all
    run_dir = decisions_run(project, finals=(None, None, None))
    assert not any((run_dir / f"predictions-{n}.jsonl").exists() for n in PREDICTION_NAMES)
    check_ = preconditions.pre5_decisions(project, validator=OK_VALIDATOR)
    assert check_.status == preconditions.PASS, check_.detail


def test_pre5_fails_when_a_prediction_was_added_to_a_file(project):
    run_dir = decisions_run(project)
    path = run_dir / "predictions-full.jsonl"
    rows = preconditions.load_jsonl(path)
    rows.append({"alert_id": ids(project)[2], "decision": "abstain", "config": "full"})
    write_jsonl(path, rows)                              # a failure "filled in" as an abstention
    check_ = preconditions.pre5_decisions(project, validator=OK_VALIDATOR)
    assert check_.status == preconditions.FAIL and "has 3 rows" in check_.detail


def test_pre5_refuses_to_guess_between_two_runs(project):
    decisions_run(project, "run-a")
    decisions_run(project, "run-b")
    assert preconditions.pre5_decisions(project, validator=OK_VALIDATOR).status == preconditions.FAIL
    assert preconditions.pre5_decisions(project, "run-b", validator=OK_VALIDATOR).status == preconditions.PASS


# ---- PRE6 ----------------------------------------------------------------------------------

def summary(split="dev", failed=()):
    names = ["all-malicious", "all-benign", "always-abstain", "random"]
    return {"split": split, "alerts": 40,
            "calibration": [{"baseline": n, "expectation": "e", "observed": "o", "ok": n not in failed}
                            for n in names]}


def test_pre6_is_pending_before_calibration(project):
    assert preconditions.pre6_calibration(project).status == preconditions.PENDING


def test_pre6_passes_on_a_clean_dev_calibration(project):
    write_json(project.baselines_summary, summary())
    assert preconditions.pre6_calibration(project).status == preconditions.PASS


def test_pre6_records_but_does_not_block_on_the_statistical_check(project):
    write_json(project.baselines_summary, summary(failed=("random",)))
    check_ = preconditions.pre6_calibration(project)
    assert check_.status == preconditions.PASS and "not blocking" in check_.detail


def test_pre6_fails_on_an_arithmetic_check(project):
    write_json(project.baselines_summary, summary(failed=("all-malicious",)))
    assert preconditions.pre6_calibration(project).status == preconditions.FAIL


def test_pre6_fails_when_the_summary_is_for_test(project):
    write_json(project.baselines_summary, summary(split="test"))
    assert preconditions.pre6_calibration(project).status == preconditions.FAIL


# ---- PRE7 ----------------------------------------------------------------------------------

def test_pre7_never_blocks(project):
    assert preconditions.pre7_changelog(project).status == preconditions.PASS
    project.changelog.write_text("| date | alert |\n|---|---|\n| 2026-10-01 | A-1 |\n", encoding="utf-8")
    check_ = preconditions.pre7_changelog(project)
    assert check_.status == preconditions.PASS and check_.detail.startswith("1 logged")


# ---- the command ---------------------------------------------------------------------------

def test_check_reports_not_ready_on_a_fresh_project(project):
    lines = []
    assert check(None, echo=lines.append, paths=project, validator=OK_VALIDATOR) == EXIT_NOT_READY
    assert lines[-1].startswith("RESULT: not ready")


def test_check_reports_ready_when_everything_holds(project):
    label_all(project, with_split=True)
    decisions_run(project)
    write_json(project.baselines_summary, summary())
    lines = []
    assert check(None, echo=lines.append, paths=project, validator=OK_VALIDATOR) == EXIT_OK
    assert lines[-1] == "RESULT: ready to score"


def test_check_reports_a_failure_ahead_of_pending(project):
    project.spec.write_text("**Version:** 0.1\n", encoding="utf-8")
    assert check(None, echo=lambda _: None, paths=project, validator=OK_VALIDATOR) == EXIT_FAILED


def test_no_test_here_opens_the_real_label_file(project):
    """Rule D2: run every check on the temporary project and watch for the real file."""
    real_labels = str(Paths(PROJECT_ROOT).labels.resolve())
    opened = []

    def hook(event, args):
        if event == "open" and args and str(args[0]) == real_labels:
            opened.append(args[0])

    sys.addaudithook(hook)
    label_all(project, with_split=True)
    decisions_run(project)
    write_json(project.baselines_summary, summary())
    preconditions.evaluate(project, validator=OK_VALIDATOR)
    assert opened == []
