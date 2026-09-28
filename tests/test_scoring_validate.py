"""Tests for `python -m scoring validate` (scoring/validate.py, scoring spec Section 9): it
passes a clean result and catches each kind of tampering it exists to catch."""

from __future__ import annotations

import json

import pytest
from scoring_fixtures import RUN_ID, World, write_jsonl

from scoring.run import EXIT_OK as SCORED, score_split
from scoring.validate import EXIT_FAILED, EXIT_NOTHING, EXIT_OK, main

OK = lambda root: (0, "RESULT: all checks passed")             # noqa: E731
FINALS = {"r3": "malicious", "t0": "malicious", "r4": "benign", "t1": "abstain",
          "r5": None, "r6": "benign"}


@pytest.fixture
def scored(tmp_path) -> World:
    w = World(tmp_path)
    w.write_run({n: "abstain" for n in w.alerts} | FINALS)
    assert score_split("dev", w.paths, validator=OK, echo=lambda _: None) == SCORED
    assert score_split("test", w.paths, validator=OK, echo=lambda _: None) == SCORED
    return w


def run_validate(world):
    lines = []
    return main(world.paths, echo=lines.append), lines


def failing(lines):
    return [l for l in lines if "[FAIL]" in l]


def test_a_clean_result_passes_every_check(scored):
    code, lines = run_validate(scored)
    assert code == EXIT_OK, failing(lines)
    assert sum("[ OK ]" in l for l in lines) == 2 * 8               # dev and test, 8 checks each
    assert lines[-1] == "RESULT: all checks passed"


def test_nothing_to_validate(tmp_path):
    assert main(World(tmp_path).paths, echo=lambda _: None) == EXIT_NOTHING


def test_check1_a_label_changed_after_scoring_is_caught(scored):
    rows = [json.loads(l) for l in scored.paths.labels.read_text().splitlines()]
    rows[3]["label"] = "benign" if rows[3]["label"] == "malicious" else "malicious"
    write_jsonl(scored.paths.labels, rows)
    code, lines = run_validate(scored)
    assert code == EXIT_FAILED
    assert any("1 input hashes" in l and "labels.jsonl changed" in l for l in failing(lines))


def test_check1_a_prediction_edited_after_scoring_is_caught(scored):
    scored.write_predictions("full", {n: "abstain" for n in scored.alerts})
    code, lines = run_validate(scored)
    assert code == EXIT_FAILED
    assert any("predictions-full.jsonl changed" in l for l in failing(lines))


def edit_results(world, split, change):
    path = world.paths.results / RUN_ID / split / "results.json"
    results = json.loads(path.read_text())
    change(results)
    path.write_text(json.dumps(results, indent=2, sort_keys=True) + "\n")


def test_check2_a_hand_edited_precision_is_caught(scored):
    def change(r):
        r["table3_headline"]["rows"]["full"]["rates"]["precision"]["value"] = 0.99
    edit_results(scored, "test", change)
    code, lines = run_validate(scored)
    assert code == EXIT_FAILED
    assert any("2 Tables 3-5" in l and "full precision" in l for l in failing(lines))
    assert any("8 byte-identical" in l for l in failing(lines))


def test_check2_a_hand_edited_baseline_is_caught(scored):
    def change(r):
        r["table5_baselines"]["rows"]["all-malicious"]["confusion_on_covered"]["tp"] = 99
    edit_results(scored, "test", change)
    assert any("all-malicious confusion" in l for l in failing(run_validate(scored)[1]))


def test_check3_m2_must_match_its_own_counts(scored):
    def change(r):
        r["table3_headline"]["rows"]["bare"]["rates"]["benign_precision"]["value"] = 1.0
    edit_results(scored, "test", change)
    assert any("3 M2" in l for l in failing(run_validate(scored)[1]))


def test_check5_and_6_sums_are_checked(scored):
    def change(r):
        r["table2_completeness"]["configurations"]["full"]["failures"] += 1
        r["table6_transitions"]["steps"]["verified->full"]["matrix"]["correct"]["correct"] += 1
    edit_results(scored, "test", change)
    failed = failing(run_validate(scored)[1])
    assert any("5 Table 2" in l for l in failed) and any("6 Table 6" in l for l in failed)


def test_check7_table10_must_re_derive(scored):
    def change(r):
        r["table10_verifier"]["claims"] = 7
    edit_results(scored, "test", change)
    assert any("7 Table 10" in l for l in failing(run_validate(scored)[1]))


def test_check8_an_edited_report_is_caught(scored):
    path = scored.paths.results / RUN_ID / "test" / "report.md"
    path.write_text(path.read_text().replace("undefined", "0"))
    assert any("report.md differs" in l for l in failing(run_validate(scored)[1]))


def test_validate_writes_nothing(scored):
    before = {p: p.read_bytes() for p in scored.paths.results.rglob("*") if p.is_file()}
    run_validate(scored)
    assert {p: p.read_bytes() for p in scored.paths.results.rglob("*") if p.is_file()} == before
