"""Tests for scoring.inputs and Tables 1-2 of the scoring spec, on hand-countable fixtures."""

from __future__ import annotations

import json
import sys

import pytest
from scoring_fixtures import World, make_label, write_json, write_jsonl

from scoring import inputs as inputs_module
from scoring.inputs import ScoringError, load
from scoring.paths import PROJECT_ROOT, Paths
from scoring.tables import table1_corpus, table2_completeness


@pytest.fixture
def world(tmp_path) -> World:
    return World(tmp_path)


# ---- loading: E2, E3 and the split cross-check ----------------------------------------------

def test_the_test_split_holds_exactly_its_six_alerts(world):
    loaded = load(world.paths, "test")
    assert loaded.ids == {world.id[n] for n in ("r3", "r4", "r5", "r6", "t0", "t1")}


@pytest.mark.parametrize("bad", ["all", None, "quarantine", "TEST"])
def test_e2_only_dev_or_test_is_ever_scored(world, bad):
    with pytest.raises(ScoringError, match="E2"):
        load(world.paths, bad)


def test_e3_a_quarantined_alert_in_the_split_is_refused(world):
    world.truth["r7"] = "malicious"
    world.side["r7"] = "test"                          # someone moved it into test
    world.write_labels()
    world.write_split()
    with pytest.raises(ScoringError, match="E3"):
        load(world.paths, "test")


def test_labels_and_frozen_split_must_agree(world):
    rows = [json.loads(l) for l in world.paths.labels.read_text().splitlines()]
    for row in rows:
        if row["alert_id"] == world.id["r5"]:
            row["split"] = "dev"                       # labels.jsonl edited, split.json not
    write_jsonl(world.paths.labels, rows)
    with pytest.raises(ScoringError, match="disagree"):
        load(world.paths, "test")


def test_no_split_file_is_refused(world):
    world.paths.split.unlink()
    with pytest.raises(ScoringError, match="PRE4"):
        load(world.paths, "test")


def test_decisions_are_restricted_to_the_split(world):
    run_dir = world.write_decisions()
    loaded = load(world.paths, "test", run_dir)
    assert {d["alert_id"] for d in loaded.decisions} == loaded.ids
    assert world.id["r7"] not in {d["alert_id"] for d in loaded.decisions}   # quarantine gone
    assert len(loaded.decisions) == 6 * 4


# ---- Table 1 --------------------------------------------------------------------------------

def test_table1_counts_the_test_split_by_hand(world):
    table = table1_corpus(load(world.paths, "test"), world.paths)
    assert (table["alerts"], table["malicious"], table["benign"]) == (6, 4, 2)
    assert (table["real"], table["lookalike"], table["pairs"]) == (4, 2, 2)
    assert table["lookalikes_from_held_out_templates"] == 1
    assert table["quarantine_size"] == 1


def test_table1_counts_the_dev_split_by_hand(world):
    table = table1_corpus(load(world.paths, "dev"), world.paths)
    assert (table["alerts"], table["malicious"], table["benign"], table["pairs"]) == (3, 2, 1, 0)


def test_table1_reports_exclusions_for_the_whole_corpus(world):
    write_jsonl(world.paths.alerts_dir / "exclusions-mansi.jsonl",
                [{"alert_id": "A-1", "rule": "R5"}, {"alert_id": "A-2", "rule": "R6"},
                 {"alert_id": "A-3", "rule": "R5"}])
    write_jsonl(world.paths.alerts_dir / "exclusions-pratiksha.jsonl",
                [{"alert_id": "A-1", "rule": "R5"}])
    table = table1_corpus(load(world.paths, "test"), world.paths)
    assert table["exclusions_whole_corpus"] == {
        "alerts_excluded": 3,
        "by_labeller_and_rule": {"mansi": {"R5": 2, "R6": 1}, "pratiksha": {"R5": 1}}}


def test_table1_copies_agreement_verbatim_including_a_null_kappa(world):
    write_json(world.paths.agreement, {"agreement": {"cohens_kappa": None, "agreed": 0}})
    table = table1_corpus(load(world.paths, "test"), world.paths)
    assert table["labelling_agreement"] == {"cohens_kappa": None, "agreed": 0}


# ---- Table 2 --------------------------------------------------------------------------------

def test_table2_counts_verdicts_and_failures(world):
    run_dir = world.write_decisions({"r3": None, "r5": "malicious"})     # r3 failed everywhere
    table = table2_completeness(load(world.paths, "test", run_dir))
    for config in ("bare", "evidence", "verified", "full"):
        row = table["configurations"][config]
        assert row == {"alerts": 6, "verdicts": 5, "failures": 1,
                       "failures_by_kind": {"not_json": 1}}


def test_table2_a_failure_outside_the_split_is_not_counted(world):
    run_dir = world.write_decisions({"r0": None, "r7": None})           # dev and quarantine
    table = table2_completeness(load(world.paths, "test", run_dir))
    assert table["configurations"]["full"]["failures"] == 0


def test_table2_refuses_a_missing_decision_record(world):
    run_dir = world.write_decisions()
    path = run_dir / "decisions.jsonl"
    rows = [json.loads(l) for l in path.read_text().splitlines()]
    rows = [r for r in rows if not (r["alert_id"] == world.id["r6"] and r["configuration"] == "full")]
    write_jsonl(path, rows)
    with pytest.raises(ScoringError, match="F2: full has no decision record"):
        table2_completeness(load(world.paths, "test", run_dir))


def test_table2_refuses_a_duplicated_record(world):
    run_dir = world.write_decisions()
    path = run_dir / "decisions.jsonl"
    rows = [json.loads(l) for l in path.read_text().splitlines()]
    write_jsonl(path, rows + [rows[-1]])
    with pytest.raises(ScoringError, match="more than one"):
        table2_completeness(load(world.paths, "test", run_dir))


def test_table2_refuses_a_record_with_both_failure_and_decision(world):
    run_dir = world.write_decisions()
    path = run_dir / "decisions.jsonl"
    rows = [json.loads(l) for l in path.read_text().splitlines()]
    target = next(r for r in rows if r["alert_id"] == world.id["r4"])
    target["failure"] = {"kind": "timeout"}
    write_jsonl(path, rows)
    with pytest.raises(ScoringError, match="X2"):
        table2_completeness(load(world.paths, "test", run_dir))


def test_table2_needs_a_run(world):
    with pytest.raises(ScoringError, match="no run directory"):
        table2_completeness(load(world.paths, "test"))


# ---- rule D2 --------------------------------------------------------------------------------

def test_nothing_here_opens_the_real_label_file(world):
    real_labels = str(Paths(PROJECT_ROOT).labels.resolve())
    opened = []
    sys.addaudithook(lambda event, args: opened.append(args[0])
                     if event == "open" and args and str(args[0]) == real_labels else None)
    run_dir = world.write_decisions()
    loaded = load(world.paths, "test", run_dir)
    table1_corpus(loaded, world.paths)
    table2_completeness(loaded)
    assert opened == []
