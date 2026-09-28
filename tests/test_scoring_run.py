"""Tests for `python -m scoring score` (scoring/run.py): preconditions enforced, test scored
once (D4), the one permitted re-score (D5), deterministic output (Section 9.8), and E3 on the
finished file. Every world is temporary; the real label file is never opened (D2)."""

from __future__ import annotations

import json
import sys

import pytest
from scoring_fixtures import RUN_ID, World

from scoring.paths import PROJECT_ROOT, Paths
from scoring.run import (EXIT_ALREADY_SCORED, EXIT_FAILED, EXIT_NOT_READY, EXIT_OK,
                         score_split)

OK = lambda root: (0, "RESULT: all checks passed")             # noqa: E731
FINALS = {"r3": "malicious", "t0": "malicious", "r4": "benign", "t1": "abstain",
          "r5": None, "r6": "benign"}


@pytest.fixture
def world(tmp_path) -> World:
    w = World(tmp_path)
    w.write_run(FINALS)
    return w


def score(world, split="test", **kwargs):
    lines = []
    code = score_split(split, world.paths, validator=OK, echo=lines.append, **kwargs)
    return code, lines


def out(world, split="test"):
    return world.paths.results / RUN_ID / split


def test_dev_then_test_writes_results_and_manifest(world):
    assert score(world, "dev")[0] == EXIT_OK
    code, lines = score(world, "test")
    assert code == EXIT_OK, lines
    assert (out(world) / "results.json").is_file() and (out(world) / "manifest.json").is_file()
    assert lines[-1].startswith("RESULT: written")


def test_results_hold_every_table_and_only_those(world):
    score(world)
    results = json.loads((out(world) / "results.json").read_text())
    assert sorted(results) == ["table10_verifier", "table1_corpus", "table2_completeness",
                               "table3_headline", "table4_lenient", "table5_baselines",
                               "table6_transitions", "table7_pairs", "table8_slices",
                               "table9_confidence"]
    full = results["table3_headline"]["rows"]["full"]
    assert full["confusion_on_covered"] == {"tp": 1, "fp": 1, "tn": 1, "fn": 1}
    assert full["missing_predictions"] == 1                       # r5 failed: an error (E4)


def test_d4_test_is_scored_once(world):
    assert score(world)[0] == EXIT_OK
    before = (out(world) / "results.json").read_bytes()
    code, lines = score(world)
    assert code == EXIT_ALREADY_SCORED and "D4" in lines[0]
    assert (out(world) / "results.json").read_bytes() == before     # untouched


def test_dev_may_be_rescored(world):
    assert score(world, "dev")[0] == EXIT_OK
    assert score(world, "dev")[0] == EXIT_OK


def test_d5_needs_a_first_result_and_a_logged_change(world):
    assert score(world, d5_rescore=True)[0] == EXIT_FAILED            # no first result
    score(world)
    assert score(world, d5_rescore=True)[0] == EXIT_FAILED            # no changelog
    world.paths.changelog.write_text("| date | alert |\n|---|---|\n| 2026-10-01 | A-1 |\n")
    assert score(world, d5_rescore=True)[0] == EXIT_OK
    assert (world.paths.results / RUN_ID / "test-d5-1" / "results.json").is_file()
    assert (out(world) / "results.json").is_file()                   # the first is kept


def test_d5_is_for_test_only(world):
    assert score(world, "dev", d5_rescore=True)[0] == EXIT_FAILED


def test_nothing_is_scored_when_a_precondition_is_pending(world):
    world.paths.baselines_summary.unlink()                          # PRE6 pending
    code, lines = score(world)
    assert code == EXIT_NOT_READY and not out(world).exists()
    assert any("PRE6" in line for line in lines)


def test_nothing_is_written_when_verifier_validate_fails(world):
    lines = []
    code = score_split("test", world.paths, validator=lambda root: (1, "RESULT: failed"),
                       echo=lines.append)
    assert code == EXIT_FAILED and not out(world).exists()


def test_output_is_byte_identical_on_a_second_run(world):
    score(world, "dev")
    first = [(out(world, "dev") / f).read_bytes() for f in ("results.json", "manifest.json")]
    score(world, "dev")
    assert [(out(world, "dev") / f).read_bytes() for f in ("results.json", "manifest.json")] == first


def test_manifest_records_every_input_hash(world):
    score(world)
    manifest = json.loads((out(world) / "manifest.json").read_text())
    hashes = manifest["input_sha256"]
    for name in ("data/alerts/labels.jsonl", "data/alerts/split.json", "corpus/score.py",
                 "docs/scoring-spec.md", f"data/decisions/{RUN_ID}/decisions.jsonl",
                 f"data/decisions/{RUN_ID}/predictions-full.jsonl"):
        assert name in hashes
    assert manifest["split"] == "test" and manifest["alerts_scored"] == 6
    assert [p["rule"] for p in manifest["preconditions"]] == [f"PRE{n}" for n in range(1, 8)]


def test_no_quarantined_id_reaches_the_output(world):
    score(world)
    text = (out(world) / "results.json").read_text()
    assert world.id["r7"] not in text


def test_nothing_here_opens_the_real_label_file(world):
    real_labels = str(Paths(PROJECT_ROOT).labels.resolve())
    opened = []
    sys.addaudithook(lambda event, args: opened.append(args[0])
                     if event == "open" and args and str(args[0]) == real_labels else None)
    score(world, "dev")
    score(world, "test")
    assert opened == []
