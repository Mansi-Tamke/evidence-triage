"""Tests for verifier.production - the production pass (T5, F2, G4, P8, X5).

The run directory here is a temporary one holding only the QUARANTINE's real records, so the
tests exercise real verdicts without reading a single record from outside the quarantine.
"""

from __future__ import annotations

import json

import pytest

from verifier import dev, paths, production, tables, validate


def _quarantine_lines() -> list[str] | None:
    try:
        run_dir = dev.frozen_run_dir()
        wanted = dev.quarantine_ids()
    except Exception:
        return None
    out = []
    with (run_dir / "records.jsonl").open("r", encoding="utf-8", newline="") as handle:
        for line in handle:
            if line.endswith("\n") and json.loads(line)["alert_id"] in wanted:
                out.append(line)
    return out


LINES = _quarantine_lines()
real = pytest.mark.skipif(not LINES, reason="no frozen run on disk")


@pytest.fixture
def mini_run(tmp_path):
    run_dir = tmp_path / "t4-mini"
    run_dir.mkdir()
    (run_dir / "records.jsonl").write_text("".join(LINES), encoding="utf-8", newline="")
    return run_dir


def ids_in(lines) -> list[str]:
    return sorted({json.loads(l)["alert_id"] for l in lines})


# --------------------------------------------------------------------------- #
# T5
# --------------------------------------------------------------------------- #

def test_the_pass_refuses_before_the_freeze(monkeypatch):
    monkeypatch.setattr(production, "FROZEN_SPEC_VERSION", None)
    with pytest.raises(production.ProductionError, match="not frozen"):
        production.check_frozen()


def test_the_pass_refuses_if_code_moved_past_the_freeze(monkeypatch):
    monkeypatch.setattr(production, "FROZEN_SPEC_VERSION", "0.9")
    with pytest.raises(production.ProductionError, match="frozen at 0.9"):
        production.check_frozen()


def test_the_pass_accepts_the_frozen_version(monkeypatch):
    monkeypatch.setattr(production, "FROZEN_SPEC_VERSION", tables.TABLES_VERSION)
    production.check_frozen()


# --------------------------------------------------------------------------- #
# F2, P8
# --------------------------------------------------------------------------- #

def _run_with(tmp_path, name, configurations):
    """A run directory holding only the quarantine records of the named configurations."""
    run_dir = tmp_path / name
    run_dir.mkdir()
    kept = [l for l in LINES if json.loads(l)["configuration"] in configurations]
    (run_dir / "records.jsonl").write_text("".join(kept), encoding="utf-8", newline="")
    return run_dir


@real
def test_without_own_records_verified_and_full_are_derived_from_evidence(tmp_path):
    """Rule P8, fallback: only bare and evidence were recorded (the quarantine pass)."""
    run_dir = _run_with(tmp_path, "t4-two-arms", {"bare", "evidence"})
    decisions = production.build(run_dir, ids_in(LINES))
    assert len(decisions) == 4 * len(ids_in(LINES))
    derived = {d["derived_from_configuration"] for d in decisions
               if d["configuration"] in ("verified", "full")}
    assert derived == {"evidence"}


@real
def test_own_verified_and_full_records_are_used_when_they_exist(tmp_path):
    """Rule P8 as clarified in revision 1.7: a decision is built from its own configuration's
    record when the run holds one, so it traces to that record; the three still share one
    cache key, which is what makes the verdicts identical."""
    configs = {json.loads(l)["configuration"] for l in LINES}
    if not {"verified", "full"} <= configs:
        pytest.skip("this run holds no verified/full records for the quarantine")
    run_dir = _run_with(tmp_path, "t4-four-arms", {"bare", "evidence", "verified", "full"})
    decisions = production.build(run_dir, ids_in(LINES))
    assert len(decisions) == 4 * len(ids_in(LINES))
    assert {d["derived_from_configuration"] for d in decisions} == {None}
    keys: dict = {}
    for d in decisions:
        if d["configuration"] != "bare":
            keys.setdefault(d["alert_id"], set()).add(d["cache_key"])
    assert all(len(k) == 1 for k in keys.values())


@real
def test_a_missing_bare_record_refuses_the_pass(tmp_path):
    run_dir = tmp_path / "t4-missing"
    run_dir.mkdir()
    kept = [l for l in LINES if json.loads(l)["configuration"] != "bare"]
    (run_dir / "records.jsonl").write_text("".join(kept), encoding="utf-8", newline="")
    with pytest.raises(production.ProductionError, match="F2"):
        production.build(run_dir, ids_in(LINES))


@real
def test_a_half_written_batch_refuses_the_pass(mini_run):
    with (mini_run / "records.jsonl").open("a", encoding="utf-8", newline="") as handle:
        handle.write('{"alert_id": "A-0')
    with pytest.raises(production.ProductionError, match="still running"):
        production.build(mini_run, ids_in(LINES))


# --------------------------------------------------------------------------- #
# X5
# --------------------------------------------------------------------------- #

@real
def test_predictions_are_in_the_scorers_format(mini_run):
    exported = production.predictions(production.build(mini_run, ids_in(LINES)))
    assert set(exported) == {"bare", "evidence", "verified", "full"}
    row = exported["full"][0]
    assert set(row) == {"alert_id", "decision", "confidence", "config"}
    assert row["decision"] in ("malicious", "benign", "abstain")


@real
def test_lenient_predictions_exist_only_for_verifying_configurations(mini_run):
    exported = production.predictions(production.build(mini_run, ids_in(LINES)), "lenient")
    assert set(exported) == {"verified-lenient", "full-lenient"}


def test_a_failure_is_never_exported_as_a_prediction():
    decisions = [{"alert_id": "A-000000000001", "configuration": "full", "failure": {"kind": "timeout"}},
                 {"alert_id": "A-000000000002", "configuration": "full", "final_decision": "abstain",
                  "confidence": 0.7, "verifier_applied": True, "model_decision": "abstain",
                  "claims": []}]
    assert [r["alert_id"] for r in production.predictions(decisions)["full"]] == ["A-000000000002"]


# --------------------------------------------------------------------------- #
# The whole pass, end to end, then the gate
# --------------------------------------------------------------------------- #

@real
def test_the_pass_writes_and_the_gate_accepts_it(monkeypatch, tmp_path, mini_run):
    monkeypatch.setattr(production, "FROZEN_SPEC_VERSION", tables.TABLES_VERSION)
    monkeypatch.setattr(production, "all_bundle_ids", lambda: ids_in(LINES))
    monkeypatch.setattr(paths, "DECISIONS", tmp_path / "decisions")
    produced = production.run(mini_run)
    assert produced.decisions_path.is_file()
    assert "full-lenient" in produced.predictions
    assert {f.name for f in validate.validate_file(produced.decisions_path) if f.problems} == set()


@real
def test_a_forbidden_open_during_the_pass_writes_nothing(monkeypatch, tmp_path, mini_run):
    stand_in = tmp_path / "labels.jsonl"
    stand_in.write_text("{}", encoding="ascii")
    monkeypatch.setattr(paths, "PRODUCTION_FORBIDDEN", (stand_in,))
    monkeypatch.setattr(production, "FROZEN_SPEC_VERSION", tables.TABLES_VERSION)
    monkeypatch.setattr(paths, "DECISIONS", tmp_path / "decisions")
    real_build = production.build

    def leaky(run_dir, ids=None):
        stand_in.read_text(encoding="ascii")
        return real_build(run_dir, ids_in(LINES))
    monkeypatch.setattr(production, "build", leaky)
    with pytest.raises(production.ProductionError, match="G4"):
        production.run(mini_run)
    assert not (tmp_path / "decisions").exists()


def test_the_freeze_is_declared_at_the_current_spec_version():
    """Revisions 1.6 and 1.7. A later spec revision fails this test, so moving past the freeze has to be
    done on purpose - and rule T5 then invalidates every production decision."""
    assert production.FROZEN_SPEC_VERSION == tables.TABLES_VERSION == "1.7"
    assert tables.PINNED_TABLES_SHA256["1.7"] == tables.PINNED_TABLES_SHA256["1.6"] \
        == tables.PINNED_TABLES_SHA256["1.5"]
