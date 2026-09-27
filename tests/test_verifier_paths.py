"""Tests for verifier.paths and verifier.check - the Module 4 input contract (spec section 3).

As in Module 3, the tests that matter prove each guard FAILS when the thing it guards is
broken. A check that only ever passes is a decoration.
"""

from __future__ import annotations

import json

from llm import paths as llm_paths

from verifier import check, paths


# --------------------------------------------------------------------------- #
# G2 and G3: what is forbidden
# --------------------------------------------------------------------------- #

def test_everything_forbidden_to_module_three_is_forbidden_here():
    assert set(llm_paths.FORBIDDEN_INPUTS) <= set(paths.FORBIDDEN_INPUTS)


def test_the_split_is_forbidden_to_module_four():
    """G2: a verifier that knew dev from test could behave differently on them."""
    assert paths.SPLIT in paths.FORBIDDEN_INPUTS


def test_the_quarantine_is_a_development_input_not_a_forbidden_one():
    """G3: the dev command may open it, so it is not in the general list..."""
    assert paths.QUARANTINE not in paths.FORBIDDEN_INPUTS


def test_the_quarantine_is_forbidden_to_the_production_pass():
    """...but the production pass may not, so the audit hook checks it there."""
    assert paths.QUARANTINE in paths.PRODUCTION_FORBIDDEN
    assert set(paths.FORBIDDEN_INPUTS) < set(paths.PRODUCTION_FORBIDDEN)


def test_decision_records_may_not_carry_memberships_or_origin():
    """X1."""
    for name in ("origin", "provenance", "label", "quarantine", "split"):
        assert name in paths.FORBIDDEN_FIELD_NAMES


def test_only_the_frozen_prompt_is_processed():
    assert paths.FROZEN_PROMPT_VERSION == "t4"


# --------------------------------------------------------------------------- #
# The checks fail when they should
# --------------------------------------------------------------------------- #

def test_superset_check_passes_on_the_real_lists():
    assert check.check_forbidden_superset().ok


def test_superset_check_fails_if_the_split_is_dropped(monkeypatch):
    monkeypatch.setattr(paths, "FORBIDDEN_INPUTS", tuple(llm_paths.FORBIDDEN_INPUTS))
    assert not check.check_forbidden_superset().ok


def test_superset_check_fails_if_an_inherited_path_is_dropped(monkeypatch):
    shortened = tuple(p for p in paths.FORBIDDEN_INPUTS if p.name != "labels.jsonl")
    monkeypatch.setattr(paths, "FORBIDDEN_INPUTS", shortened)
    assert not check.check_forbidden_superset().ok


def _fake_package(tmp_path, source: str):
    package = tmp_path / "verifier"
    package.mkdir()
    (package / "leaky.py").write_text(source, encoding="utf-8")
    return tmp_path


def test_a_module_naming_a_forbidden_input_in_code_fails(monkeypatch, tmp_path):
    root = _fake_package(tmp_path, 'LABELS = "data/alerts/labels.jsonl"\n')
    monkeypatch.setattr(paths, "PROJECT_ROOT", root)
    result = check.check_forbidden_unreachable()
    assert not result.ok
    assert "labels.jsonl" in result.detail


def test_a_module_naming_the_split_in_code_fails(monkeypatch, tmp_path):
    root = _fake_package(tmp_path, 'SPLIT = "split.json"\n')
    monkeypatch.setattr(paths, "PROJECT_ROOT", root)
    assert not check.check_forbidden_unreachable().ok


def test_a_module_naming_the_quarantine_in_code_fails(monkeypatch, tmp_path):
    """G3: only paths.py may name it; the dev command reaches it through paths.QUARANTINE."""
    root = _fake_package(tmp_path, 'Q = "quarantine.json"\n')
    monkeypatch.setattr(paths, "PROJECT_ROOT", root)
    assert not check.check_forbidden_unreachable().ok


def test_a_docstring_may_discuss_a_forbidden_input(monkeypatch, tmp_path):
    root = _fake_package(tmp_path, '"""Never opens data/alerts/labels.jsonl."""\nX = 1\n')
    monkeypatch.setattr(paths, "PROJECT_ROOT", root)
    assert check.check_forbidden_unreachable().ok


def test_the_real_verifier_package_names_nothing_forbidden():
    assert check.check_forbidden_unreachable().ok


# --------------------------------------------------------------------------- #
# Only runs under the frozen prompt are found
# --------------------------------------------------------------------------- #

def _run(root, name: str, version: str, records: int) -> None:
    run_dir = root / name
    run_dir.mkdir(parents=True)
    (run_dir / "manifest.json").write_text(json.dumps({"prompt": {"version": version}}),
                                           encoding="utf-8")
    (run_dir / "records.jsonl").write_text("{}\n" * records, encoding="utf-8")


def test_pilot_runs_are_ignored(monkeypatch, tmp_path):
    _run(tmp_path, "t3-pilot", "t3", 5)
    _run(tmp_path, "t4-frozen", "t4", 7)
    monkeypatch.setattr(paths, "RUNS", tmp_path)
    assert check.frozen_runs() == [("t4-frozen", 7)]


def test_no_frozen_run_fails_the_check(monkeypatch, tmp_path):
    _run(tmp_path, "t3-pilot", "t3", 5)
    monkeypatch.setattr(paths, "RUNS", tmp_path)
    assert not check.check_frozen_runs().ok
