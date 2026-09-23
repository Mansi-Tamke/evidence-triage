"""Tests for llm.check and llm.paths - the Module 3 preflight.

The preflight's job is to refuse to prompt a model from evidence that cannot be traced.
So the tests that matter are the ones that prove each check actually FAILS when the thing
it guards is broken. A check that only ever passes is a decoration.
"""

from __future__ import annotations

import hashlib
import json

import pytest

from llm import check, paths


# --------------------------------------------------------------------------- #
# What Module 3 is allowed to read
# --------------------------------------------------------------------------- #

def test_the_answer_key_is_forbidden():
    names = {p.name for p in paths.FORBIDDEN_INPUTS}
    for expected in ("labels.jsonl", "labels-mansi.jsonl", "labels-lookalike.jsonl",
                     "label-proposals.jsonl", "agreement.json"):
        assert expected in names


def test_dataset_metadata_is_forbidden():
    """data/metadata/*.yaml documents each recording's attack step: the oracle behind R1."""
    assert paths.DATASET_METADATA in paths.FORBIDDEN_INPUTS


def test_the_raw_alert_files_are_forbidden_to_module_three():
    """The rule Module 3 adds that Module 2 could not have.

    real.jsonl and lookalike.jsonl carry `origin` and `provenance`. Module 2 had to read
    them to build the bundles. Module 3 does not: every alert fact it uses is already in a
    bundle, via SafeAlert, with both fields dropped. Being IN lookalike.jsonl is what makes
    an alert synthetic, so a harness that could open it could tell real from synthetic - and
    a Module 5 ablation whose harness knew that would not be worth reporting.
    """
    names = {p.name for p in paths.FORBIDDEN_INPUTS}
    assert "real.jsonl" in names
    assert "lookalike.jsonl" in names


def test_module_three_does_not_require_the_split():
    """Module 3 records a verdict per alert and never branches on dev versus test; Module 5
    is what reads the split. That is what lets one recorded run be scored once, later."""
    required = {p for _, p in paths.REQUIRED_INPUTS}
    assert paths.SPLIT not in required
    assert paths.SPLIT in {p for _, p in paths.OPTIONAL_INPUTS}


def test_no_module_under_llm_names_a_forbidden_input():
    result = check.check_forbidden_unreachable()
    assert result.ok, result.detail


def test_the_forbidden_needles_include_every_repo_relative_path():
    needles = set(check.forbidden_needles())
    for forbidden in paths.FORBIDDEN_INPUTS:
        assert paths.relative(forbidden) in needles


def test_a_directory_contributes_no_bare_word_needle():
    """Regression test.

    data/metadata is a directory, so its basename is the word "metadata" - and llm/cache.py
    documents its own metadata file fifteen times. Matching a bare common word fired on that,
    and a check that flags ordinary prose is a check that gets switched off. Only paths with an
    extension contribute a basename needle.
    """
    needles = set(check.forbidden_needles())
    assert "metadata" not in needles
    assert "data/metadata" in needles
    assert "labels.jsonl" in needles
    assert "real.jsonl" in needles


def test_the_word_metadata_is_allowed_in_a_module():
    """The thing the regression protects.

    llm/cache.py discusses its own metadata file, and llm/check.py explains in a docstring that
    data/metadata is a directory. Both are prose. The assertion is that the word appears in the
    source and in no code string literal, so the check passes - not a count, which would be
    decoration that goes stale the moment a sentence is reworded.
    """
    for name in ("cache.py", "check.py"):
        source = (paths.PROJECT_ROOT / "llm" / name).read_text(encoding="utf-8")
        assert "metadata" in source.lower(), name
        literals = " ".join(check.code_strings(source)).lower()
        assert "data/metadata" not in literals, name
    assert check.check_forbidden_unreachable().ok


def test_a_forbidden_path_in_prose_is_allowed_but_in_a_literal_is_not():
    """Documenting a rule is how the rule survives; only a string literal can open a file."""
    prose = '''"""This module must never read data/alerts/labels.jsonl."""

def f():
    """Nor data/metadata, which is the oracle behind rule R1."""
    return 1
'''
    assert not any("labels.jsonl" in s for s in check.code_strings(prose))

    literal = '''def f():
    return open("data/alerts/labels.jsonl")
'''
    assert any("labels.jsonl" in s for s in check.code_strings(literal))


def test_comments_never_reach_the_scan():
    source = "# data/alerts/labels.jsonl is forbidden\nx = 1\n"
    assert not any("labels.jsonl" in s for s in check.code_strings(source))


def test_a_nested_function_docstring_is_excluded():
    """The bug that caused the second false positive: only the MODULE docstring was stripped."""
    source = '''"""Module."""

class C:
    """data/metadata is a directory."""
    def m(self):
        """So is data/metadata."""
        return "harmless"
'''
    assert not any("data/metadata" in s for s in check.code_strings(source))


def test_relative_paths_are_repo_relative():
    assert paths.relative(paths.BUNDLES) == "data/evidence/bundles.jsonl"
    assert paths.relative(paths.QUARANTINE) == "data/alerts/quarantine.json"


# --------------------------------------------------------------------------- #
# Synthetic views, so each check can be shown to fail
# --------------------------------------------------------------------------- #

BARE = "ALERT\n  id        A-000000000001\n  host      WKST-01\n"
EVIDENCE_BLOCK = "EVIDENCE\nE1. Something was observed.\n"


def view_entry(alert_id: str, bare: str = BARE, evidence: str | None = None) -> dict:
    evidence = bare + "\n\n" + EVIDENCE_BLOCK if evidence is None else evidence
    text = {"bare": bare, "evidence": evidence}
    return {
        "alert_id": alert_id,
        "sha256": {k: hashlib.sha256(v.encode("utf-8")).hexdigest() for k, v in text.items()},
        "chars": {k: len(v) for k, v in text.items()},
        "text": text,
    }


def write_views(tmp_path, monkeypatch, entries: list[dict]):
    path = tmp_path / "views.jsonl"
    path.write_text("".join(json.dumps(e, sort_keys=True) + "\n" for e in entries),
                    encoding="ascii")
    monkeypatch.setattr(paths, "VIEWS", path)
    return path


def named(results: list, name: str):
    found = [r for r in results if r.name == name]
    assert found, f"no check named {name!r} in {[r.name for r in results]}"
    return found[0]


def test_a_well_formed_view_file_passes(tmp_path, monkeypatch):
    write_views(tmp_path, monkeypatch, [view_entry("A-000000000001")])
    results = check.check_views()
    assert all(r.ok for r in results), [r for r in results if not r.ok]


def test_a_wrong_digest_is_caught(tmp_path, monkeypatch):
    entry = view_entry("A-000000000001")
    entry["sha256"]["evidence"] = "0" * 64
    write_views(tmp_path, monkeypatch, [entry])
    assert not named(check.check_views(), "view digests recompute").ok


def test_a_wrong_char_count_is_caught(tmp_path, monkeypatch):
    entry = view_entry("A-000000000001")
    entry["chars"]["bare"] += 1
    write_views(tmp_path, monkeypatch, [entry])
    assert not named(check.check_views(), "view char counts").ok


def test_an_evidence_view_that_does_not_extend_bare_is_caught(tmp_path, monkeypatch):
    """Rule V1. If this can break silently, the whole Module 5 ablation is unsound: the two
    configurations would differ in how the alert was described as well as in whether
    evidence was present."""
    entry = view_entry("A-000000000001",
                       evidence="ALERT\n  id  A-000000000001\n\n" + EVIDENCE_BLOCK)
    write_views(tmp_path, monkeypatch, [entry])
    assert not named(check.check_views(), "evidence view extends bare").ok


def test_a_missing_separator_is_caught(tmp_path, monkeypatch):
    """The prefix must include the blank line, or the two views differ in whitespace."""
    entry = view_entry("A-000000000001", evidence=BARE + EVIDENCE_BLOCK)
    write_views(tmp_path, monkeypatch, [entry])
    assert not named(check.check_views(), "evidence view extends bare").ok


def test_a_literal_origin_field_in_a_view_is_caught(tmp_path, monkeypatch):
    bare = BARE + "  origin    real\n"
    write_views(tmp_path, monkeypatch, [view_entry("A-000000000001", bare=bare)])
    assert not named(check.check_views(), "views render no forbidden field").ok


@pytest.mark.parametrize("field", ["provenance", "derived_from", "template_id",
                                   "label", "label_source", "ground_truth"])
def test_every_forbidden_name_is_caught_as_a_rendered_field(tmp_path, monkeypatch, field):
    bare = BARE + f"  {field}   whatever\n"
    write_views(tmp_path, monkeypatch, [view_entry("A-000000000001", bare=bare)])
    assert not named(check.check_views(), "views render no forbidden field").ok


def test_originalfilename_does_not_trip_the_forbidden_field_check(tmp_path, monkeypatch):
    """Regression test.

    A substring search for "origin" fires on `OriginalFileName`, the Sysmon field every K4
    process-identity item is built from - 152 of the 316 views in the real corpus. A
    preflight that fails on a legitimate field gets switched off, and then it guards nothing.
    """
    bare = BARE + "  OriginalFileName   PowerShell.EXE\n  ParentImage  C:\\\\x.exe\n"
    write_views(tmp_path, monkeypatch, [view_entry("A-000000000001", bare=bare)])
    assert named(check.check_views(), "views render no forbidden field").ok


@pytest.mark.parametrize("text", [
    "E1. The rule's author documents a false positive: label printer drivers.",
    "E2. The origin of the loaded module could not be established.",
    "E3. No rationale is recorded for this classification by the rule author.",
])
def test_a_forbidden_name_in_PROSE_is_not_a_leak(tmp_path, monkeypatch, text):
    """K1 and K2 evidence quotes Sigma rule descriptions written by other people. "origin",
    "label" and "rationale" are ordinary English words, so a whole-word check over prose
    would fail on a future rule release for no reason. Only a rendered FIELD is a leak."""
    write_views(tmp_path, monkeypatch, [view_entry("A-000000000001", bare=BARE + text + "\n")])
    assert named(check.check_views(), "views render no forbidden field").ok


def test_a_forbidden_key_in_a_bundle_is_caught(tmp_path, monkeypatch):
    """The exact half of the pair: key equality at any depth, no false positives possible."""
    path = tmp_path / "bundles.jsonl"
    record = {"alert_id": "A-000000000001",
              "bundle": {"alert": {"alert_id": "A-000000000001",
                                   "provenance": {"dataset": "SDWIN-1"}}, "items": []}}
    path.write_text(json.dumps(record, sort_keys=True) + "\n", encoding="ascii")
    monkeypatch.setattr(paths, "BUNDLES", path)
    result = check.check_bundles_no_forbidden_keys()
    assert not result.ok
    assert "provenance" in result.detail


def test_a_clean_bundle_passes_the_key_scan(tmp_path, monkeypatch):
    path = tmp_path / "bundles.jsonl"
    record = {"alert_id": "A-000000000001",
              "bundle": {"alert": {"alert_id": "A-000000000001",
                                   "event": {"OriginalFileName": "powershell.exe"}},
                         "items": [{"evidence_id": "E1", "kind": "rule_intent"}]}}
    path.write_text(json.dumps(record, sort_keys=True) + "\n", encoding="ascii")
    monkeypatch.setattr(paths, "BUNDLES", path)
    assert check.check_bundles_no_forbidden_keys().ok


def test_malformed_json_in_views_is_reported(tmp_path, monkeypatch):
    path = tmp_path / "views.jsonl"
    path.write_text('{"alert_id": "A-1"}\nnot json\n', encoding="ascii")
    monkeypatch.setattr(paths, "VIEWS", path)
    results = check.check_views()
    assert not named(results, "views parse").ok


# --------------------------------------------------------------------------- #
# Hashing and idempotence
# --------------------------------------------------------------------------- #

def test_sha256_file_matches_hashlib(tmp_path):
    path = tmp_path / "x.bin"
    payload = b"evidence-grounded\n" * 5000
    path.write_bytes(payload)
    assert check.sha256_file(path) == hashlib.sha256(payload).hexdigest()


def test_the_runs_probe_is_idempotent_and_leaves_only_a_placeholder(tmp_path, monkeypatch):
    runs = tmp_path / "runs"
    monkeypatch.setattr(paths, "RUNS", runs)
    assert check.check_runs_dir().ok
    assert check.check_runs_dir().ok          # twice: it must not depend on deleting anything
    assert sorted(p.name for p in runs.iterdir()) == [".gitkeep"]


# --------------------------------------------------------------------------- #
# The real corpus
# --------------------------------------------------------------------------- #

def test_the_built_evidence_matches_its_manifest():
    if not paths.EVIDENCE_MANIFEST.is_file():
        pytest.skip("evidence not built; run python -m enrich build")
    for result in check.check_evidence_hashes():
        assert result.ok, result.detail


def test_the_real_views_satisfy_every_view_check():
    if not paths.VIEWS.is_file():
        pytest.skip("evidence not built")
    for result in check.check_views():
        assert result.ok, f"{result.name}: {result.detail}"


def test_the_real_bundles_and_views_agree():
    if not paths.BUNDLES.is_file():
        pytest.skip("evidence not built")
    assert check.check_bundles_and_views_agree().ok


def test_the_real_bundles_carry_no_forbidden_key():
    if not paths.BUNDLES.is_file():
        pytest.skip("evidence not built")
    result = check.check_bundles_no_forbidden_keys()
    assert result.ok, result.detail


def test_the_real_quarantine_set_verifies():
    if not paths.QUARANTINE.is_file():
        pytest.skip("quarantine not built")
    assert check.check_quarantine().ok


def test_the_module_two_api_module_three_depends_on_still_exists():
    for result in check.check_earlier_modules():
        assert result.ok, result.detail
