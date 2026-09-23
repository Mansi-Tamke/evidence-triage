"""Tests that docs/triage-spec.md and the code cannot quietly disagree.

A specification written before the code is only worth something if it stays true afterwards.
These tests do not check prose. They check the handful of places where the document states a
FACT that lives somewhere else too - the decision values, the forbidden inputs, the prediction
file's field names - so that changing one without the other fails rather than drifts.

The rest of the document is judgement, and judgement is audited by reading it against the code.
Saying so here is better than implying these tests cover it.
"""

from __future__ import annotations

import re

import pytest

from llm import paths

SPEC = paths.TRIAGE_SPEC


@pytest.fixture(scope="module")
def spec() -> str:
    if not SPEC.is_file():
        pytest.skip(f"{paths.relative(SPEC)} not written yet")
    return SPEC.read_text(encoding="utf-8")


def section(spec_text: str, number: str) -> str:
    """The body of one '## N.' section."""
    match = re.search(rf"^## {re.escape(number)}\..*?$(.*?)(?=^## |\Z)",
                      spec_text, flags=re.MULTILINE | re.DOTALL)
    assert match, f"no section {number} in {paths.relative(SPEC)}"
    return match.group(1)


# --------------------------------------------------------------------------- #
# Provenance of the document itself
# --------------------------------------------------------------------------- #

def test_the_spec_declares_a_version_and_its_history_matches(spec):
    declared = re.search(r"^\*\*Version:\*\* (\S+)", spec, flags=re.MULTILINE)
    assert declared, "the spec declares no version"
    version = declared.group(1)
    history = section(spec, "15")
    assert re.search(rf"^\| {re.escape(version)} \|", history, flags=re.MULTILINE), (
        f"version {version} has no row in the revision history")


def test_the_spec_records_that_it_predates_any_model_output():
    """The whole point of committing it before the prompt exists."""
    text = SPEC.read_text(encoding="utf-8") if SPEC.is_file() else ""
    if not text:
        pytest.skip("spec not written yet")
    assert "before any prompt existed" in text
    assert "before any model had seen an evidence bundle" in text


# --------------------------------------------------------------------------- #
# Facts that live in two places
# --------------------------------------------------------------------------- #

def test_the_decision_values_match_the_module_one_scorer(spec):
    """corpus/score.py fixes the three decisions. If the spec named a fourth, or spelled one
    differently, a prediction file would need translating - and a translation layer between a
    verdict and a score is somewhere a mistake can hide."""
    from corpus.score import DECISIONS
    schema = section(spec, "3")
    for decision in DECISIONS:
        assert f"`{decision}`" in schema, f"the spec's schema does not name {decision!r}"
    extra = set(re.findall(r"`(malicious|benign|abstain|unknown|uncertain|suspicious)`", schema))
    assert extra <= set(DECISIONS), f"the spec names decision(s) the scorer does not: {extra}"


def test_every_forbidden_input_is_named_in_the_spec(spec):
    """llm/paths.py declares them; section 12 has to list the same set, or the document is
    describing a guarantee the code does not make."""
    listed = section(spec, "12")
    for path in paths.FORBIDDEN_INPUTS:
        assert path.name in listed, f"{path.name} is forbidden in code but absent from section 12"


def test_the_spec_forbids_the_raw_alert_files_explicitly(spec):
    """The rule Module 3 adds. Worth its own test because it is the one a future reader is
    most likely to undo, real.jsonl being the obvious place to look up an alert."""
    listed = section(spec, "12")
    assert "real.jsonl" in listed
    assert "lookalike.jsonl" in listed
    assert "origin" in listed


def test_the_prediction_file_fields_match_what_the_scorer_reads(spec):
    """Section 11 promises an export in the format corpus/score.py documents."""
    import inspect

    from corpus import score
    scorer_doc = inspect.getdoc(score) or ""
    record = section(spec, "11")
    for field in ("alert_id", "decision", "confidence", "config"):
        assert f"`{field}`" in record, f"section 11 does not name {field!r}"
        assert field in scorer_doc, f"corpus/score.py no longer documents {field!r}"


def test_the_four_configurations_are_named_and_only_one_uses_the_bare_view(spec):
    """enrich/views.py states it: three configurations share the evidence view and one uses
    bare. If the spec ever described four views, Module 2's contract would be broken."""
    from enrich.views import ViewName
    configurations = section(spec, "7")
    for name in ("bare", "evidence", "verified", "full"):
        assert f"`{name}`" in configurations, f"configuration {name!r} is not named"
    rows = re.findall(r"^\| `(bare|evidence|verified|full)` \| `(\w+)` \|",
                      configurations, flags=re.MULTILINE)
    assert len(rows) == 4, f"expected 4 configuration rows, found {len(rows)}: {rows}"
    views = [view for _, view in rows]
    assert views.count("bare") == 1, "exactly one configuration may use the bare view"
    assert views.count("evidence") == 3, "three configurations must share the evidence view"
    assert set(views) == {v.value for v in ViewName}, (
        "the spec names a view Module 2 does not render")


def test_the_failure_taxonomy_is_closed_and_complete(spec):
    """Eight kinds, and every one of them has to be reachable. A taxonomy with an escape
    hatch would let a failure go uncounted, which is what section 9 exists to prevent."""
    failures = section(spec, "9")
    kinds = set(re.findall(r"^\| `(\w+)` \|", failures, flags=re.MULTILINE))
    assert kinds == {
        "empty_response", "not_json", "schema_invalid", "unknown_evidence_id",
        "claim_without_citation", "context_overflow", "backend_error", "timeout",
    }, f"the failure taxonomy changed: {sorted(kinds)}"


def test_the_budget_disclosure_alert_is_in_the_quarantine(spec):
    """Rule R3 says the disclosure line is not citable and names the one alert that has one,
    on the grounds that it is quarantined so the parser meets the case in development. If it
    were not quarantined, that sentence would be false."""
    from corpus import quarantine
    if not paths.QUARANTINE.is_file():
        pytest.skip("quarantine not built yet")
    named = re.findall(r"`(A-[0-9a-f]{12})`", section(spec, "4"))
    assert named, "rule R3 names no alert"
    quarantined = quarantine.quarantined_ids()
    for alert_id in named:
        assert alert_id in quarantined, f"{alert_id} is cited in R3 but is not quarantined"


# --------------------------------------------------------------------------- #
# Internal consistency
# --------------------------------------------------------------------------- #

def test_the_spec_states_the_bare_prompt_limitation(spec):
    """The one place the design is knowingly imperfect. It must be stated in the section, not
    only in the revision history, because a reader of section 7 has to see it there."""
    configurations = section(spec, "7")
    assert "measures the effect of evidence *and* of the citation requirement together" in configurations


def test_module_three_writes_no_final_decision(spec):
    scope = section(spec, "2")
    assert "`final_decision` is Module 4's field" in scope


def test_every_declared_rule_id_is_unique(spec):
    """Rules are cited by id elsewhere in the project, so a duplicate id is an ambiguity."""
    ids = re.findall(r"\*\*([A-Z]{1,3}\d+) [-—]", spec)
    assert ids, "no rule ids found"
    duplicates = {i for i in ids if ids.count(i) > 1}
    assert not duplicates, f"duplicate rule id(s): {sorted(duplicates)}"
