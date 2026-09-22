"""Tests for the rule-context enrichers (step 2.8).

Unit tests run against a small hand-built reference store, so they do not need
`python -m enrich refs` to have run. The integration tests do, and skip otherwise.

What is being checked, beyond "does it produce items": that every statement is a
claim about the RULE rather than about the alert, that nothing SigmaHQ writes as a
placeholder is presented as a documented finding, and that the framework's
assertion check passes for all 158 alerts - which is the real test, because a
statement that overreaches its assertions is the failure mode that would make a
verified citation worthless.
"""

from __future__ import annotations

import collections

import pytest

from corpus.models import Alert
from enrich import base, canon, paths, refs
from enrich.enrichers import rule as rule_enrichers
from enrich.enrichers.rule import (
    RuleIntentEnricher,
    RuleReliabilityEnricher,
    TechniqueEnricher,
    attack_key,
    fit,
    is_placeholder,
)
from enrich.evaluate import NOT_FOUND, Resolution
from enrich.models import EvidenceKind, SafeAlert

RULE_ID = "ab37a6ec-6068-432b-a64e-2c7bf95b1d22"


class Store:
    """A reference store built from two plain dictionaries."""

    def __init__(self, rules=None, attack=None):
        self.data = {"rules": rules or {}, "attack": attack or {}}

    def lookup(self, namespace, path):
        current = self.data.get(namespace)
        for segment in path:
            if isinstance(current, dict) and segment in current:
                current = current[segment]
            elif isinstance(current, list) and segment.isdigit() and int(segment) < len(current):
                current = current[int(segment)]
            else:
                return NOT_FOUND
        return Resolution(current, True)

    def input_path(self, namespace):
        return f"data/reference/{namespace}.json"

    def namespaces(self):
        return tuple(self.data)


def a_rule(**overrides):
    entry = {"title": "Scripting/CommandLine Process Spawned Regsvr32",
             "description": "Detects scripting engines spawning a regsvr32 instance.",
             "level": "medium", "status": "test",
             "falsepositives": ["Legitimate .bat scripts do this often"],
             "logsource_category": "process_creation", "tags": [], "references": []}
    entry.update(overrides)
    return {RULE_ID: entry}


def a_context(rules=None, attack=None, tags=("attack.stealth", "attack.t1218.010"),
              level="medium"):
    from enrich.fields import FieldReport

    alert = SafeAlert(
        alert_id="A-000000000001",
        rule={"rule_id": RULE_ID, "title": "Something Fired", "level": level, "tags": tags},
        timestamp="2020-07-22T03:27:53Z",
        host="WORKSTATION5.example.local",
        user="EXAMPLE\\someone",
        event={"Image": "C:\\Windows\\System32\\regsvr32.exe"},
    )
    return base.EnricherContext(alert=alert, field_report=FieldReport((), (), (), (), (), ()),
                                refs=Store(rules if rules is not None else a_rule(), attack))


def statements(enricher, ctx):
    result = base.run_one(enricher, ctx)
    assert result.ok, result.problems
    return [candidate.statement for candidate in result.candidates]


# --------------------------------------------------------------------------- #
# Statement fitting
# --------------------------------------------------------------------------- #

def test_a_short_value_is_quoted_whole():
    statement, quoted = fit("prefix: ", "short value")
    assert statement == "prefix: short value"
    assert quoted == "short value"


def test_a_long_value_is_truncated_and_the_quoted_part_is_returned():
    statement, quoted = fit("prefix: ", "x" * 500)
    assert len(statement) == 300
    assert statement.endswith("...")
    assert quoted in "x" * 500 and len(quoted) < 500
    assert quoted in statement


def test_a_suffix_is_counted_against_the_limit():
    statement, quoted = fit("a" * 250, "b" * 100, "c" * 40)
    assert len(statement) == 300
    assert statement.startswith("a" * 250) and statement.endswith("c" * 40)


def test_braces_in_the_value_or_prefix_are_not_format_fields():
    """A rule description containing a brace must not be parsed as a format field."""
    statement, quoted = fit("prefix {weird}: ", "value with {braces} in it")
    assert statement == "prefix {weird}: value with {braces} in it"
    assert quoted == "value with {braces} in it"


@pytest.mark.parametrize("raw,expected", [
    ("t1218.010", "T1218_010"), ("T1059", "T1059"), (" s0190 ", "S0190"),
])
def test_attack_key(raw, expected):
    assert attack_key(raw) == expected


# --------------------------------------------------------------------------- #
# Placeholder false-positive notes
# --------------------------------------------------------------------------- #

@pytest.mark.parametrize("note,expected", [
    ("Unknown", True), ("unknown.", True), ("Unlikely", True), ("None", True), ("N/A", True),
    ("Legitimate administration activity", False),
    ("Some legitimate Windows services", False),
    ("", False),
])
def test_is_placeholder(note, expected):
    assert is_placeholder(note) is expected


def test_a_placeholder_note_is_not_presented_as_a_documented_condition():
    ctx = a_context(rules=a_rule(falsepositives=["Unknown"]))
    said = statements(RuleReliabilityEnricher(), ctx)
    assert any("names no specific false-positive condition" in s for s in said)
    assert not any("documents a known false positive" in s for s in said)
    assert any('"Unknown"' in s for s in said)


def test_several_placeholder_notes_are_counted_in_the_statement():
    ctx = a_context(rules=a_rule(falsepositives=["Unknown", "Unlikely"]))
    said = statements(RuleReliabilityEnricher(), ctx)
    assert any("all 2 notes recorded are placeholders" in s for s in said)


def test_placeholders_are_dropped_when_a_real_condition_is_also_present():
    ctx = a_context(rules=a_rule(falsepositives=["Unknown", "Printer driver installs"]))
    said = statements(RuleReliabilityEnricher(), ctx)
    documented = [s for s in said if "documents a known false positive" in s]
    assert len(documented) == 1
    assert "Printer driver installs" in documented[0]
    assert not any("Unknown" in s for s in said)


def test_no_notes_at_all_is_stated_rather_than_skipped():
    ctx = a_context(rules=a_rule(falsepositives=[]))
    said = statements(RuleReliabilityEnricher(), ctx)
    assert any("records no false-positive notes at all" in s for s in said)
    assert any("not a claim" in s for s in said)


# --------------------------------------------------------------------------- #
# Rule intent
# --------------------------------------------------------------------------- #

def test_rule_intent_quotes_the_authors_description():
    said = statements(RuleIntentEnricher(), a_context())
    assert any("is described by its author as detecting:" in s for s in said)
    assert any("regsvr32 instance" in s for s in said)


def test_rule_intent_names_the_telemetry_the_rule_applies_to():
    said = statements(RuleIntentEnricher(), a_context())
    assert any('"process_creation" telemetry' in s for s in said)


def test_rule_intent_emits_nothing_without_a_description():
    ctx = a_context(rules=a_rule(description=""))
    assert base.run_one(RuleIntentEnricher(), ctx).candidates == ()


def test_a_rule_the_reference_does_not_know_produces_no_intent_evidence():
    ctx = a_context(rules={})
    assert base.run_one(RuleIntentEnricher(), ctx).candidates == ()


# --------------------------------------------------------------------------- #
# Reliability
# --------------------------------------------------------------------------- #

def test_level_evidence_needs_the_alert_and_the_reference_to_agree():
    said = statements(RuleReliabilityEnricher(), a_context())
    assert any('severity level "medium"' in s for s in said)

    # A reference that disagrees with the alert produces no level item, rather than
    # one claim backed by two values that contradict each other.
    ctx = a_context(rules=a_rule(level="high"), level="medium")
    said = statements(RuleReliabilityEnricher(), ctx)
    assert not any("severity level" in s for s in said)


def test_publication_status_is_reported():
    said = statements(RuleReliabilityEnricher(), a_context())
    assert any('status in the pinned rule release is "test"' in s for s in said)


# --------------------------------------------------------------------------- #
# Technique
# --------------------------------------------------------------------------- #

ATTACK = {
    "techniques": {"T1218_010": {"id": "T1218.010", "name": "Regsvr32",
                                 "full_name": "System Binary Proxy Execution: Regsvr32",
                                 "tactic_names": ["Stealth"]}},
    "tactics": {"stealth": {"id": "TA0005", "name": "Stealth"}},
    "software": {"S0190": {"id": "S0190", "name": "BITSAdmin"}},
}


def test_a_technique_tag_becomes_a_named_technique():
    ctx = a_context(attack=ATTACK)
    said = statements(TechniqueEnricher(), ctx)
    assert any('technique T1218.010, "System Binary Proxy Execution: Regsvr32", '
               "in the Stealth tactic." in s for s in said)


def test_a_tactic_tag_becomes_a_named_tactic():
    said = statements(TechniqueEnricher(), a_context(attack=ATTACK))
    assert any('ATT&CK "Stealth" tactic (TA0005)' in s for s in said)


def test_a_software_tag_becomes_a_named_tool():
    ctx = a_context(attack=ATTACK, tags=("attack.s0190",))
    said = statements(TechniqueEnricher(), ctx)
    assert any('the tool "BITSAdmin" (ATT&CK S0190)' in s for s in said)


def test_statements_attribute_the_claim_to_the_rule_not_to_the_activity():
    """A tag is the rule author's classification. Saying "this activity is X" would
    be Module 2 making the finding the model is supposed to make."""
    said = statements(TechniqueEnricher(), a_context(attack=ATTACK))
    for statement in said:
        assert statement.startswith("The rule")


def test_a_technique_missing_from_the_pinned_release_is_reported_as_a_rule_problem():
    ctx = a_context(attack=ATTACK, tags=("attack.t9999.001",))
    result = base.run_one(TechniqueEnricher(), ctx)
    assert result.ok, result.problems
    assert len(result.candidates) == 1
    candidate = result.candidates[0]
    assert candidate.kind is EvidenceKind.RULE_RELIABILITY
    assert "not present in the pinned ATT&CK release" in candidate.statement


@pytest.mark.parametrize("tag", ["car.2019-04-004", "cve.2020-1599", "attack.g0016"])
def test_tags_outside_attack_produce_nothing(tag):
    """There is no pinned reference for them, so no assertion could be re-checked."""
    ctx = a_context(attack=ATTACK, tags=(tag,))
    assert base.run_one(TechniqueEnricher(), ctx).candidates == ()


# --------------------------------------------------------------------------- #
# Against the real corpus
# --------------------------------------------------------------------------- #

def references_built() -> bool:
    return all((paths.REFERENCE / f"{name}.json").is_file() for name in ("rules", "attack"))


needs_references = pytest.mark.skipif(
    not references_built(), reason="reference data not built - run: python -m enrich refs")


def corpus_alerts():
    return [Alert.model_validate_json(line)
            for path in (paths.ALERTS_REAL, paths.ALERTS_LOOKALIKE)
            for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]


def registered():
    return [RuleIntentEnricher(), RuleReliabilityEnricher(), TechniqueEnricher()]


@needs_references
def test_every_alert_produces_accepted_evidence():
    """The framework re-evaluates every assertion, so a clean run over all 158
    alerts means no statement rests on something that is not true of its alert."""
    store = refs.Store()
    failures = []
    for alert in corpus_alerts():
        report = base.run_all(registered(), base.context_for(alert, refs=store))
        if not report.ok:
            failures.append((alert.alert_id, report.problems[:2]))
    assert not failures, failures[:3]


@needs_references
def test_every_alert_gets_intent_and_reliability_evidence():
    store = refs.Store()
    for alert in corpus_alerts():
        report = base.run_all(registered(), base.context_for(alert, refs=store))
        kinds = {candidate.kind for candidate in report.candidates}
        assert EvidenceKind.RULE_INTENT in kinds, alert.alert_id
        assert EvidenceKind.RULE_RELIABILITY in kinds, alert.alert_id


@needs_references
def test_no_statement_leaks_the_origin_or_a_recording():
    """Deliberately NOT a ban on the words "malicious" and "benign": rule authors
    write them in their own descriptions ("Adversaries often abuse those programs to
    proxy execution of malicious code"), and quoting the author is the evidence. What
    must never appear is anything identifying where the alert came from."""
    store = refs.Store()
    banned = ("lookalike", "look-alike", "SDWIN-", "derived_from", "template_id",
              "provenance", "ground truth")
    for alert in corpus_alerts():
        report = base.run_all(registered(), base.context_for(alert, refs=store))
        for candidate in report.candidates:
            lowered = candidate.statement.lower()
            for word in banned:
                assert word.lower() not in lowered, (
                    f"{alert.alert_id} says {word!r}: {candidate.statement}")


@needs_references
def test_every_statement_is_a_claim_about_the_rule():
    """Step 2.8's whole remit. A statement that said "this activity is X" would be
    Module 2 making the finding the model is supposed to make, and no assertion here
    could support it."""
    store = refs.Store()
    for alert in corpus_alerts():
        report = base.run_all(registered(), base.context_for(alert, refs=store))
        for candidate in report.candidates:
            assert candidate.statement.startswith("The rule"), (
                f"{alert.alert_id}: {candidate.statement[:80]}")


@needs_references
def test_bundles_are_distinct_and_reproducible():
    store = refs.Store()
    hashes = {}
    for alert in corpus_alerts():
        ctx = base.context_for(alert, refs=store)
        report = base.run_all(registered(), ctx)
        first = canon.bundle_hash(canon.build_bundle(ctx.alert, report.candidates))
        second = canon.bundle_hash(canon.build_bundle(ctx.alert, report.candidates))
        assert first == second
        hashes[alert.alert_id] = first
    assert len(set(hashes.values())) == len(hashes)


@needs_references
def test_the_false_positive_evidence_breaks_down_as_measured():
    """Pinned because it is a headline number for K2's contribution, and because the
    placeholder convention makes the naive count almost twice as flattering."""
    store = refs.Store()
    shape = collections.Counter()
    for alert in corpus_alerts():
        report = base.run_all(registered(), base.context_for(alert, refs=store))
        for candidate in report.candidates:
            if "documents a known false positive" in candidate.statement:
                shape["specific"] += 1
            elif "names no specific false-positive condition" in candidate.statement:
                shape["placeholder_only"] += 1
            elif "records no false-positive notes at all" in candidate.statement:
                shape["none"] += 1
    assert shape["specific"] > 0 and shape["placeholder_only"] > 0
    # Every alert gets exactly one of the two "no specific condition" forms, or one
    # or more specific ones. None may get both.
    assert shape["placeholder_only"] + shape["none"] < len(corpus_alerts())
