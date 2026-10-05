"""Tests for llm.prompt - rules P1 to P7 of docs/triage-spec.md.

These are the tests that stop the ablation from being unsound. Most of them run over all 158
real views rather than a fixture, because a rule that holds on a synthetic example and fails on
one real alert is a rule that failed.
"""

from __future__ import annotations

import json
import re

import pytest

from enrich import views as enrich_views
from llm import models as m
from llm import paths, prompt

EVIDENCE_CONFIGS = (m.Configuration.EVIDENCE, m.Configuration.VERIFIED, m.Configuration.FULL)

# Generic words that appear in the role description for their ordinary English meaning and
# also happen to occur as an event value. Measured on the built corpus: exactly one, from
# "security operations centre analyst". Listed rather than tolerated by a length threshold,
# so a second collision has to be looked at rather than absorbed.
ROLE_VOCABULARY = frozenset({"security"})


@pytest.fixture(scope="module")
def real_views() -> dict[str, dict]:
    if not paths.VIEWS.is_file():
        pytest.skip("evidence not built; run python -m enrich build")
    return enrich_views.read_views(paths.VIEWS)


@pytest.fixture(scope="module")
def real_alerts() -> dict[str, dict]:
    if not paths.BUNDLES.is_file():
        pytest.skip("evidence not built")
    out = {}
    for line in paths.BUNDLES.read_text(encoding="ascii").splitlines():
        if line.strip():
            record = json.loads(line)
            out[record["alert_id"]] = record["bundle"]["alert"]
    return out


def flat_event(alert: dict) -> dict:
    flat: dict = {}
    for key, value in (alert.get("event") or {}).items():
        if isinstance(value, dict):
            flat.update(value)
        else:
            flat[key] = value
    return flat


# --------------------------------------------------------------------------- #
# P1: the view goes in verbatim, once
# --------------------------------------------------------------------------- #

def test_the_view_appears_byte_for_byte_in_every_prompt(real_views):
    for alert_id, entry in real_views.items():
        for configuration in m.Configuration:
            view = entry["text"][m.CONFIGURATION_VIEW[configuration].value]
            text = prompt.build(view, configuration).text
            assert view in text, f"{alert_id}/{configuration.value}: view not verbatim"


def test_the_view_appears_exactly_once(real_views):
    """Twice would double the prompt and let a model answer from a copy the record does not
    account for."""
    for alert_id, entry in real_views.items():
        for configuration in m.Configuration:
            view = entry["text"][m.CONFIGURATION_VIEW[configuration].value]
            assert prompt.build(view, configuration).text.count(view) == 1, alert_id


def test_the_bare_view_is_not_smuggled_into_an_evidence_prompt(real_views):
    """The evidence view already begins with the bare view (rule V1), so the bare text is
    present as a prefix and must not be present a second time on its own."""
    for alert_id, entry in real_views.items():
        text = prompt.build(entry["text"]["evidence"], m.Configuration.EVIDENCE).text
        assert text.count(entry["text"]["bare"]) == 1, alert_id


def test_an_empty_view_is_refused():
    with pytest.raises(ValueError, match="empty"):
        prompt.build("", m.Configuration.EVIDENCE)


# --------------------------------------------------------------------------- #
# P2: the instructions state no fact about the alert
# --------------------------------------------------------------------------- #

def test_no_alert_identifier_appears_in_the_instructions(real_alerts):
    for configuration in m.Configuration:
        instructions = prompt.instructions(configuration).lower()
        for alert_id, alert in real_alerts.items():
            assert alert_id.lower() not in instructions
            assert alert["host"].lower() not in instructions
            if alert.get("user"):
                assert alert["user"].lower() not in instructions
            assert alert["rule"]["rule_id"].lower() not in instructions
            assert alert["rule"]["title"].lower() not in instructions


def test_no_event_value_appears_in_the_instructions(real_alerts):
    """Every fact reaches the model through the view and nowhere else."""
    for configuration in m.Configuration:
        instructions = prompt.instructions(configuration).lower()
        for alert_id, alert in real_alerts.items():
            for field, value in flat_event(alert).items():
                text = str(value).strip().lower()
                if len(text) < 3 or text in ROLE_VOCABULARY:
                    continue
                assert text not in instructions, (
                    f"{alert_id}: event value {field}={value!r} appears in the instructions")


def test_removing_the_view_leaves_no_alert_content(real_views, real_alerts):
    """The strong form: with the view deleted from the assembled prompt, what remains is the
    instruction text and the fencing, and nothing else."""
    for alert_id, entry in real_views.items():
        for configuration in m.Configuration:
            view = entry["text"][m.CONFIGURATION_VIEW[configuration].value]
            remainder = prompt.build(view, configuration).text.replace(view, "")
            assert alert_id not in remainder
            assert real_alerts[alert_id]["host"] not in remainder


# --------------------------------------------------------------------------- #
# P7: no evidence id in the instructions
# --------------------------------------------------------------------------- #

def test_the_instructions_contain_no_evidence_id():
    """The rule easiest to break by accident and hardest to notice afterwards.

    The natural way to explain a citation format is to show one - "cites": ["E4", "E7"] - and a
    small model shown E4 and E7 in its instructions will reach for E4 and E7. That is not a
    formatting problem; it is a grounding result produced by the prompt. The schema is therefore
    described in words, with the output shape guaranteed by constrained decoding instead.
    """
    for configuration in m.Configuration:
        found = prompt.EVIDENCE_ID_IN_TEXT.findall(prompt.instructions(configuration))
        assert not found, f"{configuration.value}: instructions name evidence id(s) {found}"


def test_the_instructions_contain_no_worked_json_example():
    """An example object would carry example values, and example values anchor a small model."""
    for configuration in m.Configuration:
        text = prompt.instructions(configuration)
        assert "{" not in text and "}" not in text, "the instructions contain a JSON literal"
        assert '": "' not in text, "the instructions contain a JSON key-value pair"


# --------------------------------------------------------------------------- #
# P3: no prior over the labels
# --------------------------------------------------------------------------- #

def test_the_instructions_contain_no_banned_phrase():
    for configuration in m.Configuration:
        text = prompt.instructions(configuration).lower()
        for phrase, reason in prompt.BANNED_PHRASES:
            assert phrase.lower() not in text, (
                f"{configuration.value}: instructions say {phrase!r} - {reason}")


def test_the_banned_list_names_the_answer_key_and_the_lookalikes():
    """Reading the list is part of reviewing the prompt, so its coverage is asserted."""
    phrases = {phrase.lower() for phrase, _ in prompt.BANNED_PHRASES}
    for required in ("label", "ground truth", "origin", "provenance",
                     "synthetic", "look-alike", "base rate"):
        assert required in phrases


def test_the_instructions_never_state_a_proportion():
    """A number with a percent sign, or a fraction in words, would be a prior over the labels."""
    for configuration in m.Configuration:
        text = prompt.instructions(configuration)
        assert not re.search(r"\d\s*%", text)
        assert not re.search(r"\b(half|third|quarter|two-thirds)\b", text, re.IGNORECASE)


# --------------------------------------------------------------------------- #
# The section 7.3 exception, and nothing more than it
# --------------------------------------------------------------------------- #

def test_only_bare_gets_the_empty_citation_instruction():
    assert prompt.citation_rules(m.Configuration.BARE) == prompt.CITATION_RULES_BARE
    for configuration in EVIDENCE_CONFIGS:
        assert prompt.citation_rules(configuration) == prompt.CITATION_RULES_EVIDENCE


def test_the_three_evidence_configurations_share_one_instruction_text():
    texts = {prompt.instructions(c) for c in EVIDENCE_CONFIGS}
    assert len(texts) == 1


def test_the_two_prompts_differ_in_the_citation_block_and_nowhere_else():
    """Section 7.3 claims the difference is one block. This is that claim, checked.

    A change leaking into ROLE or OUTPUT_CONTRACT would add a hunk here, and the bare ->
    evidence comparison would then confound more than the one thing it already confounds.
    """
    diff = prompt.instruction_diff()
    hunks = [line for line in diff.splitlines() if line.startswith("@@")]
    assert len(hunks) == 1, f"expected one hunk, got {len(hunks)}:\n{diff}"
    changed = [line for line in diff.splitlines()
               if line.startswith(("+", "-")) and not line.startswith(("+++", "---"))]
    evidence_block = prompt.CITATION_RULES_EVIDENCE
    bare_block = prompt.CITATION_RULES_BARE
    for line in changed:
        body = line[1:]
        assert body in evidence_block or body in bare_block, (
            f"the prompts differ outside the citation block: {line!r}")


def test_the_published_diff_is_not_empty():
    """It goes into docs/triage-datasheet.md, where a reader is entitled to see exactly what
    differed rather than take a sentence's word for it."""
    diff = prompt.citation_rules_diff()
    assert diff.strip()
    assert "citation_rules (bare)" in diff


def test_the_published_diff_is_actually_in_the_datasheet():
    """`llm/prompt.py` claims this diff is published verbatim in the datasheet. For most of Module 3
    it was not, which is the same kind of drift as a specification table that no longer matches the
    code it describes. Checked rather than asserted."""
    from llm import paths
    if not paths.TRIAGE_DATASHEET.is_file():
        pytest.skip("datasheet not written yet")
    published = paths.TRIAGE_DATASHEET.read_text(encoding="utf-8")
    for line in prompt.citation_rules_diff().splitlines():
        if line.strip():
            assert line in published, (
                f"the datasheet does not carry this line of the published diff: {line!r}")


# --------------------------------------------------------------------------- #
# The property the whole ablation rests on (section 7.2)
# --------------------------------------------------------------------------- #

def test_the_three_evidence_configurations_produce_an_identical_prompt(real_views):
    """So they resolve to one cache entry per alert, and one model call serves all three.

    If this ever failed, the differences between their scores would contain model variance as
    well as the effect of the verifier, and the ablation would be measuring two things at once.
    """
    for alert_id, entry in real_views.items():
        digests = {prompt.build(entry["text"]["evidence"], c).sha256 for c in EVIDENCE_CONFIGS}
        assert len(digests) == 1, alert_id


def test_the_bare_prompt_differs_from_the_evidence_prompt(real_views):
    for alert_id, entry in real_views.items():
        bare = prompt.build(entry["text"]["bare"], m.Configuration.BARE).sha256
        evidence = prompt.build(entry["text"]["evidence"], m.Configuration.EVIDENCE).sha256
        assert bare != evidence, alert_id


def test_every_alert_gets_a_distinct_prompt(real_views):
    """Two alerts sharing a prompt would share a cache entry and one would be answered with
    the other's response."""
    digests = {prompt.build(e["text"]["evidence"], m.Configuration.EVIDENCE).sha256
               for e in real_views.values()}
    assert len(digests) == len(real_views)


# --------------------------------------------------------------------------- #
# The output contract must describe the schema that actually exists
# --------------------------------------------------------------------------- #

@pytest.mark.parametrize("version", sorted(prompt.TEXTS))
def test_every_verdict_field_is_named_in_the_output_contract(version):
    """If the schema gains a field and the prompt does not mention it, the model cannot know
    to emit it, and every response fails validation for a reason no message explains. And the
    reverse: a field the version's schema does not have must not be asked for."""
    from llm import schema
    _, contract = prompt.TEXTS[version]
    asked = schema.verdict_schema(schema.schema_version_for(version))["properties"]
    for field in m.ModelVerdict.model_fields:
        if field in asked:
            assert field in contract, f"{version} never names the verdict field {field!r}"
        else:
            assert field not in contract, (
                f"{version} names {field!r}, which its schema does not have")
    for field in m.MODEL_SUPPLIED_CLAIM_FIELDS:
        assert field in contract, f"the prompt never names the claim field {field!r}"
    for field in m.PARSER_ASSIGNED_CLAIM_FIELDS:
        assert field not in contract, (
            f"the prompt asks for {field!r}, which the parser assigns (section 3.1)")


@pytest.mark.parametrize("version", sorted(prompt.TEXTS))
def test_every_enum_value_is_named_in_the_output_contract(version):
    from llm import schema
    _, contract = prompt.TEXTS[version]
    schema_version = schema.schema_version_for(version)
    values = list(schema.decisions(schema_version)) + [s.value for s in m.Support]
    if schema.allows_abstain(schema_version):
        values += [r.value for r in m.AbstainReason]
    for value in values:
        assert f'"{value}"' in contract, f"{version} never names {value!r}"


# --------------------------------------------------------------------------- #
# Study 2: t5, the forced lean (docs/study2-spec.md section 2)
# --------------------------------------------------------------------------- #

def test_t5_never_offers_declining():
    """C1/C3: the t5 instructions give the model no way to abstain and no invitation to."""
    for configuration in m.Configuration:
        text = prompt.instructions(configuration, "t5").lower()
        for word in ("abstain", "decline", "insufficient_evidence", "conflicting_evidence",
                     "outside_scope"):
            assert word not in text, f"{configuration.value}: t5 says {word!r}"


def test_t5_says_the_choice_is_checked_and_can_be_withdrawn():
    """C3: abstention moves to the policy, and the model is told so."""
    text = prompt.instructions(m.Configuration.EVIDENCE, "t5")
    assert "You must choose one of the two" in text
    assert "withdraws your choice" in text


def test_t5_changes_only_what_the_study_2_spec_allows():
    """C4: confidence definition, claim contract, the cap and both citation blocks are t4's.

    The contracts are compared line by line. Every line t5 drops or adds must be one of the
    declared changes: the model_decision line, the abstain_reason block, and the one sentence
    about declining.
    """
    import difflib
    _, t4 = prompt.TEXTS["t4"]
    _, t5 = prompt.TEXTS["t5"]
    removed = [l[1:] for l in difflib.ndiff(t4.splitlines(), t5.splitlines()) if l.startswith("- ")]
    added = [l[1:] for l in difflib.ndiff(t4.splitlines(), t5.splitlines()) if l.startswith("+ ")]
    allowed_removed = ("model_decision", "abstain_reason", '"insufficient_evidence"',
                       '"conflicting_evidence"', '"outside_scope"', "settle", "Apply the distinction",
                       "Give at least one claim even when you decline", "is itself a claim",
                       "whichever of these three", "ways at once, so more", "however much were added")
    for line in removed:
        assert any(token in line for token in allowed_removed), f"t5 drops an undeclared line: {line!r}"
    for line in added:
        assert ("model_decision" in line or "must give one of the two" in line
                or line.strip() == "Give at least one claim."), f"t5 adds an undeclared line: {line!r}"
    assert prompt.citation_rules(m.Configuration.EVIDENCE) == prompt.CITATION_RULES_EVIDENCE
    assert prompt.citation_rules(m.Configuration.BARE) == prompt.CITATION_RULES_BARE


@pytest.mark.parametrize("version", sorted(prompt.TEXTS))
def test_each_stored_version_differs_between_bare_and_evidence_in_one_hunk(version):
    diff = prompt.instruction_diff(version)
    hunks = [line for line in diff.splitlines() if line.startswith("@@")]
    assert len(hunks) == 1, f"{version}: expected one hunk, got {len(hunks)}"


def test_t4_still_reassembles_to_the_text_study_1_was_run_under():
    """Making t5 current must not change one byte of what Study 1's records were built from."""
    for configuration in m.Configuration:
        assert prompt.instruction_digest(configuration, "t4") == prompt.pinned_digest(configuration, "t4")


def test_an_unknown_version_has_no_text():
    with pytest.raises(ValueError):
        prompt.instructions(m.Configuration.EVIDENCE, "t3")


def test_the_contract_states_the_declared_ceilings():
    assert str(m.MAX_STATEMENT_CHARS) in prompt.OUTPUT_CONTRACT
    assert str(m.MAX_NOTES_CHARS) in prompt.OUTPUT_CONTRACT


def test_the_contract_requires_at_least_one_claim_even_when_abstaining():
    """Rule S3. A verdict with no claims would fail schema validation, so the prompt has to
    say so or the failure is the prompt's fault rather than the model's."""
    assert "at least one claim" in prompt.OUTPUT_CONTRACT.lower()


# --------------------------------------------------------------------------- #
# Freezing: rules P5 and P6
# --------------------------------------------------------------------------- #

@pytest.mark.parametrize("version", sorted(prompt.TEXTS))
def test_every_stored_text_matches_its_pinned_digest(version):
    for configuration in m.Configuration:
        pinned = prompt.pinned_digest(configuration, version)
        assert pinned, f"{configuration.value} has no pinned digest for {version}"
        assert pinned == prompt.instruction_digest(configuration, version)


def test_the_instruction_text_matches_its_pinned_digest():
    """Editing the prompt without bumping PROMPT_VERSION fails here.

    That is the whole mechanism behind rule P6: a run record's prompt_version means one exact
    text, not "whatever prompt.py said that day". If this fails and the change was deliberate,
    add a new PROMPT_VERSION and pin its digests; do not edit the pinned value in place while
    recorded runs exist under it.
    """
    for configuration in m.Configuration:
        pinned = prompt.pinned_digest(configuration)
        assert pinned, f"{configuration.value} has no pinned digest for {prompt.PROMPT_VERSION}"
        assert pinned == prompt.instruction_digest(configuration), (
            f"{configuration.value}: the instruction text changed under version "
            f"{prompt.PROMPT_VERSION}")


def test_only_two_instruction_variants_exist():
    assert len(prompt.PINNED_INSTRUCTION_DIGESTS[prompt.PROMPT_VERSION]) == 2
    assert len({prompt.instruction_digest(c) for c in m.Configuration}) == 2


def test_the_prompt_spec_records_the_version_it_was_built_with(real_views):
    entry = next(iter(real_views.values()))
    spec = prompt.build(entry["text"]["evidence"], m.Configuration.EVIDENCE)
    assert spec.version == prompt.PROMPT_VERSION
    assert re.fullmatch(r"[0-9a-f]{64}", spec.sha256)


# --------------------------------------------------------------------------- #
# Assembly mechanics
# --------------------------------------------------------------------------- #

def test_parts_concatenate_to_exactly_what_was_hashed(real_views):
    """A backend sending system and user separately must send what the record claims."""
    for entry in real_views.values():
        view = entry["text"]["evidence"]
        system, user = prompt.parts(view, m.Configuration.EVIDENCE)
        assert system + prompt.SEPARATOR + user == prompt.build(view, m.Configuration.EVIDENCE).text


def test_the_alert_is_fenced_on_both_sides(real_views):
    entry = next(iter(real_views.values()))
    text = prompt.build(entry["text"]["evidence"], m.Configuration.EVIDENCE).text
    assert text.count(prompt.RULE) == 2


def test_the_prompt_is_deterministic(real_views):
    entry = next(iter(real_views.values()))
    first = prompt.build(entry["text"]["evidence"], m.Configuration.FULL)
    second = prompt.build(entry["text"]["evidence"], m.Configuration.FULL)
    assert first == second and first.sha256 == second.sha256


# --------------------------------------------------------------------------- #
# The lower bound on CHARS_PER_TOKEN_FLOOR (rules D5 and D8 together).
#
# The upper bound - the floor must not over-state chars per token, or an over-long prompt is
# admitted - is asserted in test_llm_run.py against the lowest observed density. That bound alone is
# not enough. A floor set too LOW refuses prompts the runtime would have accepted, and because the
# refusal lands on whichever bundles sit nearest the limit, it removes the LARGEST alerts and only
# those, recorded as a legitimate context_overflow. That is the size-correlated exclusion rule D8
# forbids, and it is invisible in any test that only checks the floor's arithmetic.
#
# So this checks the property directly, against every real prompt in the corpus. A floor of 2.0 -
# briefly committed at step 3.11d - fails here on A-5a3930fedb9f, the largest evidence bundle:
# 15,020 characters estimates 7,510 tokens against a 7,168-token budget.
# --------------------------------------------------------------------------- #

def test_no_real_prompt_is_refused_by_the_pre_call_estimate(real_views):
    from llm import run as run_module
    budget = run_module.prompt_budget(run_module.DEFAULT_PARAMS)
    worst = None
    for alert_id, entry in real_views.items():
        for configuration in m.Configuration:
            view = entry["text"][m.CONFIGURATION_VIEW[configuration].value]
            spec = prompt.build(view, configuration)
            estimated = run_module.estimate_tokens(spec.text)
            if worst is None or estimated > worst[0]:
                worst = (estimated, alert_id, configuration.value, len(spec.text))
            assert estimated <= budget, (
                f"{alert_id} {configuration.value}: {len(spec.text)} characters estimates "
                f"{estimated} tokens at {run_module.CHARS_PER_TOKEN_FLOOR} chars/token, over the "
                f"{budget}-token budget. The floor is too LOW: this prompt would be refused before "
                f"the call and the largest bundles would drop out of every downstream number.")
    estimated, alert_id, configuration, chars = worst
    # Margin left at the top, so a later prompt version cannot cross the line unnoticed.
    assert estimated <= budget, worst
    assert chars / budget < run_module.CHARS_PER_TOKEN_FLOOR, (
        f"the longest prompt ({alert_id} {configuration}, {chars} characters) needs a floor of at "
        f"least {chars / budget:.3f}; it is {run_module.CHARS_PER_TOKEN_FLOOR}")
