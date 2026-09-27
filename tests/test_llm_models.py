"""Tests for llm.models - the recorded verdict.

The schema's job is to REFUSE things. So most of these tests build something wrong and
require it to raise. A model that accepts everything validates nothing.
"""

from __future__ import annotations

import pytest
from pydantic import ValidationError

from llm import models as m


# --------------------------------------------------------------------------- #
# Builders
# --------------------------------------------------------------------------- #

H = "a" * 64        # a well-formed sha256


def claim(n: int = 1, cites=("E1",), supports=m.Support.MALICIOUS, statement=None) -> m.Claim:
    return m.Claim(claim_id=f"C{n}",
                   statement=statement or f"Claim number {n} about this alert.",
                   cites=tuple(cites), supports=supports)


def verdict(**over) -> m.ModelVerdict:
    base = dict(model_decision=m.Decision.MALICIOUS, confidence=0.8, claims=(claim(1),))
    base.update(over)
    return m.ModelVerdict(**base)


def params(**over) -> m.Params:
    base = dict(temperature=0.0, top_p=1.0, seed=20260923, num_ctx=8192,
                max_output_tokens=768, format_constrained=True)
    base.update(over)
    return m.Params(**base)


def record(**over) -> m.RunRecord:
    p = over.pop("params", params())
    base = dict(
        alert_id="A-0123456789ab", configuration=m.Configuration.EVIDENCE, run_index=0,
        view_name=m.ViewName.EVIDENCE, view_sha256=H, bundle_hash=H,
        prompt_version="p1", prompt_sha256=H,
        model_id="qwen3:8b", model_digest="sha256:abc", params=p, params_sha256=p.sha256,
        called=True, cache_key=H, response_sha256=H,
        parse_ok=True, verdict=verdict(),
        prompt_tokens=1600, response_tokens=420, elapsed_ms=118_000,
    )
    base.update(over)
    return m.RunRecord(**base)


# --------------------------------------------------------------------------- #
# Vocabularies must match what other modules already fixed
# --------------------------------------------------------------------------- #

def test_decisions_match_the_module_one_scorer():
    from corpus.score import DECISIONS
    assert tuple(d.value for d in m.Decision) == DECISIONS


def test_the_failure_taxonomy_has_exactly_the_specified_kinds():
    assert {k.value for k in m.FailureKind} == {
        "empty_response", "not_json", "schema_invalid", "unknown_evidence_id",
        "claim_without_citation", "context_overflow", "backend_error", "timeout"}


def test_three_configurations_share_the_evidence_view_and_one_uses_bare():
    views = list(m.CONFIGURATION_VIEW.values())
    assert views.count(m.ViewName.EVIDENCE) == 3
    assert views.count(m.ViewName.BARE) == 1
    assert set(m.CONFIGURATION_VIEW) == set(m.Configuration)


def test_only_bare_may_omit_citations():
    assert m.Configuration.BARE not in m.CITATIONS_REQUIRED
    assert m.CITATIONS_REQUIRED == {m.Configuration.EVIDENCE, m.Configuration.VERIFIED,
                                    m.Configuration.FULL}


def test_there_is_no_final_decision_field_anywhere():
    """Module 4's field. If it appeared here, a reader of a number could not tell which
    decision it came from."""
    for model in (m.ModelVerdict, m.RunRecord, m.Claim):
        assert "final_decision" not in model.model_fields


# --------------------------------------------------------------------------- #
# Claim
# --------------------------------------------------------------------------- #

def test_a_claim_statement_must_be_one_line():
    with pytest.raises(ValidationError, match="one line"):
        claim(statement="First line.\nSecond line.")


def test_a_claim_statement_has_a_ceiling():
    claim(statement="x" * m.MAX_STATEMENT_CHARS)
    with pytest.raises(ValidationError):
        claim(statement="x" * (m.MAX_STATEMENT_CHARS + 1))


@pytest.mark.parametrize("bad", ["E0", "E01", "7", "e7", "E", "F7", "", "E1.2", "E-1"])
def test_a_malformed_evidence_id_is_rejected(bad):
    with pytest.raises(ValidationError):
        claim(cites=(bad,))


@pytest.mark.parametrize("sloppy", ["E7 ", " E7", "\tE7\n"])
def test_surrounding_whitespace_on_a_citation_is_normalised_not_rejected(sloppy):
    """_Strict sets str_strip_whitespace, so "E7 " arrives as "E7".

    Deliberate. A model that emits a trailing space has not cited a different item, and
    failing the whole verdict over it would record a grounding defect where there is only
    untidy formatting. Rejection is reserved for ids that name nothing."""
    assert claim(cites=(sloppy,)).cites == ("E7",)


def test_duplicate_citations_within_one_claim_collapse():
    """Rule R4. Citing E7 twice means E7 once - untidy, not a different claim."""
    assert claim(cites=("E7", "E3", "E7")).cites == ("E7", "E3")


def test_citation_order_is_preserved():
    assert claim(cites=("E9", "E2", "E5")).cites == ("E9", "E2", "E5")


def test_a_claim_may_cite_nothing_at_the_schema_level():
    """Whether that is allowed depends on the configuration, which a Claim cannot see.
    RunRecord enforces rule R1 where the configuration IS known."""
    assert claim(cites=()).cites == ()


def test_an_unknown_field_on_a_claim_is_rejected():
    with pytest.raises(ValidationError):
        m.Claim(claim_id="C1", statement="x", cites=("E1",),
                supports=m.Support.MALICIOUS, severity="high")


# --------------------------------------------------------------------------- #
# ModelVerdict
# --------------------------------------------------------------------------- #

def test_a_verdict_needs_at_least_one_claim():
    """Rule S3, including when abstaining: WHY there is not enough to decide is itself a
    claim, and on the thinnest bundles the K12 absence evidence supports it directly."""
    with pytest.raises(ValidationError):
        verdict(claims=())


def test_claim_ids_must_be_gapless_and_in_order():
    with pytest.raises(ValidationError, match="C1..C2"):
        verdict(claims=(claim(1), claim(3)))
    with pytest.raises(ValidationError, match="C1..C2"):
        verdict(claims=(claim(2), claim(1)))
    verdict(claims=(claim(1), claim(2)))


def test_two_claims_may_not_state_the_same_thing():
    with pytest.raises(ValidationError, match="double-count"):
        verdict(claims=(claim(1, statement="The same point."),
                        m.Claim(claim_id="C2", statement="the same POINT.",
                                cites=("E2",), supports=m.Support.MALICIOUS)))


def test_abstaining_requires_a_reason():
    with pytest.raises(ValidationError, match="no abstain_reason"):
        verdict(model_decision=m.Decision.ABSTAIN)
    verdict(model_decision=m.Decision.ABSTAIN,
            abstain_reason=m.AbstainReason.INSUFFICIENT_EVIDENCE)


def test_a_reason_without_an_abstention_is_rejected():
    """A model hedging inside a decision it committed to."""
    with pytest.raises(ValidationError, match="but"):
        verdict(abstain_reason=m.AbstainReason.CONFLICTING_EVIDENCE)


@pytest.mark.parametrize("bad", [-0.01, 1.01, 2.0])
def test_confidence_is_bounded(bad):
    with pytest.raises(ValidationError):
        verdict(confidence=bad)


def test_notes_are_optional():
    """Capped at NOTES_CEILING_CHARS by the record, not at MAX_NOTES_CHARS, which is what the
    prompt and schema ASK for. See the asymmetry tests at the end of this file."""
    assert verdict().notes is None
    verdict(notes="x" * m.MAX_NOTES_CHARS)


def test_cited_ids_and_uncited_claims():
    v = verdict(claims=(claim(1, cites=("E1", "E4")),
                        m.Claim(claim_id="C2", statement="Second.", cites=(),
                                supports=m.Support.CONTEXT)))
    assert v.cited_ids == frozenset({"E1", "E4"})
    assert [c.claim_id for c in v.uncited_claims] == ["C2"]


def test_a_verdict_is_frozen():
    with pytest.raises(ValidationError):
        verdict().model_decision = m.Decision.BENIGN


# --------------------------------------------------------------------------- #
# The cache key: rules D2 and D3
# --------------------------------------------------------------------------- #

def test_the_cache_key_signature_admits_nothing_about_the_alert():
    """The enforcement IS the signature. Keying on alert_id would look harmless and would
    silently stop the three evidence configurations sharing one entry per alert."""
    import inspect
    names = set(inspect.signature(m.cache_key).parameters)
    assert names == {"prompt_sha256", "model_id", "model_digest", "params_sha256"}
    for banned in ("alert_id", "origin", "configuration", "view_name", "view", "label"):
        assert banned not in names


def test_the_same_prompt_model_and_params_give_the_same_key():
    a = m.cache_key(H, "qwen3:8b", "sha256:abc", "b" * 64)
    b = m.cache_key(H, "qwen3:8b", "sha256:abc", "b" * 64)
    assert a == b


@pytest.mark.parametrize("field,value", [
    ("prompt_sha256", "c" * 64), ("model_id", "other:8b"),
    ("model_digest", "sha256:zzz"), ("params_sha256", "d" * 64)])
def test_changing_any_input_changes_the_key(field, value):
    base = dict(prompt_sha256=H, model_id="qwen3:8b",
                model_digest="sha256:abc", params_sha256="b" * 64)
    changed = {**base, field: value}
    assert m.cache_key(**base) != m.cache_key(**changed)


def test_the_three_evidence_configurations_resolve_to_one_key():
    """Specification section 7.2, at the level the key can express it: the configuration is
    not an input, so three configurations sharing a prompt share an entry by construction."""
    key = m.cache_key(H, "qwen3:8b", "sha256:abc", "b" * 64)
    for configuration in (m.Configuration.EVIDENCE, m.Configuration.VERIFIED,
                          m.Configuration.FULL):
        assert m.CONFIGURATION_VIEW[configuration] is m.ViewName.EVIDENCE
        assert m.cache_key(H, "qwen3:8b", "sha256:abc", "b" * 64) == key


def test_params_hash_changes_with_every_parameter():
    base = params()
    for field, value in (("temperature", 0.7), ("top_p", 0.9), ("seed", 1),
                         ("num_ctx", 4096), ("max_output_tokens", 512),
                         ("format_constrained", False)):
        assert params(**{field: value}).sha256 != base.sha256, field
    assert params(stop=("</end>",)).sha256 != base.sha256


# --------------------------------------------------------------------------- #
# RunRecord
# --------------------------------------------------------------------------- #

def test_a_well_formed_record_validates():
    assert record().parse_ok


def test_a_record_may_not_carry_both_a_verdict_and_a_failure():
    with pytest.raises(ValidationError, match="also recorded"):
        record(failure=m.Failure(kind=m.FailureKind.NOT_JSON))


def test_a_failed_record_may_not_carry_a_verdict():
    """Rule F3: a failed alert has NO prediction, and corpus/score.py counts a missing
    prediction as an error. Both fields set would let a failure be scored as a decision."""
    with pytest.raises(ValidationError, match="also recorded"):
        record(parse_ok=False, failure=m.Failure(kind=m.FailureKind.NOT_JSON))


def test_a_failed_record_needs_a_failure_kind():
    with pytest.raises(ValidationError, match="no failure kind"):
        record(parse_ok=False, verdict=None)


def test_a_passing_record_needs_a_verdict():
    with pytest.raises(ValidationError, match="no verdict"):
        record(verdict=None, failure=None)


def test_the_view_must_match_the_configuration():
    with pytest.raises(ValidationError, match="is given the"):
        record(configuration=m.Configuration.BARE, view_name=m.ViewName.EVIDENCE)
    with pytest.raises(ValidationError, match="is given the"):
        record(configuration=m.Configuration.FULL, view_name=m.ViewName.BARE)


def test_an_uncited_claim_is_not_a_verdict_in_an_evidence_configuration():
    """Rule R1 enforced where the configuration is known."""
    uncited = verdict(claims=(claim(1, cites=()),))
    with pytest.raises(ValidationError, match="claim_without_citation"):
        record(configuration=m.Configuration.VERIFIED, verdict=uncited)


def test_an_uncited_claim_is_allowed_in_the_bare_configuration():
    """Section 7.3: the bare view has no ids to cite. The declared exception."""
    uncited = verdict(claims=(claim(1, cites=()),))
    assert record(configuration=m.Configuration.BARE,
                  view_name=m.ViewName.BARE, verdict=uncited).parse_ok


def overflow(**over) -> m.RunRecord:
    base = dict(parse_ok=False, verdict=None,
                failure=m.Failure(kind=m.FailureKind.CONTEXT_OVERFLOW))
    base.update(over)
    return record(**base)


def test_a_prompt_refused_before_the_call_has_no_response():
    """Rule D5, first half: measured against the budget and refused."""
    assert not overflow(called=False, response_sha256=None).called


def test_a_prompt_discovered_truncated_after_the_call_keeps_its_response():
    """Rule D5, second half, and the dangerous one.

    A local runtime asked for a prompt longer than its context window does not refuse: it drops
    the FRONT of the prompt and answers anyway. The only evidence is the prompt-token count it
    reports afterwards. The response exists and is discarded, and `called` is what distinguishes
    a prompt that was refused from one that was truncated.
    """
    assert overflow(called=True, response_sha256=H).called


def test_no_response_may_be_hashed_when_the_call_was_skipped():
    with pytest.raises(ValidationError, match="no response exists"):
        overflow(called=False, response_sha256=H)


def test_a_call_that_happened_must_hash_its_response():
    with pytest.raises(ValidationError, match="must be hashed"):
        overflow(called=True, response_sha256=None)


def test_only_context_overflow_may_skip_the_call():
    assert m.MAY_SKIP_THE_CALL == {m.FailureKind.CONTEXT_OVERFLOW}
    for kind in m.FailureKind:
        if kind in m.MAY_SKIP_THE_CALL:
            continue
        with pytest.raises(ValidationError, match="permits skipping"):
            record(parse_ok=False, verdict=None, called=False, response_sha256=None,
                   failure=m.Failure(kind=kind))


@pytest.mark.parametrize("kind", [m.FailureKind.BACKEND_ERROR, m.FailureKind.TIMEOUT])
def test_a_backend_that_returned_nothing_was_still_called(kind):
    assert record(parse_ok=False, verdict=None, called=True, response_sha256=None,
                  failure=m.Failure(kind=kind)).called
    with pytest.raises(ValidationError, match="returned nothing to hash"):
        record(parse_ok=False, verdict=None, called=True, response_sha256=H,
               failure=m.Failure(kind=kind))


def test_an_empty_response_still_has_a_hash():
    """An empty answer is an answer: it is cacheable, and a re-run must reproduce it."""
    assert record(parse_ok=False, verdict=None, called=True, response_sha256=H,
                  failure=m.Failure(kind=m.FailureKind.EMPTY_RESPONSE)).response_sha256 == H


def test_a_successful_call_must_hash_its_response():
    with pytest.raises(ValidationError, match="must be hashed"):
        record(response_sha256=None)


def test_a_call_cannot_be_skipped_without_a_reason():
    with pytest.raises(ValidationError, match="not one that"):
        record(called=False, response_sha256=None, parse_ok=False, verdict=None,
               failure=m.Failure(kind=m.FailureKind.NOT_JSON))


# --------------------------------------------------------------------------- #
# Identity: rule D6
# --------------------------------------------------------------------------- #

def test_timing_is_outside_a_records_identity():
    """Two identical runs differ in how long they took and in nothing else, so comparing
    them is a hash comparison rather than a judgement."""
    fast = record(elapsed_ms=90_000, prompt_tokens=1600, response_tokens=420)
    slow = record(elapsed_ms=150_000, prompt_tokens=1600, response_tokens=999)
    assert fast.identity_sha256 == slow.identity_sha256
    assert "elapsed_ms" not in fast.identity()


def test_changing_anything_substantive_changes_the_identity():
    base = record()
    for field, value in (("run_index", 1), ("prompt_version", "p2"),
                         ("prompt_sha256", "e" * 64), ("model_id", "other:8b"),
                         ("view_sha256", "f" * 64), ("bundle_hash", "0" * 64)):
        assert record(**{field: value}).identity_sha256 != base.identity_sha256, field


def test_timing_fields_are_exactly_the_declared_set():
    """Deliberately an EXACT set, not a subset. Anything listed here is excluded from a record's
    identity, so this assertion is the gate that stops something substantive being moved out of
    rule D6's determinism check by adding one line to a frozenset. Widening it is allowed; widening
    it without coming here and saying which new field is a measurement rather than a finding is not.

    Every member is something the same call could legitimately report differently on a second run
    on the same machine: three token and duration totals, the two per-phase durations behind
    elapsed_ms, and the size of a thinking block that reaches neither the verdict nor the record's
    meaning.
    """
    assert m.TIMING_FIELDS <= set(m.RunRecord.model_fields)
    assert m.TIMING_FIELDS == {"prompt_tokens", "response_tokens", "elapsed_ms",
                               "prefill_ms", "generate_ms", "thinking_chars"}


def test_provenance_fields_are_exactly_the_declared_set():
    """The same gate, for the fields that describe how a record came to exist rather than what it
    measures. All three are outside identity, so a record served from the cache on a second attempt
    still hashes equal to one freshly called first time. Nothing carrying the model's own output may
    be added here - that would hide a real difference from rule D6's determinism check."""
    assert m.PROVENANCE_FIELDS <= set(m.RunRecord.model_fields)
    assert m.PROVENANCE_FIELDS == {"attempt", "done_reason", "from_cache"}


def test_a_cached_record_hashes_equal_to_a_freshly_called_one():
    """The point of keeping from_cache outside identity: the ablation's three evidence
    configurations share one cache entry per alert, so most of a full-corpus run is served without a
    call, and those records must still compare equal to the one that paid for the bytes."""
    called = record(from_cache=False, elapsed_ms=740_000, prompt_tokens=3923, response_tokens=420)
    cached = record(from_cache=True, elapsed_ms=0, prompt_tokens=0, response_tokens=0)
    assert called.identity_sha256 == cached.identity_sha256


def test_the_two_excluded_sets_do_not_overlap():
    """They are excluded for different reasons and are reported differently; a field in both would
    make it ambiguous which reason applies."""
    assert not (m.TIMING_FIELDS & m.PROVENANCE_FIELDS)


def test_nothing_substantive_is_excluded_from_identity():
    """The fields that decide what a record SAYS must all survive into its identity."""
    excluded = m.TIMING_FIELDS | m.PROVENANCE_FIELDS
    declared = set(m.RunRecord.model_fields)
    # Stated positively and completely: every field of the record that is NOT one of the two
    # excluded sets. Derived from the model rather than typed out, so a field added later is
    # covered by this test on the day it is added.
    substantive = declared - excluded
    assert substantive, "no substantive fields found - the sets have swallowed the record"
    sample = record()
    for field in substantive:
        assert field in sample.identity(), f"{field} is missing from a record's identity"
    for field in excluded:
        assert field in declared, f"{field} is excluded from identity but is not a record field"
        assert field not in sample.identity(), f"{field} should not be in identity"


def test_the_expected_cache_key_is_derived_from_the_records_own_fields():
    r = record()
    assert r.expected_cache_key == m.cache_key(r.prompt_sha256, r.model_id,
                                              r.model_digest, r.params_sha256)


# --------------------------------------------------------------------------- #
# Round trip through canonical JSON
# --------------------------------------------------------------------------- #

def test_a_record_survives_a_canonical_json_round_trip():
    """Records are written as one canonical JSON line each and read back by validate."""
    import json

    from enrich import canon
    original = record()
    line = canon.canonical_json(original.model_dump(mode="json"))
    restored = m.RunRecord.model_validate(json.loads(line))
    assert restored == original
    assert restored.identity_sha256 == original.identity_sha256


def test_a_prompt_is_hashed_as_text_not_as_json():
    """The same convention enrich.views.digest uses for a view."""
    from enrich import canon, views
    spec = m.PromptSpec(version="p1", text="You are triaging an alert.\n")
    assert spec.sha256 == views.digest(spec.text)
    assert spec.sha256 == canon.sha256_hex(spec.text.encode("utf-8"))


# --------------------------------------------------------------------------- #
# Request budgets versus record ceilings
# --------------------------------------------------------------------------- #

def test_a_record_accepts_more_notes_than_the_prompt_asks_for():
    """A request budget bounds generation cost and is only worth anything at the moment of
    asking. Enforcing it again on the way in rejects work already paid for, and makes records
    written under an earlier budget unreadable - which is not hypothetical: it broke the pilot
    records that motivated the change."""
    assert m.MAX_NOTES_CHARS < m.NOTES_CEILING_CHARS
    verdict(notes="x" * m.NOTES_CEILING_CHARS)
    with pytest.raises(ValidationError):
        verdict(notes="x" * (m.NOTES_CEILING_CHARS + 1))


def test_the_claim_cap_is_not_enforced_by_the_record():
    """Same asymmetry. The grammar prevents the overrun where prevention is free; a validator
    ceiling would only destroy a verdict whose cost was already spent."""
    over = tuple(claim(n, cites=("E1",), statement=f"Claim number {n} about this alert.")
                 for n in range(1, m.MAX_CLAIMS + 3))
    assert len(over) > m.MAX_CLAIMS
    assert len(verdict(claims=over).claims) == len(over)


def test_the_schema_and_the_prompt_both_ask_for_the_cap():
    from llm import prompt, schema
    assert schema.verdict_schema()["properties"]["claims"]["maxItems"] == m.MAX_CLAIMS
    assert str(m.MAX_CLAIMS) in prompt.OUTPUT_CONTRACT
    assert str(m.MAX_NOTES_CHARS) in prompt.OUTPUT_CONTRACT


# --------------------------------------------------------------------------- #
# Rule D9 - what a re-run may and may not attempt again. This is the rule most likely to be
# loosened by someone trying to raise a parse rate, so it is pinned by name rather than by count.
# --------------------------------------------------------------------------- #

def test_only_the_failures_that_produced_nothing_may_be_retried():
    assert m.RETRYABLE_FAILURES == {m.FailureKind.TIMEOUT, m.FailureKind.BACKEND_ERROR}


def test_no_failure_carrying_model_output_is_retryable():
    """Retrying these would call the model again because its first answer was not liked."""
    for kind in (m.FailureKind.EMPTY_RESPONSE, m.FailureKind.NOT_JSON,
                 m.FailureKind.SCHEMA_INVALID, m.FailureKind.UNKNOWN_EVIDENCE_ID,
                 m.FailureKind.CLAIM_WITHOUT_CITATION):
        assert kind not in m.RETRYABLE_FAILURES, f"{kind.value} must stand as a result"


def test_a_deterministic_refusal_is_not_retryable():
    """The identical prompt is refused identically, so a retry could only waste time."""
    assert m.FailureKind.CONTEXT_OVERFLOW not in m.RETRYABLE_FAILURES


def test_a_retryable_failure_left_no_response_to_hash():
    """The structural reason the set is safe: if there are no response bytes, there is no output a
    retry could be selecting for. Stated as an invariant so the two sets cannot drift apart."""
    assert m.RETRYABLE_FAILURES <= m.NO_RESPONSE_FAILURES


# --------------------------------------------------------------------------- #
# Rule D10 - the measurements the record keeps, and why they sit outside identity.
# --------------------------------------------------------------------------- #

def test_the_per_phase_timings_are_outside_identity():
    """A retry that reused a warm prefix cache must still hash equal to a cold first attempt, or
    D6's determinism check reports a disagreement that is really a difference in luck."""
    for field in ("prefill_ms", "generate_ms", "thinking_chars", "attempt", "done_reason"):
        assert field in (m.TIMING_FIELDS | m.PROVENANCE_FIELDS), field


def test_two_records_differing_only_in_attempt_share_an_identity():
    first = record(attempt=0, elapsed_ms=600_000, prefill_ms=500_000)
    retry = record(attempt=1, elapsed_ms=220_000, prefill_ms=20_000)
    assert first.identity_sha256 == retry.identity_sha256


def test_the_new_measurements_default_so_older_records_still_load():
    """Records written before step 3.11d carry none of these fields."""
    older = record()
    assert older.prefill_ms == 0 and older.generate_ms == 0
    assert older.thinking_chars == 0 and older.attempt == 0
    assert older.done_reason == ""
