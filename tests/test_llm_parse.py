"""Tests for llm.parse - hand-written responses only, no model anywhere.

The parser's job is to classify, not to rescue. So these tests mostly hand it something wrong
and check it is named correctly, because a failure taxonomy is only worth the accuracy of the
name it puts on each failure.
"""

from __future__ import annotations

import json

import pytest

from llm import models as m
from llm import parse, paths

IDS = frozenset(f"E{n}" for n in range(1, 25))       # a 24-item bundle
EVIDENCE = m.Configuration.EVIDENCE
BARE = m.Configuration.BARE


def body(**over) -> bytes:
    payload = {
        "model_decision": "malicious",
        "confidence": 0.85,
        "claims": [{"statement": "The command line carries an encoded payload.",
                    "cites": ["E7"], "supports": "malicious"}],
    }
    payload.update(over)
    return json.dumps(payload).encode("utf-8")


def run(raw: bytes, configuration=EVIDENCE, valid=IDS, withheld=0) -> parse.ParseOutcome:
    return parse.parse(raw, valid_ids=valid, configuration=configuration, withheld=withheld)


# --------------------------------------------------------------------------- #
# The outcome object
# --------------------------------------------------------------------------- #

def test_an_outcome_is_exactly_one_thing():
    with pytest.raises(ValueError, match="exactly one"):
        parse.ParseOutcome()
    with pytest.raises(ValueError, match="exactly one"):
        parse.ParseOutcome(verdict=run(body()).verdict,
                           failure=m.Failure(kind=m.FailureKind.NOT_JSON))


def test_a_good_response_parses():
    outcome = run(body())
    assert outcome.ok and outcome.failure is None
    assert outcome.verdict.model_decision is m.Decision.MALICIOUS


# --------------------------------------------------------------------------- #
# Every failure kind is reachable and correctly named
# --------------------------------------------------------------------------- #

@pytest.mark.parametrize("raw", [b"", b"   ", b"\n\n\t ", "     ".encode()])
def test_an_empty_response_is_named(raw):
    assert run(raw).kind is m.FailureKind.EMPTY_RESPONSE


def test_invalid_utf8_is_not_json():
    assert run(b"\xff\xfe\x00garbage").kind is m.FailureKind.NOT_JSON


@pytest.mark.parametrize("raw", [
    b"I think this alert is malicious.",
    b'{"model_decision": "malicious",',
    b'{"model_decision": "malicious"} trailing words',
    b'Here is my answer:\n{"model_decision": "benign"}',
])
def test_anything_that_is_not_wholly_json_is_not_json(raw):
    assert run(raw).kind is m.FailureKind.NOT_JSON


def test_a_fenced_block_is_refused_and_the_detail_says_so():
    """Stripping the fence would be repair, and a parse rate measured after repair measures
    the repair. The detail carries the diagnosis instead."""
    outcome = run(b"```json\n" + body() + b"\n```")
    assert outcome.kind is m.FailureKind.NOT_JSON
    assert "code fence" in outcome.failure.detail


@pytest.mark.parametrize("raw", [b"[1, 2]", b'"malicious"', b"42", b"null", b"true"])
def test_json_that_is_not_an_object_is_schema_invalid(raw):
    assert run(raw).kind is m.FailureKind.SCHEMA_INVALID


@pytest.mark.parametrize("payload", [
    {"model_decision": "maybe"},                       # not a decision
    {"confidence": 1.5},                               # out of range
    {"claims": []},                                    # rule S3
    {"severity": "high"},                              # rule S2, closed schema
    {"model_decision": "abstain"},                     # abstaining with no reason
])
def test_schema_violations_are_named(payload):
    assert run(body(**payload)).kind is m.FailureKind.SCHEMA_INVALID


def test_a_missing_required_field_is_schema_invalid():
    assert run(json.dumps({"confidence": 0.5}).encode()).kind is m.FailureKind.SCHEMA_INVALID


def test_a_citation_to_a_nonexistent_id_is_named():
    outcome = run(body(claims=[{"statement": "x", "cites": ["E99"], "supports": "malicious"}]))
    assert outcome.kind is m.FailureKind.UNKNOWN_EVIDENCE_ID
    assert "E99" in outcome.failure.detail
    assert "E1..E24" in outcome.failure.detail


def test_an_uncited_claim_is_named_in_an_evidence_configuration():
    outcome = run(body(claims=[{"statement": "x", "cites": [], "supports": "context"}]))
    assert outcome.kind is m.FailureKind.CLAIM_WITHOUT_CITATION
    assert "C1" in outcome.failure.detail


def test_an_uncited_claim_is_fine_in_the_bare_configuration():
    """Section 7.3: the bare view has no ids to cite."""
    outcome = run(body(claims=[{"statement": "x", "cites": [], "supports": "context"}]),
                  configuration=BARE)
    assert outcome.ok


def test_bare_still_refuses_an_invented_id():
    """Having nothing to cite is not permission to make one up."""
    outcome = run(body(claims=[{"statement": "x", "cites": ["E3"], "supports": "malicious"}]),
                  configuration=BARE, valid=frozenset())
    assert outcome.kind is m.FailureKind.UNKNOWN_EVIDENCE_ID


# --------------------------------------------------------------------------- #
# Precedence: rule F4
# --------------------------------------------------------------------------- #

def test_every_kind_the_parser_emits_is_in_the_declared_precedence():
    emitted = {m.FailureKind.EMPTY_RESPONSE, m.FailureKind.NOT_JSON,
               m.FailureKind.SCHEMA_INVALID, m.FailureKind.UNKNOWN_EVIDENCE_ID,
               m.FailureKind.CLAIM_WITHOUT_CITATION}
    assert emitted == set(parse.FAILURE_PRECEDENCE)
    assert len(parse.FAILURE_PRECEDENCE) == len(set(parse.FAILURE_PRECEDENCE))


def test_the_kinds_not_in_the_precedence_are_the_ones_the_parser_cannot_see():
    """context_overflow, backend_error and timeout happen before or instead of a response,
    so the parser never assigns them - the run harness does."""
    assert set(m.FailureKind) - set(parse.FAILURE_PRECEDENCE) == {
        m.FailureKind.CONTEXT_OVERFLOW, m.FailureKind.BACKEND_ERROR, m.FailureKind.TIMEOUT}


def test_an_invented_id_outranks_an_uncited_claim():
    """Both apply. Inventing evidence is the graver grounding failure, so it is named."""
    outcome = run(body(claims=[
        {"statement": "a", "cites": ["E99"], "supports": "malicious"},
        {"statement": "b", "cites": [], "supports": "context"}]))
    assert outcome.kind is m.FailureKind.UNKNOWN_EVIDENCE_ID


def test_a_schema_violation_outranks_a_citation_problem():
    outcome = run(body(confidence=9.0,
                       claims=[{"statement": "a", "cites": ["E99"], "supports": "malicious"}]))
    assert outcome.kind is m.FailureKind.SCHEMA_INVALID


def test_not_json_outranks_everything():
    assert run(b"```\n[]\n```").kind is m.FailureKind.NOT_JSON


# --------------------------------------------------------------------------- #
# Claim numbering: section 3.1
# --------------------------------------------------------------------------- #

def test_the_parser_numbers_the_claims():
    outcome = run(body(claims=[
        {"statement": "a", "cites": ["E1"], "supports": "malicious"},
        {"statement": "b", "cites": ["E2"], "supports": "benign"},
        {"statement": "c", "cites": ["E3"], "supports": "context"}]))
    assert [c.claim_id for c in outcome.verdict.claims] == ["C1", "C2", "C3"]


def test_numbering_follows_the_order_the_model_listed_them():
    outcome = run(body(claims=[
        {"statement": "second in meaning", "cites": ["E2"], "supports": "benign"},
        {"statement": "first in meaning", "cites": ["E1"], "supports": "malicious"}]))
    assert outcome.verdict.claims[0].statement == "second in meaning"
    assert outcome.verdict.claims[0].claim_id == "C1"


@pytest.mark.parametrize("supplied", ["C5", "C1", "claim-one", "", 7])
def test_a_claim_id_supplied_by_the_model_is_discarded(supplied):
    """A claim id is an address the parser owns. Discarding it is not repair: nothing cites a
    claim, so a model that mis-types an index has not made a different argument."""
    outcome = run(body(claims=[
        {"claim_id": supplied, "statement": "a", "cites": ["E1"], "supports": "malicious"},
        {"claim_id": supplied, "statement": "b", "cites": ["E2"], "supports": "benign"}]))
    assert outcome.ok
    assert [c.claim_id for c in outcome.verdict.claims] == ["C1", "C2"]


def test_the_prompt_does_not_ask_for_the_field_the_parser_assigns():
    from llm import prompt
    for field in m.PARSER_ASSIGNED_CLAIM_FIELDS:
        assert field not in prompt.OUTPUT_CONTRACT


def test_a_claim_that_is_not_an_object_is_schema_invalid():
    assert run(body(claims=["just a string"])).kind is m.FailureKind.SCHEMA_INVALID


def test_claims_that_are_not_a_list_are_schema_invalid():
    assert run(body(claims={"statement": "a"})).kind is m.FailureKind.SCHEMA_INVALID


def test_the_payload_is_not_mutated_by_numbering():
    """A failure detail must be able to quote what actually arrived."""
    payload = {"model_decision": "malicious", "confidence": 0.5,
               "claims": [{"statement": "a", "cites": ["E1"], "supports": "malicious"}]}
    before = json.dumps(payload, sort_keys=True)
    parse.validate(payload)
    assert json.dumps(payload, sort_keys=True) == before


# --------------------------------------------------------------------------- #
# Citation checking is existence only
# --------------------------------------------------------------------------- #

def test_a_citation_that_exists_but_does_not_support_the_claim_still_parses():
    """Module 4's question, not this one. A parser that judged support would put the
    grounding check inside the component being graded."""
    outcome = run(body(claims=[{"statement": "The moon is made of cheese.",
                                "cites": ["E1"], "supports": "malicious"}]))
    assert outcome.ok


def test_duplicate_citations_collapse_before_the_existence_check():
    outcome = run(body(claims=[{"statement": "a", "cites": ["E7", "E7", "E3"],
                                "supports": "malicious"}]))
    assert outcome.verdict.claims[0].cites == ("E7", "E3")


def test_several_claims_may_cite_the_same_id():
    outcome = run(body(claims=[
        {"statement": "a", "cites": ["E7"], "supports": "malicious"},
        {"statement": "b", "cites": ["E7"], "supports": "context"}]))
    assert outcome.ok and outcome.verdict.cited_ids == frozenset({"E7"})


# --------------------------------------------------------------------------- #
# Detail messages
# --------------------------------------------------------------------------- #

def test_a_withheld_bundle_says_the_disclosure_carries_no_id():
    """Rule R3, in the place a reader will actually meet it."""
    outcome = run(body(claims=[{"statement": "a", "cites": ["E41"], "supports": "malicious"}]),
                  valid=frozenset(f"E{n}" for n in range(1, 41)), withheld=1)
    assert "withheld 1 item" in outcome.failure.detail
    assert "no evidence id" in outcome.failure.detail


def test_details_are_clipped_and_single_line():
    outcome = run(b"x" * 5000)
    assert outcome.failure.detail
    assert len(outcome.failure.detail) <= parse.MAX_DETAIL_CHARS
    assert "\n" not in outcome.failure.detail


def test_an_empty_bundle_is_described_rather_than_crashing():
    outcome = run(body(claims=[{"statement": "a", "cites": ["E1"], "supports": "malicious"}]),
                  valid=frozenset())
    assert outcome.kind is m.FailureKind.UNKNOWN_EVIDENCE_ID
    assert "no evidence items" in outcome.failure.detail


# --------------------------------------------------------------------------- #
# Against the real corpus
# --------------------------------------------------------------------------- #

@pytest.fixture(scope="module")
def bundles() -> dict[str, dict]:
    if not paths.BUNDLES.is_file():
        pytest.skip("evidence not built")
    return {json.loads(line)["alert_id"]: json.loads(line)
            for line in paths.BUNDLES.read_text(encoding="ascii").splitlines() if line.strip()}


def test_evidence_ids_are_gapless_from_one_on_every_bundle(bundles):
    for alert_id, record in bundles.items():
        ids = parse.evidence_ids(record)
        assert ids == {f"E{n}" for n in range(1, len(ids) + 1)}, alert_id


def test_exactly_one_bundle_withheld_evidence(bundles):
    withheld = {a: parse.withheld_count(r) for a, r in bundles.items()
                if parse.withheld_count(r)}
    assert withheld == {"A-5a3930fedb9f": 1}


def test_a_response_citing_the_highest_id_parses_on_every_bundle(bundles):
    for alert_id, record in bundles.items():
        ids = parse.evidence_ids(record)
        highest = f"E{len(ids)}"
        raw = body(claims=[{"statement": "a", "cites": [highest], "supports": "malicious"}])
        assert parse.parse_for_bundle(raw, record, EVIDENCE).ok, alert_id


def test_a_response_citing_one_past_the_highest_id_fails_on_every_bundle(bundles):
    for alert_id, record in bundles.items():
        ids = parse.evidence_ids(record)
        past = f"E{len(ids) + 1}"
        raw = body(claims=[{"statement": "a", "cites": [past], "supports": "malicious"}])
        outcome = parse.parse_for_bundle(raw, record, EVIDENCE)
        assert outcome.kind is m.FailureKind.UNKNOWN_EVIDENCE_ID, alert_id
