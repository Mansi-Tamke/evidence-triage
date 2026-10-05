"""Tests for llm.schema - the schema a model is constrained to.

The schema and ModelVerdict validate the same thing from two sides. These tests exist so the
two cannot disagree: anything the schema permits must validate, and every ceiling, enum and
pattern must come from the same constant.
"""

from __future__ import annotations

import json
import re

import pytest

from llm import models as m
from llm import schema


@pytest.fixture(scope="module")
def verdict() -> dict:
    return schema.verdict_schema()


# --------------------------------------------------------------------------- #
# Derived from the models, so it cannot drift
# --------------------------------------------------------------------------- #

def test_the_decision_enum_matches(verdict):
    assert verdict["properties"]["model_decision"]["enum"] == list(schema.decisions())


def test_s2_offers_every_decision_and_s3_only_the_two_leans():
    """Study 2 spec C1: under s3 the grammar cannot emit an abstention."""
    s2 = schema.verdict_schema("s2")["properties"]["model_decision"]["enum"]
    s3 = schema.verdict_schema("s3")["properties"]["model_decision"]["enum"]
    assert s2 == [d.value for d in m.Decision]
    assert s3 == ["malicious", "benign"]
    assert "abstain_reason" not in schema.verdict_schema("s3")["properties"]


def test_s2_still_hashes_to_the_digest_study_1_was_recorded_under():
    """74b410a2b02c is in Study 1's manifest and inside its run id. Changing s2 would orphan it."""
    assert schema.digest("s2").startswith("74b410a2b02c")


def test_each_prompt_version_maps_to_its_schema():
    assert schema.schema_version_for("t4") == "s2"
    assert schema.schema_version_for("t5") == "s3"
    assert schema.SCHEMA_VERSION == schema.schema_version_for("t5")


def test_the_support_enum_matches(verdict):
    claim = verdict["properties"]["claims"]["items"]
    assert claim["properties"]["supports"]["enum"] == [s.value for s in m.Support]


def test_the_abstain_reason_enum_matches():
    s2 = schema.verdict_schema("s2")
    assert s2["properties"]["abstain_reason"]["enum"] == [r.value for r in m.AbstainReason]


def test_the_ceilings_match_the_model(verdict):
    claim = verdict["properties"]["claims"]["items"]
    assert claim["properties"]["statement"]["maxLength"] == m.MAX_STATEMENT_CHARS
    assert verdict["properties"]["notes"]["maxLength"] == m.MAX_NOTES_CHARS


def test_the_evidence_id_pattern_matches_the_one_module_two_declares():
    from enrich.models import EVIDENCE_ID_PATTERN
    assert schema.EVIDENCE_ID_PATTERN == EVIDENCE_ID_PATTERN


def test_the_claim_properties_are_exactly_what_the_model_supplies(verdict):
    claim = verdict["properties"]["claims"]["items"]
    assert set(claim["properties"]) == set(m.MODEL_SUPPLIED_CLAIM_FIELDS)
    for assigned in m.PARSER_ASSIGNED_CLAIM_FIELDS:
        assert assigned not in claim["properties"], (
            f"the schema asks for {assigned!r}, which the parser assigns")


def test_the_verdict_properties_are_exactly_the_model_fields():
    """s2 is every ModelVerdict field; s3 is every field but abstain_reason (study 2 spec C2)."""
    fields = set(m.ModelVerdict.model_fields)
    assert set(schema.verdict_schema("s2")["properties"]) == fields
    assert set(schema.verdict_schema("s3")["properties"]) == fields - {"abstain_reason"}


# --------------------------------------------------------------------------- #
# The closed schema mirrors rule S2
# --------------------------------------------------------------------------- #

def test_both_objects_forbid_extra_properties(verdict):
    assert verdict["additionalProperties"] is False
    assert verdict["properties"]["claims"]["items"]["additionalProperties"] is False


def test_at_least_one_claim_is_required(verdict):
    assert verdict["properties"]["claims"]["minItems"] == 1


def test_the_required_lists_are_the_non_optional_fields(verdict):
    assert set(verdict["required"]) == {"model_decision", "confidence", "claims"}
    claim = verdict["properties"]["claims"]["items"]
    assert set(claim["required"]) == set(m.MODEL_SUPPLIED_CLAIM_FIELDS)


# --------------------------------------------------------------------------- #
# The three things it deliberately does not enforce
# --------------------------------------------------------------------------- #

def test_abstain_reason_is_not_conditionally_required(verdict):
    """Grammar converters cannot do if/then, so ModelVerdict enforces the coupling and a model
    that abstains without a reason is a schema_invalid failure. Stated, not hidden."""
    assert "abstain_reason" not in schema.verdict_schema("s2")["required"]
    assert "if" not in verdict and "then" not in verdict and "allOf" not in verdict


def test_cites_has_no_minimum_length(verdict):
    """It could, and that is exactly why it does not.

    Requiring a citation would force a model with nothing to point at to name SOMETHING, and a
    manufactured citation is the artefact this project exists to avoid creating. A model that
    declines to cite is telling us something true, and rule R1 records it.
    """
    cites = verdict["properties"]["claims"]["items"]["properties"]["cites"]
    assert "minItems" not in cites
    assert "maxItems" not in cites


def test_there_is_one_schema_for_every_configuration():
    """bare could be given maxItems 0, since its view has no ids. A model inventing an id when
    shown no evidence is a finding, and a grammar preventing it would hide it."""
    import inspect
    assert list(inspect.signature(schema.verdict_schema).parameters) == ["version"]
    assert not inspect.signature(schema.claim_schema).parameters


# --------------------------------------------------------------------------- #
# Flat, and grammar-friendly
# --------------------------------------------------------------------------- #

def test_the_schema_contains_no_reference(verdict):
    """Local schema-to-grammar converters handle a flat schema reliably and $ref less so."""
    text = json.dumps(verdict)
    for token in ("$ref", "$defs", "definitions", "$schema", "anyOf", "oneOf"):
        assert token not in text


def test_the_schema_is_json_serialisable_and_stable(verdict):
    from enrich import canon
    assert canon.canonical_json(verdict) == canon.canonical_json(schema.verdict_schema())
    assert re.fullmatch(r"[0-9a-f]{64}", schema.digest())


# --------------------------------------------------------------------------- #
# Both sides agree on real instances
# --------------------------------------------------------------------------- #

def valid_instance(**over) -> dict:
    payload = {
        "model_decision": "malicious",
        "confidence": 0.8,
        "claims": [{"statement": "An encoded command was run.",
                    "cites": ["E4"], "supports": "malicious"}],
    }
    payload.update(over)
    return payload


def test_an_instance_the_schema_permits_also_validates_as_a_verdict():
    from llm import parse
    from llm.models import Configuration
    raw = json.dumps(valid_instance()).encode()
    outcome = parse.parse(raw, valid_ids=frozenset({"E4"}),
                          configuration=Configuration.EVIDENCE)
    assert outcome.ok


@pytest.mark.parametrize("payload", [
    valid_instance(notes="a note"),
    valid_instance(model_decision="abstain", abstain_reason="insufficient_evidence"),
    valid_instance(claims=[{"statement": "x", "cites": [], "supports": "context"}]),
    valid_instance(confidence=0.0),
    valid_instance(confidence=1.0),
])
def test_schema_permitted_shapes_reach_the_parser_without_a_schema_failure(payload):
    """Anything the grammar can emit must fail, if it fails at all, for a REASON - a citation
    problem - and never for its shape. A shape failure would mean the grammar and the model
    disagree, and the model would be rejecting its own constrained output."""
    from llm import models as mm
    from llm import parse
    raw = json.dumps(payload).encode()
    outcome = parse.parse(raw, valid_ids=frozenset({"E4"}),
                          configuration=mm.Configuration.EVIDENCE)
    assert outcome.kind is not mm.FailureKind.SCHEMA_INVALID, outcome.failure


def test_an_abstention_under_t5_is_a_schema_failure():
    """The parser enforces C1 itself, so the rule does not rest on the runtime honouring a grammar."""
    from llm import parse
    raw = json.dumps(valid_instance(model_decision="abstain",
                                    abstain_reason="insufficient_evidence")).encode()
    t5 = parse.parse(raw, valid_ids=frozenset({"E4"}),
                     configuration=m.Configuration.EVIDENCE, prompt_version="t5")
    assert t5.kind is m.FailureKind.SCHEMA_INVALID
    assert "not permitted under prompt t5" in t5.failure.detail
    t4 = parse.parse(raw, valid_ids=frozenset({"E4"}),
                     configuration=m.Configuration.EVIDENCE, prompt_version="t4")
    assert t4.ok


def test_a_lean_under_t5_parses():
    from llm import parse
    for lean in ("malicious", "benign"):
        raw = json.dumps(valid_instance(model_decision=lean)).encode()
        outcome = parse.parse(raw, valid_ids=frozenset({"E4"}),
                              configuration=m.Configuration.EVIDENCE, prompt_version="t5")
        assert outcome.ok, outcome.failure


def test_jsonschema_agrees_if_it_is_installed():
    """Opportunistic: jsonschema is not a project dependency, and this skips without it.

    The validator class is looked up rather than named, because the draft classes differ
    between jsonschema versions and this test is a bonus, not a gate - it must never fail for
    being run against an older library than the one it was written on.
    """
    pytest.importorskip("jsonschema")
    from jsonschema.exceptions import ValidationError
    from jsonschema.validators import validator_for

    sch = schema.verdict_schema()
    validator_class = validator_for(sch)
    validator_class.check_schema(sch)
    validator = validator_class(sch)
    validator.validate(valid_instance())
    with pytest.raises(ValidationError):
        validator.validate(valid_instance(severity="high"))
    with pytest.raises(ValidationError):
        validator.validate(valid_instance(claims=[]))
