"""The model-facing JSON schema, for constrained decoding.

A local runtime can be given a JSON schema and made to emit only text that satisfies it. That
removes a nuisance from this project rather than answering its question: whether a small model
can format JSON was never what the ablation is about, while whether it cites evidence that
supports its claims is. Constraining the SHAPE leaves the CONTENT entirely free - a grammar can
require `cites` to be a list of strings matching `E<digits>`, and cannot require that E7 exists
in this bundle or that E7 supports the claim.

DERIVED, NOT WRITTEN OUT
------------------------
Every enum, ceiling and pattern here comes from `llm.models`, so the schema cannot drift from
the model that validates against it. It is emitted FLAT, with no `$ref` or `$defs`, because the
schema-to-grammar converters in local runtimes handle a flat schema reliably and references
less so.

THREE THINGS THE SCHEMA DELIBERATELY DOES NOT ENFORCE
-----------------------------------------------------
**`abstain_reason` is not conditionally required.** JSON Schema can express "required when
model_decision is abstain" with if/then, and grammar converters generally cannot. So the field
is optional here and the coupling is enforced by `ModelVerdict`: a model that abstains without a
reason is a `schema_invalid` failure. Stated rather than hidden, because it means constrained
decoding does not make that particular error impossible.

**`claims` is capped but `cites` is not.** A cap on claims asks the model to prioritise, which is
an ordinary constraint on an analyst and was forced on us by measurement: without one, an unbounded
claim count made generation cost scale with bundle size and most calls would have overrun their
output budget. A cap on citations would be a different thing entirely - it would force a model to
omit part of a claim's basis, distorting exactly what Module 4 measures. Hence one and not the other.

**`cites` has no minimum length.** It could: requiring at least one citation in the evidence
configurations would make `claim_without_citation` unreachable. That is exactly why it is not
done. A model with nothing to point at would be forced to name SOMETHING, and a manufactured
citation is the artefact this project exists to avoid creating - it would move the error out of
Module 3's conformance count and into Module 4's support check disguised as a real attempt at
grounding. A model that declines to cite is telling us something true, and rule R1 records it.

**One schema for all four configurations.** `bare` could be given `maxItems: 0` on `cites`,
since its view contains no ids. It is not, because a model inventing evidence ids when it was
shown no evidence is a finding worth measuring, and a grammar that prevents it would hide it.
"""

from __future__ import annotations

from llm.models import (
    MAX_CLAIMS,
    MAX_NOTES_CHARS,
    MAX_STATEMENT_CHARS,
    AbstainReason,
    Decision,
    Support,
)

# The same pattern enrich.models uses for an evidence id, restated as a grammar-friendly
# literal. A test asserts the two agree.
EVIDENCE_ID_PATTERN = r"^E[1-9][0-9]*$"

SCHEMA_VERSION = "s3"

# --------------------------------------------------------------------------- #
# Versions
# --------------------------------------------------------------------------- #
# s2  Study 1 (prompts up to t4): model_decision may be "abstain", with an abstain_reason.
# s3  Study 2 (prompt t5, docs/study2-spec.md C1-C2): model_decision is "malicious" or "benign"
#     only, and abstain_reason does not exist. The grammar therefore cannot emit an abstention,
#     and the parser refuses one anyway (llm/parse.py), so the rule does not rest on the runtime.
#
# s2 is built exactly as before, key for key and in the same order, so its digest is still the
# 74b410a2b02c that Study 1's manifest and run id were computed from. A test asserts it.

SCHEMA_VERSIONS: tuple[str, ...] = ("s2", "s3")

# Which schema each prompt version is decoded under. Prompts before t5 were all decoded under s2
# (t1-t3 are pilots that no result uses).
SCHEMA_FOR_PROMPT: dict[str, str] = {"t5": "s3"}


def schema_version_for(prompt_version: str) -> str:
    """The schema a run under `prompt_version` is constrained to and recorded with."""
    return SCHEMA_FOR_PROMPT.get(prompt_version, "s2")


def decisions(version: str = SCHEMA_VERSION) -> tuple[str, ...]:
    """The values model_decision may take under a schema version."""
    if version == "s2":
        return tuple(member.value for member in Decision)
    if version == "s3":
        return (Decision.MALICIOUS.value, Decision.BENIGN.value)
    raise ValueError(f"unknown schema version {version!r}; known: {', '.join(SCHEMA_VERSIONS)}")


def allows_abstain(version: str = SCHEMA_VERSION) -> bool:
    return Decision.ABSTAIN.value in decisions(version)


def claim_schema() -> dict:
    """One claim, with the three fields the model supplies. `claim_id` is assigned by the
    parser (specification section 3.1), so it is absent here."""
    return {
        "type": "object",
        "additionalProperties": False,
        "required": ["statement", "cites", "supports"],
        "properties": {
            "statement": {
                "type": "string",
                "minLength": 1,
                "maxLength": MAX_STATEMENT_CHARS,
            },
            "cites": {
                "type": "array",
                "items": {"type": "string", "pattern": EVIDENCE_ID_PATTERN},
            },
            "supports": {
                "type": "string",
                "enum": [member.value for member in Support],
            },
        },
    }


def verdict_schema(version: str = SCHEMA_VERSION) -> dict:
    """The whole object a model is constrained to produce, under one schema version.

    The version is the only parameter. There is still one schema for every configuration
    (see the module docstring); what varies is which study the run belongs to.
    """
    properties = {
        "model_decision": {
            "type": "string",
            "enum": list(decisions(version)),
        },
        "confidence": {"type": "number", "minimum": 0.0, "maximum": 1.0},
        "claims": {
            "type": "array",
            "minItems": 1,
            # Unlike the numeric bounds rule F5 shows a grammar cannot enforce, an array
            # length is structural and a schema-to-grammar converter can express it. Whether
            # THIS runtime does is measured rather than assumed: if it does not, the model
            # writes more than MAX_CLAIMS, ModelVerdict rejects it, and the outcome is a
            # counted schema_invalid rather than a silent overrun.
            "maxItems": MAX_CLAIMS,
            "items": claim_schema(),
        },
    }
    if allows_abstain(version):
        properties["abstain_reason"] = {
            "type": "string",
            "enum": [member.value for member in AbstainReason],
        }
    properties["notes"] = {"type": "string", "maxLength": MAX_NOTES_CHARS}
    return {
        "type": "object",
        "additionalProperties": False,
        "required": ["model_decision", "confidence", "claims"],
        "properties": properties,
    }


def digest(version: str = SCHEMA_VERSION) -> str:
    """The schema's identity, so a run record can be traced to the grammar it was produced
    under as well as to the prompt."""
    from enrich import canon
    return canon.digest(verdict_schema(version))
