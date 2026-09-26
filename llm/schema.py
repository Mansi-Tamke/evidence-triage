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

SCHEMA_VERSION = "s2"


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


def verdict_schema() -> dict:
    """The whole object a model is constrained to produce."""
    return {
        "type": "object",
        "additionalProperties": False,
        "required": ["model_decision", "confidence", "claims"],
        "properties": {
            "model_decision": {
                "type": "string",
                "enum": [member.value for member in Decision],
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
            "abstain_reason": {
                "type": "string",
                "enum": [member.value for member in AbstainReason],
            },
            "notes": {"type": "string", "maxLength": MAX_NOTES_CHARS},
        },
    }


def digest() -> str:
    """The schema's identity, so a run record can be traced to the grammar it was produced
    under as well as to the prompt."""
    from enrich import canon
    return canon.digest(verdict_schema())
