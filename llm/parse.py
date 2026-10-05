"""Turn a raw model response into a verdict, or into a named failure.

Implements docs/triage-spec.md sections 3, 4 and 9. No model is called here, and nothing in
this file knows what a good answer looks like - it knows what a WELL FORMED answer looks like.

WHAT THIS FILE WILL NOT DO
--------------------------
It will not repair. Specification section 2.5: a response that does not parse is recorded as a
failure of a declared kind and the alert has no verdict. No re-prompting, no reformatting, no
stripping of a code fence, no pulling the first JSON-looking substring out of a paragraph. A
repaired output is not the output the model gave, and a parse rate measured after repair
measures the repair.

That is why `Failure.detail` exists (rule X4). Strictness without diagnosis is just a wall, so
a refusal says what it saw: that the response opened with a code fence, that the JSON was an
array rather than an object, that `E41` was cited on a bundle whose ids stop at `E24`. The
record then carries the diagnosis and the run stays honest.

CLAIM IDS ARE ASSIGNED HERE, NOT BY THE MODEL
---------------------------------------------
Specification section 3.1. Claims come back as a list of `statement`, `cites`, `supports`, and
this file numbers them `C1..Cn` in the order the model listed them.

Renumbering is not repair, and the line matters. Repair changes what the model SAID. A claim id
is an address this parser owns: nothing cites a claim, no measurement reads a claim id, and a
model that emits `C1` then `C5` has not made a different argument - it has mis-typed an index.
Asking a model for the field would add a failure mode (a JSON grammar can require the shape
`C<digits>` but cannot require gaplessness) in exchange for no information at all. So the
field is not asked for, and one supplied anyway is discarded rather than honoured.

PRECEDENCE
----------
Several failures can apply to one response. `FAILURE_PRECEDENCE` fixes which is reported, so
that the counts in a conformance report are a property of the responses rather than of the
order these checks happen to run in (rule F4).
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass

from llm.models import (
    CITATIONS_REQUIRED,
    PARSER_ASSIGNED_CLAIM_FIELDS,
    Claim,
    Configuration,
    Failure,
    FailureKind,
    ModelVerdict,
)

MAX_DETAIL_CHARS = 500

# Rule F4. Earliest-blocking first, and a citation to an id that does not exist is reported
# ahead of a claim that cites nothing: inventing evidence is a graver grounding failure than
# omitting a reference to it.
FAILURE_PRECEDENCE: tuple[FailureKind, ...] = (
    FailureKind.EMPTY_RESPONSE,
    FailureKind.NOT_JSON,
    FailureKind.SCHEMA_INVALID,
    FailureKind.UNKNOWN_EVIDENCE_ID,
    FailureKind.CLAIM_WITHOUT_CITATION,
)

FENCE = re.compile(r"^\s*(?:```|~~~)")


def _clip(text: str) -> str:
    text = " ".join(text.split())
    return text if len(text) <= MAX_DETAIL_CHARS else text[:MAX_DETAIL_CHARS - 1] + "…"


def fail(kind: FailureKind, detail: str) -> "ParseOutcome":
    return ParseOutcome(failure=Failure(kind=kind, detail=_clip(detail)))


@dataclass(frozen=True)
class ParseOutcome:
    """Exactly one of a verdict and a failure. Rule X4, enforced here as well as on the
    record, because the record is built from this and a nonsense outcome should not survive
    long enough to be recorded."""

    verdict: ModelVerdict | None = None
    failure: Failure | None = None

    def __post_init__(self) -> None:
        if (self.verdict is None) == (self.failure is None):
            raise ValueError("a ParseOutcome is exactly one of a verdict and a failure")

    @property
    def ok(self) -> bool:
        return self.verdict is not None

    @property
    def kind(self) -> FailureKind | None:
        return self.failure.kind if self.failure else None


# --------------------------------------------------------------------------- #
# What the bundle permits
# --------------------------------------------------------------------------- #

def evidence_ids(bundle_record: dict) -> frozenset[str]:
    """The ids a response may cite, taken from one line of data/evidence/bundles.jsonl.

    Read from the bundle rather than counted from the view: the view is what the model saw,
    the bundle is what the ids mean, and Module 4 will check support against the bundle.
    """
    return frozenset(item["evidence_id"] for item in bundle_record["bundle"]["items"])


def withheld_count(bundle_record: dict) -> int:
    """How many items this bundle dropped under the budget, if any (rule B4 of the
    evidence spec). Used only to make a failure detail more useful."""
    withheld = bundle_record["bundle"].get("withheld")
    return int(withheld.get("count", 0)) if isinstance(withheld, dict) else 0


def _range_note(valid: frozenset[str], withheld: int) -> str:
    if not valid:
        return "this bundle has no evidence items"
    highest = max(int(identifier[1:]) for identifier in valid)
    note = f"this bundle has E1..E{highest}"
    if withheld:
        # Rule R3: the disclosure line is rendered into the view but carries no id, so a model
        # that tried to cite "the withheld evidence" had nothing legitimate to name.
        note += (f"; it withheld {withheld} item(s) under the budget, and that disclosure "
                 f"carries no evidence id")
    return note


# --------------------------------------------------------------------------- #
# Decoding and extraction
# --------------------------------------------------------------------------- #

def decode(raw: bytes) -> tuple[str | None, ParseOutcome | None]:
    """Bytes to text. An empty or whitespace-only response is its own failure kind."""
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        return None, fail(FailureKind.NOT_JSON, f"response is not valid UTF-8: {exc}")
    if not text.strip():
        return None, fail(FailureKind.EMPTY_RESPONSE,
                          f"the backend returned {len(raw)} byte(s) of whitespace")
    return text, None


def extract(text: str) -> tuple[dict | None, ParseOutcome | None]:
    """The WHOLE response must be one JSON object. Nothing before it, nothing after it."""
    stripped = text.strip()
    try:
        payload = json.loads(stripped)
    except json.JSONDecodeError as exc:
        if FENCE.match(text):
            return None, fail(FailureKind.NOT_JSON,
                              "response opens with a code fence; the whole response must be "
                              f"the JSON object and nothing else ({exc.msg} at line {exc.lineno})")
        return None, fail(FailureKind.NOT_JSON,
                          f"{exc.msg} at line {exc.lineno} column {exc.colno}; "
                          f"response begins {stripped[:80]!r}")
    if not isinstance(payload, dict):
        return None, fail(FailureKind.SCHEMA_INVALID,
                          f"the response is a JSON {type(payload).__name__}, not an object")
    return payload, None


# --------------------------------------------------------------------------- #
# Numbering and validation
# --------------------------------------------------------------------------- #

def _number_claims(payload: dict) -> dict:
    """Assign C1..Cn, discarding anything the model supplied for those fields.

    Returns a shallow copy: the caller's payload is not mutated, so a failure detail can still
    quote what actually arrived.
    """
    claims = payload.get("claims")
    if not isinstance(claims, list):
        return payload
    numbered = []
    for index, claim in enumerate(claims, start=1):
        if not isinstance(claim, dict):
            numbered.append(claim)          # let pydantic report what this is
            continue
        copy = {k: v for k, v in claim.items() if k not in PARSER_ASSIGNED_CLAIM_FIELDS}
        copy["claim_id"] = f"C{index}"
        numbered.append(copy)
    return {**payload, "claims": numbered}


def validate(payload: dict) -> tuple[ModelVerdict | None, ParseOutcome | None]:
    from pydantic import ValidationError
    try:
        verdict = ModelVerdict.model_validate(_number_claims(payload))
    except ValidationError as exc:
        first = exc.errors()[0]
        where = ".".join(str(part) for part in first.get("loc", ())) or "(root)"
        return None, fail(FailureKind.SCHEMA_INVALID,
                          f"{where}: {first.get('msg', 'invalid')} "
                          f"({len(exc.errors())} problem(s) in total)")
    return verdict, None


def check_decision_permitted(verdict: ModelVerdict,
                             prompt_version: str | None) -> ParseOutcome | None:
    """A decision the run's schema does not allow is a schema failure (study 2 spec C1).

    Under s3 the grammar cannot emit "abstain", so this should never fire on a constrained run.
    It is checked anyway: a rule that rests only on the runtime honouring a grammar is a rule
    about the runtime. `None` means the caller did not say which prompt the response answers,
    and nothing beyond ModelVerdict is checked - the behaviour every Study 1 caller had.
    """
    if prompt_version is None:
        return None
    from llm import schema
    version = schema.schema_version_for(prompt_version)
    permitted = schema.decisions(version)
    if verdict.model_decision.value not in permitted:
        return fail(FailureKind.SCHEMA_INVALID,
                    f"model_decision: {verdict.model_decision.value!r} is not permitted under "
                    f"prompt {prompt_version} (schema {version}), which allows only "
                    f"{', '.join(permitted)}")
    return None


def check_citations(verdict: ModelVerdict, valid: frozenset[str],
                    configuration: Configuration, withheld: int = 0) -> ParseOutcome | None:
    """Rules R1, R2 and R3. EXISTENCE only - support is Module 4's question."""
    unknown = sorted(verdict.cited_ids - valid,
                     key=lambda identifier: int(identifier[1:]))
    if unknown:
        shown = ", ".join(unknown[:3]) + ("..." if len(unknown) > 3 else "")
        return fail(FailureKind.UNKNOWN_EVIDENCE_ID,
                    f"{len(unknown)} cited id(s) do not exist: {shown}; "
                    f"{_range_note(valid, withheld)}")
    if configuration in CITATIONS_REQUIRED:
        uncited = verdict.uncited_claims
        if uncited:
            names = ", ".join(claim.claim_id for claim in uncited[:5])
            return fail(FailureKind.CLAIM_WITHOUT_CITATION,
                        f"{len(uncited)} of {len(verdict.claims)} claim(s) cite nothing "
                        f"({names}) in configuration {configuration.value}")
    return None


# --------------------------------------------------------------------------- #
# The one entry point
# --------------------------------------------------------------------------- #

def parse(raw: bytes, *, valid_ids: frozenset[str], configuration: Configuration,
          withheld: int = 0, prompt_version: str | None = None) -> ParseOutcome:
    """Raw response bytes to a ParseOutcome. The checks run in FAILURE_PRECEDENCE order."""
    text, failure = decode(raw)
    if failure is not None:
        return failure
    payload, failure = extract(text)
    if failure is not None:
        return failure
    verdict, failure = validate(payload)
    if failure is not None:
        return failure
    assert verdict is not None
    failure = check_decision_permitted(verdict, prompt_version)
    if failure is not None:
        return failure
    failure = check_citations(verdict, valid_ids, configuration, withheld)
    if failure is not None:
        return failure
    return ParseOutcome(verdict=verdict)


def parse_for_bundle(raw: bytes, bundle_record: dict, configuration: Configuration,
                     prompt_version: str | None = None) -> ParseOutcome:
    """The convenience form the run harness uses: take the ids from the bundle itself."""
    return parse(raw,
                 valid_ids=evidence_ids(bundle_record),
                 configuration=configuration,
                 withheld=withheld_count(bundle_record),
                 prompt_version=prompt_version)
