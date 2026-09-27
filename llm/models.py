"""Data models for a recorded verdict. Implements docs/triage-spec.md section 3.

Five records, and the boundaries between them are the point:

  Claim        - one assertion the model makes, and the evidence ids it rests on.
  ModelVerdict - what the MODEL said. Not what the system concluded.
  Params       - the generation settings a call was made with. Part of its identity.
  PromptSpec   - a prompt version, its text, and its digest.
  RunRecord    - one (alert, configuration, run index), with every hash needed to re-derive it.

Three design decisions worth stating here rather than only in the specification.

1. `model_decision`, never `decision`. Module 4's abstention policy may escalate over a
   confident model, and Module 5 has to be able to report what that policy was worth. Two
   fields with two names is the only way a reader of a number can be sure which one it came
   from. Module 3 never writes `final_decision`; it is not a field of anything here.

2. Citation EXISTENCE is checked here; citation SUPPORT is not. A Claim knows its ids are
   well formed. Whether E7 exists in a particular bundle needs the bundle (llm/parse.py), and
   whether E7 SUPPORTS the claim needs the assertions (Module 4). Putting the grounding check
   inside the object being graded would defeat the whole design.

3. The cache key is a function of the prompt, the model and the parameters, and of nothing
   else. `cache_key()` is the one definition, and it deliberately cannot see an alert_id or a
   configuration name - see rule D3 and the comment on that function.

Canonical form and hashing come from enrich.canon, so the project has one definition of what
"the same bytes" means rather than two that can drift.
"""

from __future__ import annotations

from enum import StrEnum

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from corpus.models import ALERT_ID_PATTERN
from enrich import canon
from enrich.models import EVIDENCE_ID_PATTERN, SHA256_PATTERN
from enrich.views import ViewName

CLAIM_ID_PATTERN = r"^C[1-9][0-9]*$"

MAX_STATEMENT_CHARS = 300      # the evidence spec's ceiling on an evidence statement

# At most six claims per verdict. Measured, not chosen by taste: without a ceiling the model
# writes roughly one claim per three evidence items, so an 18-item bundle drew 7 claims and a
# 35-item bundle drew more than 14 and ran out of output budget mid-string after twenty minutes.
# Bundle size therefore drove generation cost as well as prefill cost, and the median bundle of
# 24 items would have failed on most calls.
#
# Six is defensible on its own terms, not only as a budget. A triage note that names the six
# things that matter is closer to what an analyst writes than an enumeration of everything in
# the bundle, and the 14-claim response was visibly redundant - two of its claims said the rule's
# publication status is "test". Module 4 verifies each claim, so six well-founded claims is not a
# weaker test of grounding than fourteen padded ones.
#
# Capping CLAIMS is not the same as capping CITATIONS, which llm/schema.py refuses to do. A cap on
# citations would force a model to omit part of a claim's basis, distorting the very thing being
# measured. A cap on claims asks it to prioritise, which is an ordinary constraint on an analyst.
MAX_CLAIMS = 6

# TWO CEILINGS, AND THE ASYMMETRY IS THE POINT.
#
# MAX_NOTES_CHARS is what the schema and the prompt ASK FOR. NOTES_CEILING_CHARS is what a record
# ACCEPTS. They differ for the same reason MAX_CLAIMS is absent from ModelVerdict: a request budget
# exists to bound generation cost, and generation cost is paid per token produced, so a limit is
# only worth anything at the moment of asking. Enforcing it again on the way in would reject work
# that is well-formed and fully citation-checked, buying nothing - and worse, it would make records
# written under an earlier, looser budget unreadable. That is not hypothetical: tightening the
# validator to 400 immediately broke the pilot records that motivated the change.
#
# Notes are unverified, unscored prose kept only so a transcript can be read at step 3.11. At 1000
# characters they cost roughly 250 generated tokens, about a tenth of the generation time of every
# call in this project, for something no reported figure is computed from. 400 still diagnoses.
MAX_NOTES_CHARS = 400
NOTES_CEILING_CHARS = 1000


class _Strict(BaseModel):
    # extra="forbid": rule S2. A model that invents a field is telling us the prompt is
    # unclear, and silently dropping it would hide that.
    # frozen=True: a verdict cannot be edited after it is parsed and recorded.
    model_config = ConfigDict(extra="forbid", frozen=True, str_strip_whitespace=True)


# --------------------------------------------------------------------------- #
# Closed vocabularies
# --------------------------------------------------------------------------- #

class Decision(StrEnum):
    """The three values corpus.score.DECISIONS already fixes.

    Spelled identically on purpose: a prediction file then needs no translation, and a
    translation layer between a verdict and a score is somewhere a mistake can hide.
    """

    MALICIOUS = "malicious"
    BENIGN = "benign"
    ABSTAIN = "abstain"


class Support(StrEnum):
    """Which way a claim points. `CONTEXT` is for one that neither incriminates nor exonerates."""

    MALICIOUS = "malicious"
    BENIGN = "benign"
    CONTEXT = "context"


class AbstainReason(StrEnum):
    """Closed, so Module 4 can compare the model's reason with its policy's reason
    mechanically rather than by parsing prose."""

    INSUFFICIENT_EVIDENCE = "insufficient_evidence"
    CONFLICTING_EVIDENCE = "conflicting_evidence"
    OUTSIDE_SCOPE = "outside_scope"


class FailureKind(StrEnum):
    """Specification section 9. Closed: a taxonomy with an escape hatch lets a failure go
    uncounted, which is the thing section 9 exists to prevent."""

    EMPTY_RESPONSE = "empty_response"                  # the backend answered, with nothing
    NOT_JSON = "not_json"                              # not parseable as JSON
    SCHEMA_INVALID = "schema_invalid"                   # parses, violates section 3
    UNKNOWN_EVIDENCE_ID = "unknown_evidence_id"        # cites an id not in the bundle (R2, R3)
    CLAIM_WITHOUT_CITATION = "claim_without_citation"  # empty cites outside `bare` (R1)
    CONTEXT_OVERFLOW = "context_overflow"              # over budget; the call was NEVER made (D5)
    BACKEND_ERROR = "backend_error"
    TIMEOUT = "timeout"


# CONTEXT_OVERFLOW is the only kind that may be recorded without the call having been made,
# and it can also be recorded WITH the call having been made. Both happen, for different
# reasons, and `called` is what tells them apart:
#
#   called=False  the assembled prompt was measured against the budget and refused. No call,
#                 no response, nothing to hash.
#   called=True   the call went ahead on an estimate, and the runtime's own reported
#                 prompt-token count came back over num_ctx. The response exists, and it is
#                 worthless: the runtime silently dropped the FRONT of the prompt, so the model
#                 answered about an alert it was only shown part of, and cited evidence it never
#                 saw. This is the failure rule D5 exists to catch, and it is the more dangerous
#                 of the two precisely because it produces a normal-looking answer.
#
# Every other kind implies the call was made. An `empty_response` still has response bytes to
# hash - an empty answer is an answer, it is cacheable, and a re-run has to reproduce it.
MAY_SKIP_THE_CALL: frozenset[FailureKind] = frozenset({FailureKind.CONTEXT_OVERFLOW})

# Failures a re-run is allowed to attempt again, and the reasoning is a methodological one rather
# than an operational one. TIMEOUT and BACKEND_ERROR mean the model produced NOTHING: there is no
# output, so there is nothing a retry could be selecting for, and leaving them in place instead
# lets an infrastructure fault silently remove alerts from the corpus (see rule D8).
#
# Every other kind is the model's own output. Retrying those would mean calling a model again
# because its first answer was not liked, which is the one thing this framework exists to prevent -
# it would turn the corpus into a record of the attempts that happened to succeed. A `not_json` or a
# `claim_without_citation` therefore stands, permanently, and is a result rather than a mishap.
# CONTEXT_OVERFLOW is deterministic: the identical prompt is refused identically, so a retry would
# change nothing and it is excluded for that reason too.
RETRYABLE_FAILURES: frozenset[FailureKind] = frozenset({
    FailureKind.TIMEOUT,
    FailureKind.BACKEND_ERROR,
})

# The backend was reached but returned nothing to hash.
NO_RESPONSE_FAILURES: frozenset[FailureKind] = frozenset({
    FailureKind.BACKEND_ERROR,
    FailureKind.TIMEOUT,
})


class Configuration(StrEnum):
    """Specification section 7.1. Named rather than numbered, because claim ids are C1..Cn."""

    BARE = "bare"            # an LLM alone on the raw alert
    EVIDENCE = "evidence"    # what derived, citable evidence buys
    VERIFIED = "verified"    # what independently checking the citations buys
    FULL = "full"            # the whole system


# Which view each configuration is given. Three share `evidence`: the verifier and the
# abstention policy change what happens to the model's OUTPUT, not what it is shown.
CONFIGURATION_VIEW: dict[Configuration, ViewName] = {
    Configuration.BARE: ViewName.BARE,
    Configuration.EVIDENCE: ViewName.EVIDENCE,
    Configuration.VERIFIED: ViewName.EVIDENCE,
    Configuration.FULL: ViewName.EVIDENCE,
}

USES_VERIFIER: frozenset[Configuration] = frozenset({Configuration.VERIFIED, Configuration.FULL})
USES_ABSTENTION_POLICY: frozenset[Configuration] = frozenset({Configuration.FULL})

# Rule R1: every claim cites at least one evidence id - except in `bare`, whose view contains
# no ids to cite. Specification section 7.3 states what that costs the ablation.
CITATIONS_REQUIRED: frozenset[Configuration] = frozenset(
    c for c in Configuration if c is not Configuration.BARE)


# --------------------------------------------------------------------------- #
# What the model returns
# --------------------------------------------------------------------------- #

class Claim(_Strict):
    """One assertion, and the complete basis it is offered on (rule R5)."""

    claim_id: str = Field(pattern=CLAIM_ID_PATTERN)
    statement: str = Field(min_length=1, max_length=MAX_STATEMENT_CHARS)
    cites: tuple[str, ...] = ()
    supports: Support

    @field_validator("statement")
    @classmethod
    def _one_line(cls, value: str) -> str:
        if any(ch in value for ch in "\n\r"):
            raise ValueError("a claim statement is one line")
        return value

    @field_validator("cites")
    @classmethod
    def _well_formed_and_deduplicated(cls, value: tuple[str, ...]) -> tuple[str, ...]:
        """Rule R4: duplicates within one claim collapse.

        Collapsed rather than rejected, because citing E7 twice in one claim means E7 once -
        it is untidy, not a different claim. Order is preserved so the record still shows
        what the model emitted first.
        """
        import re
        seen: list[str] = []
        for evidence_id in value:
            if not re.fullmatch(EVIDENCE_ID_PATTERN, evidence_id):
                raise ValueError(f"not an evidence id: {evidence_id!r} (expected e.g. E7)")
            if evidence_id not in seen:
                seen.append(evidence_id)
        return tuple(seen)


# Fields of Claim that the PARSER assigns, so the model is never asked for them and one
# supplied anyway is discarded. See llm/parse.py and specification section 3.1: a claim id is
# an address the parser owns - nothing cites a claim and no measurement reads a claim id - so
# asking a model for it would add a failure mode (a JSON grammar can require the shape
# C<digits> but cannot require gaplessness) in exchange for no information.
PARSER_ASSIGNED_CLAIM_FIELDS: tuple[str, ...] = ("claim_id",)

# What the model is actually asked to produce. The prompt's output contract is checked
# against this, so a new field cannot be added to Claim without the prompt naming it.
MODEL_SUPPLIED_CLAIM_FIELDS: tuple[str, ...] = tuple(
    name for name in Claim.model_fields if name not in PARSER_ASSIGNED_CLAIM_FIELDS)


class ModelVerdict(_Strict):
    """What the model said. Never what the system concluded - see the module docstring."""

    model_decision: Decision
    confidence: float = Field(ge=0.0, le=1.0)
    # NOT capped here, deliberately, though MAX_CLAIMS caps it in the grammar and states it in
    # the prompt. The cap exists to bound COST, and cost is paid per token generated: by the time
    # a validator sees a seventh claim the twenty minutes are already spent. Rejecting the verdict
    # would turn work that is well-formed and fully citation-checked into a failure record and buy
    # nothing. So the grammar prevents the overrun where prevention is free, the prompt asks for
    # restraint, and if a runtime turns out not to enforce an array length then the conformance
    # report's claims-per-verdict spread says so on the next run. It also keeps records written
    # under an earlier cap readable, which a validator ceiling would silently break.
    claims: tuple[Claim, ...] = Field(min_length=1)
    abstain_reason: AbstainReason | None = None
    notes: str | None = Field(default=None, max_length=NOTES_CEILING_CHARS)

    @field_validator("claims")
    @classmethod
    def _gapless_and_distinct(cls, value: tuple[Claim, ...]) -> tuple[Claim, ...]:
        expected = [f"C{n}" for n in range(1, len(value) + 1)]
        actual = [claim.claim_id for claim in value]
        if actual != expected:
            raise ValueError(f"claim ids must be C1..C{len(value)} in order, got {actual}")
        statements = [claim.statement.casefold() for claim in value]
        if len(set(statements)) != len(statements):
            raise ValueError("two claims state the same thing; that would double-count support")
        return value

    @model_validator(mode="after")
    def _abstain_reason_iff_abstaining(self) -> ModelVerdict:
        """Rule S1, both directions.

        A reason without an abstention is a model hedging inside a decision it committed to,
        and an abstention without a reason cannot be compared against Module 4's policy.
        """
        abstaining = self.model_decision is Decision.ABSTAIN
        if abstaining and self.abstain_reason is None:
            raise ValueError("model_decision is 'abstain' but no abstain_reason was given")
        if not abstaining and self.abstain_reason is not None:
            raise ValueError(f"abstain_reason {self.abstain_reason.value!r} given, but "
                             f"model_decision is {self.model_decision.value!r}")
        return self

    @property
    def cited_ids(self) -> frozenset[str]:
        """Every evidence id this verdict rests on, across all claims."""
        return frozenset(evidence_id for claim in self.claims for evidence_id in claim.cites)

    @property
    def uncited_claims(self) -> tuple[Claim, ...]:
        """Claims resting on nothing. A failure outside `bare` (rule R1)."""
        return tuple(claim for claim in self.claims if not claim.cites)


# --------------------------------------------------------------------------- #
# How the call was made
# --------------------------------------------------------------------------- #

class Params(_Strict):
    """Pinned generation settings (rule D1). A parameter that is not recorded cannot be
    reproduced, so every one of them is a field and all of them are hashed."""

    temperature: float = Field(ge=0.0, le=2.0)
    top_p: float = Field(gt=0.0, le=1.0)
    seed: int = Field(ge=0)
    num_ctx: int = Field(gt=0)
    max_output_tokens: int = Field(gt=0)
    format_constrained: bool
    # Reasoning models emit a thinking block alongside the answer. Measured on qwen3:4b: 2,651
    # characters of it, on top of 692 response tokens, none of which reaches the verdict or the
    # record. It is a Params field rather than a backend option because it plainly changes what
    # the model produces, so two runs that differ in it must not share a cache entry.
    think: bool = False
    stop: tuple[str, ...] = ()

    @property
    def sha256(self) -> str:
        return canon.digest(self.model_dump(mode="json"))

    @property
    def output_reserve(self) -> int:
        """Tokens that must stay free for the answer. Rule D5 compares the assembled
        prompt against num_ctx minus this, and refuses to call if it does not fit."""
        return self.max_output_tokens


class PromptSpec(_Strict):
    """A prompt version and its text. Rule P5: both travel with every run record."""

    version: str = Field(min_length=1, max_length=64)
    text: str = Field(min_length=1)

    @property
    def sha256(self) -> str:
        """UTF-8 of the text, the same convention enrich.views.digest uses for a view.
        A prompt is text, not JSON, so it is hashed as text."""
        return canon.sha256_hex(self.text.encode("utf-8"))


def cache_key(prompt_sha256: str, model_id: str, model_digest: str, params_sha256: str) -> str:
    """The one definition of a cache key. Rules D2 and D3.

    Content-addressed, and the signature is the enforcement: there is no parameter for an
    alert_id, a configuration, a view name or an origin, so none of them can get in. That
    matters more than it looks. Keying on alert_id would seem harmless and would silently
    break section 7.2 - the `evidence`, `verified` and `full` configurations would stop
    sharing one entry per alert, three model calls would happen where one should, and
    nothing would fail to tell us.
    """
    return canon.digest({
        "prompt_sha256": prompt_sha256,
        "model_id": model_id,
        "model_digest": model_digest,
        "params_sha256": params_sha256,
    })


# --------------------------------------------------------------------------- #
# The record
# --------------------------------------------------------------------------- #

class Failure(_Strict):
    kind: FailureKind
    detail: str = Field(default="", max_length=500)


# Fields that legitimately differ between two identical runs. Excluded from a record's
# identity (rule D6) so that "the same run twice" is a hash comparison and not a judgement.
TIMING_FIELDS: frozenset[str] = frozenset({
    "prompt_tokens", "response_tokens", "elapsed_ms", "prefill_ms", "generate_ms",
    "thinking_chars",
})

# Fields that describe how a record came to exist rather than what it says. Excluded from identity
# for the same reason as timings: a record produced on a second attempt after an infrastructure
# failure must still hash equal to one produced first time, or rule D6's determinism check would
# report a disagreement that is really a difference in luck.
PROVENANCE_FIELDS: frozenset[str] = frozenset({"attempt", "done_reason", "from_cache"})


class RunRecord(_Strict):
    """Specification section 11. One line of data/runs/<run_id>/records.jsonl."""

    alert_id: str = Field(pattern=ALERT_ID_PATTERN)
    configuration: Configuration
    run_index: int = Field(ge=0)

    view_name: ViewName
    view_sha256: str = Field(pattern=SHA256_PATTERN)
    bundle_hash: str = Field(pattern=SHA256_PATTERN)

    prompt_version: str = Field(min_length=1, max_length=64)
    prompt_sha256: str = Field(pattern=SHA256_PATTERN)

    model_id: str = Field(min_length=1)
    model_digest: str = Field(min_length=1)
    params: Params
    params_sha256: str = Field(pattern=SHA256_PATTERN)

    called: bool
    cache_key: str = Field(pattern=SHA256_PATTERN)
    response_sha256: str | None = Field(default=None, pattern=SHA256_PATTERN)

    parse_ok: bool
    failure: Failure | None = None
    verdict: ModelVerdict | None = None

    prompt_tokens: int = Field(ge=0)
    response_tokens: int = Field(ge=0)
    elapsed_ms: int = Field(ge=0)

    # Measured by the runtime and kept, rather than measured and discarded. Step 3.11c had to fit a
    # two-parameter regression over 15 calls to answer a question `prompt_eval_duration` already
    # answers per call, and still could not settle whether three retried calls had reused a warm
    # prefix cache - because the only figure on disk was one wall-clock total. Prefill is
    # compute-bound and generation is memory-bandwidth-bound; a single number hides which one moved.
    # All default to 0, so records written before this field existed still load.
    prefill_ms: int = Field(default=0, ge=0)
    generate_ms: int = Field(default=0, ge=0)
    # Why the runtime stopped. A response truncated at the token ceiling and one the model chose to
    # end are different events that otherwise look identical in the record.
    done_reason: str = Field(default="", max_length=64)
    # Reasoning tokens are paid for and reach neither the verdict nor the cost figures (rule F5).
    thinking_chars: int = Field(default=0, ge=0)
    # Whether a model actually ran for this record, or the bytes came from the cache. The ablation
    # is four configurations over two distinct prompts, so three of the four share one cache entry
    # per alert (rule D3) and roughly half of a full-corpus run's records are served without a call.
    # Those records are real results and are scored like any other; they are simply not evidence
    # about cost, and nothing else in the record distinguishes them - `called` is true for both,
    # because it means there are response bytes (X3), and a cache hit reports zero timings exactly
    # as a runtime that declined to report them would.
    from_cache: bool = False
    # 0 for a first attempt, 1 for the first retry after an infrastructure failure, and so on
    # (rule D9). A retry can reuse the runtime's warm prefix cache and so run several times faster
    # than a cold call, which makes its timing unrepresentative: cost statistics are therefore
    # reported over first attempts only. Without this field that contamination is invisible.
    attempt: int = Field(default=0, ge=0)

    @model_validator(mode="after")
    def _outcome_is_exactly_one_thing(self) -> RunRecord:
        """Either a verdict or a failure, never both and never neither.

        Rule F3 depends on this: a failed alert has NO prediction, and corpus/score.py counts
        a missing prediction as an error. A record carrying both a verdict and a failure would
        let a failure be quietly scored as a decision.
        """
        if self.parse_ok:
            if self.verdict is None:
                raise ValueError("parse_ok is true but no verdict was recorded")
            if self.failure is not None:
                raise ValueError("parse_ok is true but a failure was also recorded")
        else:
            if self.failure is None:
                raise ValueError("parse_ok is false but no failure kind was recorded")
            if self.verdict is not None:
                raise ValueError("parse_ok is false but a verdict was also recorded")
        return self

    @model_validator(mode="after")
    def _view_matches_configuration(self) -> RunRecord:
        """Section 7.1 fixes which view each configuration is given. A record that disagreed
        would make the ablation unreadable: three configurations must share one view."""
        expected = CONFIGURATION_VIEW[self.configuration]
        if self.view_name is not expected:
            raise ValueError(f"configuration {self.configuration.value!r} is given the "
                             f"{expected.value!r} view, not {self.view_name.value!r}")
        return self

    @model_validator(mode="after")
    def _response_present_iff_called(self) -> RunRecord:
        """One rule, stated once: a response is hashed if and only if there are bytes to hash.

        `called` is free to be either for a CONTEXT_OVERFLOW - refused before the call, or
        discovered after it from the runtime's own prompt-token count - and must be true for
        everything else. See MAY_SKIP_THE_CALL.
        """
        kind = self.failure.kind if self.failure else None
        if not self.called:
            if kind not in MAY_SKIP_THE_CALL:
                raise ValueError("called is false, but the failure kind is not one that "
                                 f"permits skipping the call: {kind.value if kind else 'none'}")
            if self.response_sha256 is not None:
                raise ValueError(f"{kind.value} with called=false means no response exists, "
                                 f"but one was hashed")
            return self
        if kind in NO_RESPONSE_FAILURES:
            if self.response_sha256 is not None:
                raise ValueError(f"{kind.value} means the backend returned nothing to hash")
            return self
        if self.response_sha256 is None:
            raise ValueError("the call was made, so a response must be hashed")
        return self

    @model_validator(mode="after")
    def _citations_required_by_configuration(self) -> RunRecord:
        """Rule R1, enforced where the configuration is known. A parsed verdict in an
        evidence configuration may not carry a claim resting on nothing."""
        if self.verdict is None or self.configuration not in CITATIONS_REQUIRED:
            return self
        uncited = self.verdict.uncited_claims
        if uncited:
            raise ValueError(
                f"{len(uncited)} claim(s) cite nothing in configuration "
                f"{self.configuration.value!r}, first {uncited[0].claim_id}; that is a "
                f"{FailureKind.CLAIM_WITHOUT_CITATION.value} failure, not a verdict")
        return self

    def identity(self) -> dict:
        """Everything that must be identical between two identical runs (rule D6)."""
        payload = self.model_dump(mode="json")
        for field in TIMING_FIELDS | PROVENANCE_FIELDS:
            payload.pop(field, None)
        return payload

    @property
    def identity_sha256(self) -> str:
        return canon.digest(self.identity())

    @property
    def expected_cache_key(self) -> str:
        """Re-derived from this record's own fields, for step 3.12 to compare."""
        return cache_key(self.prompt_sha256, self.model_id, self.model_digest,
                         self.params_sha256)
