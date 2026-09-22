"""Data models for the evidence bundle.

Four records, and the boundaries between them are the point:

  SafeAlert     - the ONLY view of an alert that may reach a language model.
  Assertion     - one mechanically re-checkable statement about the alert.
  EvidenceItem  - one numbered, citable fact: a sentence plus its assertions.
  EvidenceBundle- the SafeAlert and its items, E1..En, in a fixed order.

Two design decisions worth stating, because they are what make Modules 3-5
measure anything at all.

1. Evidence states facts, never judgements. There is no "suspicious" flag and no
   score on an item. If Module 2 decided how alarming a fact was, the language
   model would be grading Module 2's opinion rather than reasoning, and the
   ablation in Module 5 would measure the wrong thing.

2. Every item carries assertions, not just a sentence. A citation that only
   names an id can be checked for existence and nothing else, which is
   formatting, not grounding. Assertions are re-evaluable against the alert (or
   against a pinned reference file), so Module 4's verifier can ask the real
   question: does E3 actually support the claim that cites it?

Module 1's Alert is imported rather than redefined, so the project keeps one
definition of what an alert is.
"""

from __future__ import annotations

import re
from datetime import datetime
from enum import StrEnum
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from corpus.models import ALERT_ID_PATTERN, Alert, RuleRef

EVIDENCE_ID_PATTERN = r"^E[1-9][0-9]*$"
SHA256_PATTERN = r"^[0-9a-f]{64}$"

# A subject is a dotted path with exactly two possible roots:
#   alert.<...>  resolved against the SafeAlert  (e.g. alert.event.ParentImage)
#   ref.<...>    resolved against a pinned reference file (e.g. ref.attack.T1003.003.name)
# Step 2.14 resolves both and re-evaluates every assertion. Nothing else is addressable.
SUBJECT_PATTERN = r"^(alert|ref)\.[A-Za-z0-9_@][A-Za-z0-9_.@\-]*$"

# The alert itself, as an input. Never a file path: naming the file an alert came
# from would say whether it is real or a look-alike, which is the one thing the
# model must not know.
ALERT_INPUT = "alert"

# Input paths an evidence item may never cite, with the reason. See
# docs/evidence-spec.md rules L1, L3 and L4.
FORBIDDEN_INPUT_PREFIXES: dict[str, str] = {
    "data/alerts/": ("naming real.jsonl or lookalike.jsonl would reveal whether the alert is "
                     f"a look-alike; use the {ALERT_INPUT!r} sentinel instead"),
    "data/metadata/": ("dataset documentation states each recording's attack step, command and "
                       "host - it is the oracle behind the labelling protocol's rule R1"),
}

# Field names from Module 1's Alert and Label that must never appear anywhere in a
# bundle, at any depth. `origin` gives away look-alikes; the provenance fields
# identify the recording; the rest are the answer key.
FORBIDDEN_KEYS: frozenset[str] = frozenset({
    "origin",
    "provenance",
    "dataset",
    "source_file",
    "record_index",
    "template_id",
    "derived_from",
    "label",
    "labels",
    "label_source",
    "ground_truth",
    "verdict",
    "is_malicious",
    "rationale",
    "pair_id",
    "split",
    "labelled_by",
    "labelled_at",
    "attack_techniques",
})


class _Strict(BaseModel):
    # extra="forbid": a misspelt or smuggled field is an error, not silently kept.
    # frozen=True: a bundle cannot be edited after it is built and hashed.
    model_config = ConfigDict(extra="forbid", frozen=True, str_strip_whitespace=True)


class EvidenceKind(StrEnum):
    """The closed taxonomy of evidence. Adding a kind is a deliberate change.

    Documented one by one in docs/evidence-spec.md at step 2.5.
    """

    RULE_INTENT = "rule_intent"            # what the rule that fired is designed to detect
    RULE_RELIABILITY = "rule_reliability"  # the rule's level, status, documented false positives
    TECHNIQUE = "technique"                # the ATT&CK technique and tactic the rule claims
    PROCESS_IDENTITY = "process_identity"  # the image, its original name, publisher, hashes
    PROCESS_LINEAGE = "process_lineage"    # which process started which
    COMMAND_LINE = "command_line"          # declared features of the command line
    FILE_PATH = "file_path"                # where a binary or written file lives
    NETWORK_INDICATOR = "network_indicator"  # a host, URL or address appearing in the event
    ACCOUNT_CONTEXT = "account_context"    # the account the activity ran as
    HOST_CONTEXT = "host_context"          # the machine and its declared role
    PREVALENCE = "prevalence"              # how common this is in the pinned baseline
    ABSENCE = "absence"                    # negative evidence: something expected is not there


class Operator(StrEnum):
    """Operators an assertion may use. Small on purpose: every one must be
    re-implementable in the Module 4 verifier without ambiguity."""

    EQUALS = "equals"
    NOT_EQUALS = "not_equals"
    EQUALS_CI = "equals_ci"          # case-insensitive; Windows paths are not case-sensitive
    CONTAINS = "contains"
    NOT_CONTAINS = "not_contains"
    CONTAINS_CI = "contains_ci"
    MATCHES = "matches"              # regular expression, searched (not anchored)
    NOT_MATCHES = "not_matches"      # the same search, required to find nothing
    IN = "in"
    NOT_IN = "not_in"
    PRESENT = "present"              # the subject resolves to a non-empty value
    ABSENT = "absent"                # the subject does not resolve, or resolves to empty
    GREATER_THAN = "greater_than"
    LESS_THAN = "less_than"


Scalar = str | int | float | bool
AssertionValue = Scalar | None | tuple[Scalar, ...]

_NO_VALUE = (Operator.PRESENT, Operator.ABSENT)
_LIST_VALUE = (Operator.IN, Operator.NOT_IN)
_NUMBER_VALUE = (Operator.GREATER_THAN, Operator.LESS_THAN)


class Assertion(_Strict):
    """One fact a verifier can independently re-check.

    Read as: resolve `subject`, apply `operator` to it with `value`, expect true.
    """

    subject: str = Field(pattern=SUBJECT_PATTERN)
    operator: Operator
    value: AssertionValue = None

    @model_validator(mode="after")
    def _value_suits_operator(self) -> Assertion:
        op = self.operator
        if op in _NO_VALUE:
            if self.value is not None:
                raise ValueError(f"operator {op} takes no value, got {self.value!r}")
            return self
        if op in _LIST_VALUE:
            if not isinstance(self.value, tuple) or not self.value:
                raise ValueError(f"operator {op} needs a non-empty list of values")
            return self
        if self.value is None:
            raise ValueError(f"operator {op} needs a value")
        if isinstance(self.value, tuple):
            raise ValueError(f"operator {op} takes a single value, not a list")
        if op in _NUMBER_VALUE and (isinstance(self.value, bool)
                                    or not isinstance(self.value, (int, float))):
            raise ValueError(f"operator {op} needs a number, got {self.value!r}")
        if op in (Operator.MATCHES, Operator.NOT_MATCHES):
            if not isinstance(self.value, str):
                raise ValueError(f"operator {op} needs a regular expression string")
            try:
                re.compile(self.value)
            except re.error as exc:
                raise ValueError(f"not a valid regular expression: {exc}") from exc
        return self


class EvidenceSource(_Strict):
    """Where an evidence item came from, precisely enough to reproduce it."""

    enricher: str = Field(min_length=1, pattern=r"^[a-z][a-z0-9_]*$")
    enricher_version: int = Field(ge=1)
    # The alert itself is named by the ALERT_INPUT sentinel; everything else is a
    # repo-relative path to a file pinned by SHA-256 in a manifest.
    inputs: tuple[str, ...] = Field(min_length=1)

    @field_validator("inputs")
    @classmethod
    def _inputs_are_pinned_and_safe(cls, value: tuple[str, ...]) -> tuple[str, ...]:
        for item in value:
            if item == ALERT_INPUT:
                continue
            for prefix, reason in FORBIDDEN_INPUT_PREFIXES.items():
                if item.startswith(prefix):
                    raise ValueError(f"input {item!r} is forbidden: {reason}")
            if not item.startswith("data/"):
                raise ValueError(f"input {item!r} is not a repo-relative path under data/")
        if len(set(value)) != len(value):
            raise ValueError("inputs contains duplicates")
        return value


class EvidenceCandidate(_Strict):
    """An evidence item before it has a number.

    Enrichers emit candidates, never items. Numbering is not an enricher's
    business: E1..En are assigned once, from the content, after every enricher
    has run (see enrich/canon.py). If each enricher numbered its own output, the
    ids would depend on execution order and the bundle would stop being
    reproducible the moment a new enricher was added.
    """

    kind: EvidenceKind
    statement: str = Field(min_length=10, max_length=300)
    assertions: tuple[Assertion, ...] = Field(min_length=1)
    source: EvidenceSource

    @field_validator("statement")
    @classmethod
    def _statement_is_one_line(cls, value: str) -> str:
        if "\n" in value or "\r" in value:
            raise ValueError("a statement is a single line: it has to survive being rendered "
                             "into a prompt and quoted back in a citation")
        return value

    def with_id(self, evidence_id: str) -> EvidenceItem:
        return EvidenceItem(evidence_id=evidence_id, **self.model_dump())


class EvidenceItem(EvidenceCandidate):
    """One numbered fact the model may cite, and the means to check that citation."""

    evidence_id: str = Field(pattern=EVIDENCE_ID_PATTERN)

    def without_id(self) -> EvidenceCandidate:
        fields = self.model_dump()
        fields.pop("evidence_id")
        return EvidenceCandidate(**fields)


class SafeAlert(_Strict):
    """The only view of an alert permitted to leave Module 2.

    Built field by field from an Alert. `origin` and `provenance` are not
    fields here, so with extra="forbid" they cannot be smuggled in: there is no
    ordering of calls that produces a SafeAlert carrying either one.
    """

    alert_id: str = Field(pattern=ALERT_ID_PATTERN)
    rule: RuleRef
    timestamp: datetime
    host: str = Field(min_length=1)
    user: str | None = None
    event: dict[str, Any]

    @field_validator("timestamp")
    @classmethod
    def _timezone_required(cls, value: datetime) -> datetime:
        if value.tzinfo is None or value.utcoffset() is None:
            raise ValueError("timestamp must include a timezone")
        return value

    @field_validator("event")
    @classmethod
    def _event_not_empty(cls, value: dict[str, Any]) -> dict[str, Any]:
        if not value:
            raise ValueError("event must contain at least one field")
        return value

    @classmethod
    def from_alert(cls, alert: Alert) -> SafeAlert:
        """Copy across the permitted fields, one at a time, by name.

        Deliberately not `cls(**alert.model_dump())`: that would carry whatever
        Module 1 adds to Alert next, and a new field would reach the model
        silently instead of failing here.
        """
        return cls(
            alert_id=alert.alert_id,
            rule=alert.rule,
            timestamp=alert.timestamp,
            host=alert.host,
            user=alert.user,
            event=dict(alert.event),
        )


class WithheldKind(_Strict):
    """How many items of one kind the budget removed."""

    kind: EvidenceKind
    count: int = Field(ge=1)


class Withheld(_Strict):
    """What budget rule B3 removed from a bundle, disclosed under rule B4.

    A field on the bundle rather than an evidence item, because it is a fact
    about the bundle and not about the alert: there is nothing in the alert for
    an assertion to resolve against, and an item with no assertion is prose
    (rule A1). The sentence the model reads is built here rather than in the
    renderer, so the disclosure cannot drift from the numbers it reports.
    """

    count: int = Field(ge=1)
    by_kind: tuple[WithheldKind, ...] = Field(min_length=1)

    @model_validator(mode="after")
    def _counts_agree(self) -> Withheld:
        total = sum(entry.count for entry in self.by_kind)
        if total != self.count:
            raise ValueError(f"withheld count {self.count} does not match the per-kind "
                             f"total {total}")
        return self

    @model_validator(mode="after")
    def _one_entry_per_kind_in_reading_order(self) -> Withheld:
        kinds = [entry.kind for entry in self.by_kind]
        if len(set(kinds)) != len(kinds):
            raise ValueError("by_kind lists a kind twice; one entry per kind")
        order = list(EvidenceKind)
        if kinds != sorted(kinds, key=order.index):
            raise ValueError("by_kind must be in EvidenceKind declaration order, so the "
                             "disclosure reads the same way in every bundle")
        return self

    def sentence(self) -> str:
        """The disclosure exactly as it is rendered into the view."""
        parts = [f"{entry.count} {entry.kind.value.replace('_', ' ')} "
                 f"item{'s' if entry.count != 1 else ''}"
                 for entry in self.by_kind]
        if len(parts) == 1:
            listed = parts[0]
        elif len(parts) == 2:
            listed = f"{parts[0]} and {parts[1]}"
        else:
            listed = ", ".join(parts[:-1]) + f", and {parts[-1]}"
        return ("Some evidence was left out of this bundle to keep it within its size limit: "
                f"{listed}. Whole items were removed; nothing was shortened, and the evidence "
                "shown is complete as written.")


class EvidenceBundle(_Strict):
    """A SafeAlert and its numbered evidence, in the order the model will see it.

    `bundle_version` stays "1" through the addition of `withheld`: the field was
    added in step 2.11, before any bundle had been written to disk or hashed, so
    there is no earlier serialised form for a version number to distinguish from.
    """

    bundle_version: Literal["1"] = "1"
    alert: SafeAlert
    items: tuple[EvidenceItem, ...] = Field(min_length=1)
    # None when nothing was dropped, which is the case for 157 of the 158 alerts
    # in this corpus. Never an empty Withheld: "nothing was withheld" is said by
    # the absence of the field, so there is one way to write each state.
    withheld: Withheld | None = None

    @model_validator(mode="after")
    def _ids_are_sequential(self) -> EvidenceBundle:
        expected = [f"E{n}" for n in range(1, len(self.items) + 1)]
        actual = [item.evidence_id for item in self.items]
        if actual != expected:
            raise ValueError(
                "evidence ids must be E1..En in order, with no gaps; "
                f"got {actual[:5]}{'...' if len(actual) > 5 else ''}"
            )
        return self

    @model_validator(mode="after")
    def _statements_are_distinct(self) -> EvidenceBundle:
        seen: dict[str, str] = {}
        for item in self.items:
            key = item.statement.casefold()
            if key in seen:
                raise ValueError(
                    f"{item.evidence_id} repeats the statement already made by {seen[key]}; "
                    "two ids for one fact would let a model double-count its own evidence"
                )
            seen[key] = item.evidence_id
        return self

    @model_validator(mode="after")
    def _no_forbidden_keys(self) -> EvidenceBundle:
        """Last line of defence: walk the whole serialised bundle for answer-key
        and provenance field names, however deeply nested."""
        found = sorted(_forbidden_keys_in(self.model_dump(mode="json")))
        if found:
            raise ValueError(
                f"bundle contains forbidden key(s): {', '.join(found)} - "
                "these identify the recording or the ground truth and must never reach the model"
            )
        return self

    def item(self, evidence_id: str) -> EvidenceItem:
        """Look up one item by id, the way the Module 4 verifier will."""
        for candidate in self.items:
            if candidate.evidence_id == evidence_id:
                return candidate
        raise KeyError(f"no such evidence id in this bundle: {evidence_id!r}")


class BundleRecord(_Strict):
    """One line of data/evidence/bundles.jsonl.

    The hash is kept outside the bundle it covers. A hash stored inside the
    object it hashes can never be recomputed without first deciding what to
    leave out, and that decision is exactly where reproducibility claims go
    wrong. Step 2.3 fills this in.
    """

    alert_id: str = Field(pattern=ALERT_ID_PATTERN)
    bundle_hash: str = Field(pattern=SHA256_PATTERN)
    bundle: EvidenceBundle

    @model_validator(mode="after")
    def _alert_id_agrees(self) -> BundleRecord:
        if self.alert_id != self.bundle.alert.alert_id:
            raise ValueError(
                f"record alert_id {self.alert_id} does not match the bundle's "
                f"{self.bundle.alert.alert_id}"
            )
        return self


def _forbidden_keys_in(value: Any) -> set[str]:
    """Every forbidden key name appearing as a mapping key at any depth."""
    found: set[str] = set()
    if isinstance(value, dict):
        for key, child in value.items():
            if isinstance(key, str) and key.casefold() in FORBIDDEN_KEYS:
                found.add(key)
            found |= _forbidden_keys_in(child)
    elif isinstance(value, (list, tuple)):
        for child in value:
            found |= _forbidden_keys_in(child)
    return found
