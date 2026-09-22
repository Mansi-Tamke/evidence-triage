"""Resolving assertion subjects and deciding whether an assertion holds.

This is the engine behind two promises. Rule A3 of docs/evidence-spec.md says an
assertion is true of the alert when the bundle is built; Module 4's verifier will
ask the same question again, later, about a claim that cites the item. Both use
the code here, so there is one definition of "this assertion holds".

RESOLUTION. A subject is a dotted path with one of two roots:

    alert.host                    a field of the SafeAlert
    alert.rule.level              nested, through pydantic models
    alert.event.CommandLine       a key of the model-facing event
    ref.attack.T1218_010.name     a pinned reference file, by namespace

A dot is only ever a path separator. A reference key that naturally contains one
- an ATT&CK sub-technique id such as T1218.010 - is written with an underscore in
its place, because otherwise the key would split into segments and could never be
addressed. Reference stores build their keys in that form (step 2.7).

Resolution either finds a value or does not. It never invents one, and it never
reaches a field the field policy dropped, because the SafeAlert it walks already
carries the filtered event.

COMPARISON. Everything is compared in its text form, so that a command line, a
process id written as a string, and a boolean all behave predictably:

    a string    itself
    a bool      "true" / "false"
    a number    its shortest exact decimal form
    a sequence  compared element by element, not as a whole

Numeric operators parse both sides as numbers and fail if either will not parse.

ONE RULE THAT PREVENTS VACUOUS TRUTH. Every operator except `absent` requires
its subject to resolve. So `not_contains` and `not_matches` against a field this
event does not have are FALSE, not trivially true: to say a field is missing an
enricher must use `absent`, and to say a field is present but holds none of
something it must use the negative operator on a field that resolves. Without this
rule an enricher could accumulate true assertions about fields that were never
there, and a citation to such an item would verify while supporting nothing.
"""

from __future__ import annotations

import re
from typing import Any, NamedTuple, Protocol, runtime_checkable

from pydantic import BaseModel

from enrich.models import Assertion, Operator, SafeAlert


class Resolution(NamedTuple):
    value: Any
    found: bool


NOT_FOUND = Resolution(None, False)


@runtime_checkable
class ReferenceStore(Protocol):
    """Pinned reference data, addressed by namespace. Implemented in step 2.7."""

    def lookup(self, namespace: str, path: tuple[str, ...]) -> Resolution:
        """Resolve a `ref.<namespace>.<path>` subject."""

    def input_path(self, namespace: str) -> str:
        """The repo-relative path of the file backing this namespace, for
        EvidenceSource.inputs. Must be pinned in a manifest."""

    def namespaces(self) -> tuple[str, ...]:
        """Which namespaces this store can serve."""


class EmptyReferenceStore:
    """A store with no reference data. Used before step 2.7 and in tests."""

    def lookup(self, namespace: str, path: tuple[str, ...]) -> Resolution:
        return NOT_FOUND

    def input_path(self, namespace: str) -> str:
        raise KeyError(f"no reference namespace {namespace!r} in an empty store")

    def namespaces(self) -> tuple[str, ...]:
        return ()


class Evaluation(NamedTuple):
    ok: bool
    detail: str


# --------------------------------------------------------------------------- #
# Text form
# --------------------------------------------------------------------------- #

def text(value: Any) -> str:
    """The canonical text form of a scalar. Declared, because comparison uses it."""
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, float):
        return repr(value)
    if value is None:
        return ""
    return str(value)


def _is_sequence(value: Any) -> bool:
    return isinstance(value, (list, tuple)) and not isinstance(value, (str, bytes))


def _is_empty(value: Any) -> bool:
    if value is None:
        return True
    if isinstance(value, str):
        return value.strip() == ""
    if _is_sequence(value) or isinstance(value, dict):
        return len(value) == 0
    return False


# --------------------------------------------------------------------------- #
# Resolution
# --------------------------------------------------------------------------- #

def step(current: Any, segment: str) -> Resolution:
    """One segment of a dotted path: a model field, a mapping key, or a list index.

    Public because the reference Store walks its own documents with it. Two
    implementations of path resolution would eventually disagree, and the one that
    matters - what a Module 4 verifier can re-check - has to be the same one the
    builder used.
    """
    if isinstance(current, BaseModel):
        if segment in type(current).model_fields:
            return Resolution(getattr(current, segment), True)
        return NOT_FOUND
    if isinstance(current, dict):
        if segment in current:
            return Resolution(current[segment], True)
        return NOT_FOUND
    if _is_sequence(current) and segment.isdigit():
        index = int(segment)
        if index < len(current):
            return Resolution(current[index], True)
    return NOT_FOUND


def resolve_alert(alert: SafeAlert, path: tuple[str, ...]) -> Resolution:
    current: Any = alert
    for segment in path:
        found = step(current, segment)
        if not found.found:
            return NOT_FOUND
        current = found.value
    return Resolution(current, True)


def resolve(subject: str, alert: SafeAlert, refs: ReferenceStore) -> Resolution:
    root, _, remainder = subject.partition(".")
    path = tuple(part for part in remainder.split(".") if part)
    if not path:
        return NOT_FOUND
    if root == "alert":
        return resolve_alert(alert, path)
    if root == "ref":
        return refs.lookup(path[0], path[1:])
    return NOT_FOUND


# --------------------------------------------------------------------------- #
# Evaluation
# --------------------------------------------------------------------------- #

_SEQUENCE_OPERATORS = frozenset({
    Operator.PRESENT, Operator.ABSENT, Operator.CONTAINS, Operator.NOT_CONTAINS,
    Operator.CONTAINS_CI, Operator.MATCHES, Operator.NOT_MATCHES,
})


def _as_number(value: Any) -> float | None:
    try:
        return float(text(value).strip())
    except (TypeError, ValueError):
        return None


def _expected_texts(value: Any) -> set[str]:
    if _is_sequence(value):
        return {text(item) for item in value}
    return {text(value)}


def evaluate(assertion: Assertion, alert: SafeAlert, refs: ReferenceStore) -> Evaluation:
    """Does this assertion hold? Returns the verdict and, on failure, why not."""
    found = resolve(assertion.subject, alert, refs)
    op = assertion.operator

    if op is Operator.ABSENT:
        if not found.found:
            return Evaluation(True, "subject does not resolve")
        if _is_empty(found.value):
            return Evaluation(True, "subject resolves to an empty value")
        return Evaluation(False, f"subject resolves to {text(found.value)[:80]!r}")

    if not found.found:
        return Evaluation(False, "subject does not resolve; use the absent operator to "
                                "assert that something is missing")

    value = found.value

    if op is Operator.PRESENT:
        if _is_empty(value):
            return Evaluation(False, "subject resolves but is empty")
        return Evaluation(True, "present")

    if _is_sequence(value) and op not in _SEQUENCE_OPERATORS:
        return Evaluation(False, f"operator {op} cannot be applied to a list of "
                                 f"{len(value)} values")

    expected = assertion.value

    if op in (Operator.GREATER_THAN, Operator.LESS_THAN):
        left, right = _as_number(value), _as_number(expected)
        if left is None:
            return Evaluation(False, f"subject {text(value)[:40]!r} is not a number")
        if right is None:
            return Evaluation(False, f"expected value {expected!r} is not a number")
        ok = left > right if op is Operator.GREATER_THAN else left < right
        return Evaluation(ok, f"{left} {'>' if op is Operator.GREATER_THAN else '<'} {right}"
                              f" is {str(ok).lower()}")

    if _is_sequence(value):
        members = {text(item) for item in value}
        folded = {member.casefold() for member in members}
        wanted = text(expected)
        if op is Operator.CONTAINS:
            return Evaluation(wanted in members, f"members: {sorted(members)[:6]}")
        if op is Operator.NOT_CONTAINS:
            return Evaluation(wanted not in members, f"members: {sorted(members)[:6]}")
        if op is Operator.CONTAINS_CI:
            return Evaluation(wanted.casefold() in folded, f"members: {sorted(members)[:6]}")
        if op is Operator.MATCHES:
            pattern = re.compile(str(expected))
            return Evaluation(any(pattern.search(member) for member in members),
                              f"members: {sorted(members)[:6]}")
        if op is Operator.NOT_MATCHES:
            pattern = re.compile(str(expected))
            return Evaluation(not any(pattern.search(member) for member in members),
                              f"members: {sorted(members)[:6]}")

    actual = text(value)
    wanted = text(expected)

    if op is Operator.EQUALS:
        return Evaluation(actual == wanted, f"actual {actual[:80]!r}")
    if op is Operator.NOT_EQUALS:
        return Evaluation(actual != wanted, f"actual {actual[:80]!r}")
    if op is Operator.EQUALS_CI:
        return Evaluation(actual.casefold() == wanted.casefold(), f"actual {actual[:80]!r}")
    if op is Operator.CONTAINS:
        return Evaluation(wanted in actual, f"actual {actual[:80]!r}")
    if op is Operator.NOT_CONTAINS:
        return Evaluation(wanted not in actual, f"actual {actual[:80]!r}")
    if op is Operator.CONTAINS_CI:
        return Evaluation(wanted.casefold() in actual.casefold(), f"actual {actual[:80]!r}")
    if op is Operator.MATCHES:
        return Evaluation(re.search(str(expected), actual) is not None,
                          f"actual {actual[:80]!r}")
    if op is Operator.NOT_MATCHES:
        found_at = re.search(str(expected), actual)
        return Evaluation(found_at is None,
                          f"found {found_at.group(0)[:40]!r}" if found_at
                          else f"actual {actual[:80]!r}")
    if op is Operator.IN:
        return Evaluation(actual in _expected_texts(expected), f"actual {actual[:80]!r}")
    if op is Operator.NOT_IN:
        return Evaluation(actual not in _expected_texts(expected), f"actual {actual[:80]!r}")

    return Evaluation(False, f"operator {op} is not implemented")


def failures(assertions, alert: SafeAlert, refs: ReferenceStore) -> list[str]:
    """Human-readable reasons for every assertion that does not hold."""
    reasons = []
    for assertion in assertions:
        verdict = evaluate(assertion, alert, refs)
        if not verdict.ok:
            reasons.append(
                f"{assertion.subject} {assertion.operator.value} {assertion.value!r}: "
                f"{verdict.detail}"
            )
    return reasons
