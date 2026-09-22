"""The enricher framework: what an enricher may see, and what it must prove.

An enricher is a small, declared unit of reasoning-free derivation. It receives
one alert and returns evidence candidates. It is not trusted: every candidate it
produces is checked before it is accepted, and the checks are the reason this
module exists rather than each enricher being called directly.

WHAT AN ENRICHER MAY SEE. Only the EnricherContext, which carries:

  alert          a SafeAlert whose event has ALREADY been through the field
                 policy. An enricher therefore cannot assert on a field the
                 model will not see - not by discipline, but because the value
                 is not in front of it.
  field_report   what the policy did, so an enricher can raise K12 absence
                 evidence about truncated or missing fields.
  refs           pinned reference data, by namespace (step 2.7).
  baseline_exclusion
                 an opaque recording key used by the prevalence enricher for
                 leave-one-out counting. It is derived OUTSIDE enrichment, from
                 provenance the enricher never sees, and it is never emitted:
                 only counts and buckets reach a bundle.

WHAT IS CHECKED, for every candidate, before it is accepted:

  1. its kind is one the enricher declared it may emit;
  2. its source names this enricher and this version;
  3. every assertion subject is addressable - an allowed event field, another
     SafeAlert field, or a reference namespace this store can serve;
  4. every assertion actually holds against this alert (spec rule A3);
  5. the enricher is deterministic: produce() is run twice and the two outputs
     must be identical in canonical form.

A failing enricher contributes NOTHING. Its candidates are discarded whole,
never partially, because a half-emitted enricher would make the bundle depend on
where the failure happened. The framework reports the failure; step 2.11 decides
what to do about it, and its default is to fail the build.
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from typing import ClassVar, NamedTuple

from enrich import canon, fields
from enrich.evaluate import EmptyReferenceStore, ReferenceStore, failures
from enrich.fields import FieldReport
from enrich.models import (
    ALERT_INPUT,
    Assertion,
    EvidenceCandidate,
    EvidenceKind,
    EvidenceSource,
    SafeAlert,
)


@dataclass(frozen=True)
class EnricherContext:
    alert: SafeAlert
    field_report: FieldReport
    refs: ReferenceStore = EmptyReferenceStore()
    baseline_exclusion: str | None = None

    def field(self, name: str) -> str | None:
        """One model-facing event field, or None if this event has no such field."""
        value = self.alert.event.get(name)
        return value if value not in ("", None) else None

    def has(self, *names: str) -> bool:
        return all(self.field(name) is not None for name in names)


class Enricher(ABC):
    """One declared derivation. Subclasses set the four class attributes."""

    name: ClassVar[str]
    version: ClassVar[int] = 1
    kinds: ClassVar[frozenset[EvidenceKind]]
    requires: ClassVar[tuple[str, ...]] = ()  # reference namespaces needed

    @abstractmethod
    def produce(self, ctx: EnricherContext) -> Iterable[EvidenceCandidate]:
        """Yield candidates. Must be deterministic and must not read the clock,
        a random source, the environment, or anything outside ctx."""

    # -- helpers for subclasses -------------------------------------------- #

    def emit(self,
             ctx: EnricherContext,
             kind: EvidenceKind,
             statement: str,
             assertions: Sequence[Assertion],
             namespaces: Sequence[str] = (),
             ) -> EvidenceCandidate:
        """Build a candidate with this enricher's source already filled in."""
        inputs = [ALERT_INPUT]
        for namespace in namespaces:
            path = ctx.refs.input_path(namespace)
            if path not in inputs:
                inputs.append(path)
        return EvidenceCandidate(
            kind=kind,
            statement=statement,
            assertions=tuple(assertions),
            source=EvidenceSource(enricher=self.name,
                                  enricher_version=self.version,
                                  inputs=tuple(inputs)),
        )

    def __repr__(self) -> str:  # pragma: no cover - debugging convenience
        return f"<{type(self).__name__} {self.name} v{self.version}>"


class EnricherResult(NamedTuple):
    name: str
    candidates: tuple[EvidenceCandidate, ...]
    problems: tuple[str, ...]

    @property
    def ok(self) -> bool:
        return not self.problems


class RunReport(NamedTuple):
    candidates: tuple[EvidenceCandidate, ...]
    results: tuple[EnricherResult, ...]

    @property
    def ok(self) -> bool:
        return all(result.ok for result in self.results)

    @property
    def problems(self) -> tuple[str, ...]:
        return tuple(f"{result.name}: {problem}"
                     for result in self.results for problem in result.problems)

    def by_enricher(self) -> dict[str, int]:
        return {result.name: len(result.candidates) for result in self.results}


# --------------------------------------------------------------------------- #
# Checking
# --------------------------------------------------------------------------- #

def check_candidate(enricher: Enricher,
                    candidate: EvidenceCandidate,
                    ctx: EnricherContext,
                    ) -> list[str]:
    """Every reason this candidate is not acceptable. Empty list means it is."""
    problems: list[str] = []

    if candidate.kind not in enricher.kinds:
        problems.append(f"emitted kind {candidate.kind.value!r}, which it does not declare "
                        f"(declares {sorted(k.value for k in enricher.kinds)})")
    if candidate.source.enricher != enricher.name:
        problems.append(f"source names {candidate.source.enricher!r}, not {enricher.name!r}")
    if candidate.source.enricher_version != enricher.version:
        problems.append(f"source version {candidate.source.enricher_version} "
                        f"!= {enricher.version}")

    available = set(ctx.refs.namespaces())
    for assertion in candidate.assertions:
        if not fields.is_addressable(assertion.subject):
            problems.append(f"assertion subject {assertion.subject!r} names a field the "
                            "field policy drops, so it could never be re-checked")
        if assertion.subject.startswith("ref."):
            namespace = assertion.subject[4:].split(".", 1)[0]
            if namespace not in available:
                problems.append(f"assertion subject {assertion.subject!r} needs reference "
                                f"namespace {namespace!r}, which this store does not serve")

    for reason in failures(candidate.assertions, ctx.alert, ctx.refs):
        problems.append(f"assertion does not hold - {reason}")

    if problems:
        problems = [f"candidate {candidate.statement[:60]!r}: {p}" for p in problems]
    return problems


def run_one(enricher: Enricher,
            ctx: EnricherContext,
            verify_determinism: bool = True,
            ) -> EnricherResult:
    """Run one enricher and accept its output only if everything checks out."""
    missing = [namespace for namespace in enricher.requires
               if namespace not in set(ctx.refs.namespaces())]
    if missing:
        return EnricherResult(enricher.name, (),
                              (f"requires reference namespace(s) {missing}, "
                               "which are not available",))

    try:
        produced = tuple(enricher.produce(ctx))
    except Exception as exc:  # noqa: BLE001 - one enricher must not stop the others
        return EnricherResult(enricher.name, (), (f"raised {type(exc).__name__}: {exc}",))

    if verify_determinism:
        try:
            again = tuple(enricher.produce(ctx))
        except Exception as exc:  # noqa: BLE001
            return EnricherResult(enricher.name, (),
                                  (f"raised {type(exc).__name__} on a second run: {exc}",))
        first = canon.canonical_json([c.model_dump(mode="json") for c in produced])
        second = canon.canonical_json([c.model_dump(mode="json") for c in again])
        if first != second:
            return EnricherResult(enricher.name, (),
                                  ("is not deterministic: two runs on the same alert "
                                   "produced different candidates",))

    problems: list[str] = []
    for candidate in produced:
        problems.extend(check_candidate(enricher, candidate, ctx))

    if problems:
        # Discard everything: a partially accepted enricher would make the
        # bundle depend on where in its output the problem occurred.
        return EnricherResult(enricher.name, (), tuple(problems))
    return EnricherResult(enricher.name, produced, ())


def run_all(enrichers: Sequence[Enricher],
            ctx: EnricherContext,
            verify_determinism: bool = True,
            ) -> RunReport:
    """Run enrichers in the given order and collect every candidate.

    The order does not affect the bundle - canon.assign_ids sorts on content -
    but it is fixed anyway so that reports and error messages read the same way
    every time.
    """
    duplicates = _duplicate_names(enrichers)
    if duplicates:
        raise ValueError(f"two enrichers share a name, so their evidence sources would be "
                         f"ambiguous: {duplicates}")

    results = tuple(run_one(enricher, ctx, verify_determinism) for enricher in enrichers)
    candidates = tuple(candidate for result in results for candidate in result.candidates)
    return RunReport(candidates, results)


def _duplicate_names(enrichers: Sequence[Enricher]) -> list[str]:
    seen: set[str] = set()
    duplicates: list[str] = []
    for enricher in enrichers:
        if enricher.name in seen:
            duplicates.append(enricher.name)
        seen.add(enricher.name)
    return duplicates


def context_for(alert, refs: ReferenceStore = EmptyReferenceStore(),
                baseline_exclusion: str | None = None) -> EnricherContext:
    """Build the context for one Module 1 Alert: filter the event, then wrap it.

    This is the only place an Alert becomes a SafeAlert for enrichment, so the
    field policy cannot be skipped by accident.
    """
    safe = SafeAlert.from_alert(alert)
    filtered, report = fields.apply(safe.event)
    # Re-validated rather than copied, so an event filtered down to nothing is an
    # error here instead of an empty bundle three steps later.
    filtered_alert = SafeAlert.model_validate({**safe.model_dump(), "event": filtered})
    return EnricherContext(
        alert=filtered_alert,
        field_report=report,
        refs=refs,
        baseline_exclusion=baseline_exclusion,
    )
