"""The bundle assembler: one alert in, one numbered, budgeted bundle out.

Everything before this step produced a piece of a bundle. This step is where the
twelve enrichers run as one pipeline over the whole corpus and the result becomes
a file: `data/evidence/bundles.jsonl`, one BundleRecord per line, plus a manifest
that pins what it was built from.

The assembler has four jobs, and the order is deliberate.

1. COLLECT. Run every enricher on the alert through enrich.base, which checks each
   candidate before accepting it. By default a single enricher problem anywhere in
   the corpus fails the build: a bundle silently missing the evidence an enricher
   would have contributed is worse than no bundle, because Module 5 would measure
   the gap without knowing it was there. `--allow-degraded` records the problems
   and continues, for diagnosis only.

2. DEDUPLICATE. Two enrichers deriving the identical candidate - same kind, same
   statement, same assertions, same source - is redundancy, and one copy is kept.
   Two enrichers producing the SAME SENTENCE from DIFFERENT content is not
   redundancy, it is two facts wearing one sentence, and it is reported as a
   problem rather than quietly merged. Neither case occurs in this corpus; the
   code exists so that a thirteenth enricher cannot introduce one unnoticed.

3. BUDGET (spec rules B2-B4). A bundle may carry at most MAX_ITEMS items and
   MAX_CHARS characters of rendered evidence. Over either limit, whole items are
   dropped by declared priority - never truncated, because half a statement is a
   statement its assertions no longer support - and the drop is disclosed on the
   bundle itself.

4. NUMBER AND HASH. Only what survives the budget is numbered, so E1..En has no
   gaps, and canon.assign_ids decides the numbers from content alone.

WHY DROP PRIORITY IS NOT READING ORDER. EvidenceKind's declaration order is a
narrative one: what fired, then what ran, then how common it is. It is how a
bundle reads. It is not how valuable each kind is, and using it to decide what to
drop would remove absence evidence first - the evidence that most supports
declining to decide. DROP_ORDER below is therefore declared separately, most
droppable first, with the reason for each position stated in the table.
"""

from __future__ import annotations

import json
import statistics
from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from pathlib import Path

from corpus.models import Alert
from enrich import canon, paths
from enrich.base import Enricher, EnricherContext, RunReport, context_for, run_all
from enrich.enrichers import all_enrichers
from enrich.enrichers.context import POLICY_SUBJECT_PREFIX
from enrich.evaluate import ReferenceStore
from enrich.models import (
    BundleRecord,
    EvidenceBundle,
    EvidenceCandidate,
    EvidenceKind,
    Withheld,
    WithheldKind,
)
from enrich.refs import Store

BUILDER_VERSION = 1

# --------------------------------------------------------------------------- #
# Budget (docs/evidence-spec.md, rules B2-B4)
# --------------------------------------------------------------------------- #

MAX_ITEMS = 40
MAX_CHARS = 24_000

# What the renderer (step 2.12) puts in front of the model for one item, and so
# what MAX_CHARS is measured against. Declared here rather than there because the
# budget has to be decided before numbering, and a budget measured against a
# different string from the one that is rendered is not a budget.
def evidence_line(evidence_id: str, statement: str) -> str:
    return f"{evidence_id}. {statement}"


def rendered_evidence(items: Sequence, withheld: Withheld | None = None) -> str:
    """The evidence block of the view, exactly as the model will read it.

    Assertions and sources are not in it. They are the verifier's material, not
    the model's: showing them would roughly double the prompt and hand the model
    the machine syntax of the thing it is meant to reason about in prose.
    """
    lines = [evidence_line(item.evidence_id, item.statement) for item in items]
    if withheld is not None:
        lines.append(withheld.sentence())
    return "\n".join(lines)


def _projected_chars(candidates: Sequence[EvidenceCandidate],
                     withheld: Withheld | None) -> int:
    """Rendered length of candidates that have not been numbered yet.

    The numbers are not known before the budget has decided what survives, so the
    id is measured at the width it will have: E1..E9 are two characters, E10..E40
    are three. Exact, not approximate - the ids are assigned from this same count.
    """
    total = 0
    for number, candidate in enumerate(candidates, start=1):
        total += len(evidence_line(f"E{number}", candidate.statement))
    if withheld is not None:
        total += len(withheld.sentence())
    total += max(0, len(candidates) + (1 if withheld is not None else 0) - 1)  # newlines
    return total


# Most droppable first. The principle: drop first what the model can least act on
# and could most nearly work out for itself from the alert fields it already sees.
DROP_ORDER: tuple[tuple[EvidenceKind, str], ...] = (
    (EvidenceKind.PREVALENCE,
     "breadth-only on this corpus - it can say a thing is widespread and never that "
     "anything is rare - so it is the weakest claim in the taxonomy (limitation 1)"),
    (EvidenceKind.ABSENCE,
     "states what the alert does not contain, which is the one kind a model could "
     "re-derive by looking at the alert fields it is already shown"),
    (EvidenceKind.RULE_RELIABILITY,
     "a property of the rule, identical on every alert that rule ever fires on, so "
     "it distinguishes this alert from no other"),
    (EvidenceKind.HOST_CONTEXT,
     "logging volume and channel structure, not normality for an organisation; with "
     "no asset inventory it cannot say whether the host should be doing this"),
    (EvidenceKind.FILE_PATH,
     "the directory class of a path that process_identity already quotes in full"),
    (EvidenceKind.TECHNIQUE,
     "ATT&CK naming of what rule_intent has already said in the rule author's words"),
    (EvidenceKind.NETWORK_INDICATOR,
     "an address or host that, where it exists, is usually also quoted by the "
     "command_line evidence it was extracted from"),
    (EvidenceKind.ACCOUNT_CONTEXT,
     "the account the activity ran as: real discriminating context, kept ahead of "
     "everything above it"),
    (EvidenceKind.COMMAND_LINE,
     "declared features of the command line - frequently the whole case"),
    (EvidenceKind.PROCESS_IDENTITY,
     "which binary this is, and whether it is the binary it claims to be"),
    (EvidenceKind.PROCESS_LINEAGE,
     "which process started which: the relation that separates the corpus's "
     "hardest look-alike pair"),
    (EvidenceKind.RULE_INTENT,
     "what the detection was looking for; without it the rest of the bundle has no "
     "subject and is never dropped in practice"),
)

_DROP_RANK: dict[EvidenceKind, int] = {kind: rank
                                       for rank, (kind, _) in enumerate(DROP_ORDER)}


def is_exempt(candidate: EvidenceCandidate) -> bool:
    """Is this candidate protected from budget dropping (spec rule B4)?

    One item is: the K11 policy disclosure. It is the statement that tells a model
    the silence about rarity is a rule of this project rather than a finding about
    this alert, and dropping it under budget pressure would remove exactly the
    sentence that prevents a systematic misreading. Recognised by what it asserts
    on, not by its wording, so rephrasing the statement cannot lose the exemption.
    """
    return any(assertion.subject.startswith(POLICY_SUBJECT_PREFIX)
               for assertion in candidate.assertions)


# --------------------------------------------------------------------------- #
# Deduplication
# --------------------------------------------------------------------------- #

def deduplicate(candidates: Sequence[EvidenceCandidate],
                ) -> tuple[tuple[EvidenceCandidate, ...], tuple[str, ...]]:
    """Collapse identical candidates; report sentence collisions as problems."""
    by_form: dict[str, EvidenceCandidate] = {}
    for candidate in candidates:
        by_form.setdefault(canon.canonical_json(candidate.model_dump(mode="json")), candidate)

    kept: list[EvidenceCandidate] = []
    seen: dict[str, EvidenceCandidate] = {}
    problems: list[str] = []
    for candidate in sorted(by_form.values(), key=canon.candidate_sort_key):
        key = candidate.statement.casefold()
        first = seen.get(key)
        if first is None:
            seen[key] = candidate
            kept.append(candidate)
            continue
        problems.append(
            f"two different items share one sentence {candidate.statement[:70]!r}: "
            f"{first.source.enricher} v{first.source.enricher_version} and "
            f"{candidate.source.enricher} v{candidate.source.enricher_version}. "
            "One sentence must mean one fact, or a citation is ambiguous"
        )
    return tuple(kept), tuple(problems)


# --------------------------------------------------------------------------- #
# Budget
# --------------------------------------------------------------------------- #

class BudgetExceeded(RuntimeError):
    """Over budget with nothing left that may be dropped."""


def apply_budget(candidates: Sequence[EvidenceCandidate],
                 max_items: int = MAX_ITEMS,
                 max_chars: int = MAX_CHARS,
                 ) -> tuple[tuple[EvidenceCandidate, ...], Withheld | None]:
    """Drop whole items, lowest priority first, until the bundle fits.

    Input must already be in canonical order; output stays in it. Within one kind
    the last item in reading order goes first, so that what a bundle loses is its
    tail rather than an arbitrary member.
    """
    kept = list(candidates)
    dropped: list[EvidenceCandidate] = []

    def summarise() -> Withheld | None:
        if not dropped:
            return None
        counts: dict[EvidenceKind, int] = {}
        for candidate in dropped:
            counts[candidate.kind] = counts.get(candidate.kind, 0) + 1
        order = list(EvidenceKind)
        entries = tuple(WithheldKind(kind=kind, count=counts[kind])
                        for kind in sorted(counts, key=order.index))
        return Withheld(count=len(dropped), by_kind=entries)

    while True:
        withheld = summarise()
        if len(kept) <= max_items and _projected_chars(kept, withheld) <= max_chars:
            return tuple(kept), withheld

        victim = _next_to_drop(kept)
        if victim is None:
            raise BudgetExceeded(
                f"{len(kept)} item(s) and {_projected_chars(kept, withheld)} character(s) "
                f"exceed the budget of {max_items} items / {max_chars} characters, but no "
                "remaining item may be dropped"
            )
        kept.remove(victim)
        dropped.append(victim)


def _next_to_drop(kept: Sequence[EvidenceCandidate]) -> EvidenceCandidate | None:
    """The single lowest-priority droppable item, or None if none may go."""
    best: tuple[int, int] | None = None
    victim: EvidenceCandidate | None = None
    for position, candidate in enumerate(kept):
        if is_exempt(candidate):
            continue
        # Smallest DROP_ORDER rank wins - rank 0 is the most droppable kind - and
        # within one kind the later item in reading order goes first, so a bundle
        # loses its tail rather than an arbitrary member.
        key = (_DROP_RANK[candidate.kind], -position)
        if best is None or key < best:
            best, victim = key, candidate
    return victim


# --------------------------------------------------------------------------- #
# Building one bundle
# --------------------------------------------------------------------------- #

@dataclass(frozen=True)
class BuildResult:
    alert_id: str
    record: BundleRecord | None
    run: RunReport
    problems: tuple[str, ...]
    withheld: Withheld | None

    @property
    def ok(self) -> bool:
        return self.record is not None and not self.problems


def build_one(alert: Alert,
              refs: ReferenceStore,
              enrichers: Sequence[Enricher] | None = None,
              verify_determinism: bool = False,
              max_items: int = MAX_ITEMS,
              max_chars: int = MAX_CHARS,
              ) -> BuildResult:
    """Collect, deduplicate, budget, number and hash one alert's evidence."""
    ctx: EnricherContext = context_for(alert, refs=refs)
    run = run_all(enrichers if enrichers is not None else all_enrichers(),
                  ctx, verify_determinism=verify_determinism)

    kept, problems = deduplicate(run.candidates)
    problems = tuple(run.problems) + problems

    if not kept:
        return BuildResult(alert.alert_id, None, run,
                           problems + ("no evidence was produced for this alert",), None)

    try:
        kept, withheld = apply_budget(kept, max_items=max_items, max_chars=max_chars)
    except BudgetExceeded as exc:
        return BuildResult(alert.alert_id, None, run, problems + (str(exc),), None)

    bundle = EvidenceBundle(alert=ctx.alert,
                            items=canon.assign_ids(kept),
                            withheld=withheld)
    return BuildResult(alert.alert_id, canon.make_record(bundle), run, problems, withheld)


# --------------------------------------------------------------------------- #
# Reading alerts
# --------------------------------------------------------------------------- #

def load_alerts(files: Sequence[Path] = paths.ALERT_FILES) -> tuple[Alert, ...]:
    """Every alert in the corpus, ordered by alert_id.

    Sorted rather than concatenated on purpose. Reading real.jsonl and then
    lookalike.jsonl would put every look-alike at the end of bundles.jsonl, and
    the position of a line in the output file would then reveal the origin that
    rule L2 exists to hide. An alert_id is a hash of the alert's own content, so
    ordering by it is a function of the alert and of nothing else.
    """
    alerts: list[Alert] = []
    for path in files:
        if not path.is_file():
            raise FileNotFoundError(f"{paths.relative(path)} is missing")
        for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), start=1):
            if not line.strip():
                continue
            try:
                alerts.append(Alert.model_validate(json.loads(line)))
            except Exception as exc:  # noqa: BLE001 - the file name and line matter more
                raise ValueError(f"{paths.relative(path)} line {number}: {exc}") from exc
    alerts.sort(key=lambda alert: alert.alert_id)
    return tuple(alerts)


# --------------------------------------------------------------------------- #
# Building the corpus
# --------------------------------------------------------------------------- #

@dataclass(frozen=True)
class BuildReport:
    results: tuple[BuildResult, ...]

    @property
    def ok(self) -> bool:
        return all(result.ok for result in self.results)

    @property
    def problems(self) -> tuple[str, ...]:
        return tuple(f"{result.alert_id}: {problem}"
                     for result in self.results for problem in result.problems)

    def records(self) -> tuple[BundleRecord, ...]:
        return tuple(result.record for result in self.results if result.record is not None)

    def statistics(self) -> dict:
        records = self.records()
        sizes = sorted(len(record.bundle.items) for record in records)
        lengths = sorted(len(rendered_evidence(record.bundle.items, record.bundle.withheld))
                         for record in records)
        by_kind: dict[str, int] = {}
        for record in records:
            for item in record.bundle.items:
                by_kind[item.kind.value] = by_kind.get(item.kind.value, 0) + 1
        withheld_by_kind: dict[str, int] = {}
        withheld_bundles = 0
        for record in records:
            if record.bundle.withheld is None:
                continue
            withheld_bundles += 1
            for entry in record.bundle.withheld.by_kind:
                withheld_by_kind[entry.kind.value] = (
                    withheld_by_kind.get(entry.kind.value, 0) + entry.count)
        order = [kind.value for kind in EvidenceKind]
        return {
            "bundles": len(records),
            "items": {
                "total": sum(sizes),
                "min": sizes[0] if sizes else 0,
                "median": float(statistics.median(sizes)) if sizes else 0.0,
                "mean": round(statistics.mean(sizes), 2) if sizes else 0.0,
                "max": sizes[-1] if sizes else 0,
                "by_kind": {kind: by_kind[kind] for kind in order if kind in by_kind},
            },
            "rendered_chars": {
                "min": lengths[0] if lengths else 0,
                "median": float(statistics.median(lengths)) if lengths else 0.0,
                "max": lengths[-1] if lengths else 0,
            },
            "withheld": {
                "bundles": withheld_bundles,
                "items": sum(withheld_by_kind.values()),
                "by_kind": {kind: withheld_by_kind[kind]
                            for kind in order if kind in withheld_by_kind},
            },
        }


def build_corpus(alerts: Iterable[Alert],
                 refs: ReferenceStore,
                 enrichers: Sequence[Enricher] | None = None,
                 verify_determinism: bool = False,
                 ) -> BuildReport:
    chosen = enrichers if enrichers is not None else all_enrichers()
    return BuildReport(tuple(build_one(alert, refs, chosen, verify_determinism)
                             for alert in alerts))


# --------------------------------------------------------------------------- #
# Writing
# --------------------------------------------------------------------------- #

def write_bundles(records: Sequence[BundleRecord], path: Path = paths.BUNDLES) -> int:
    """One canonical line per bundle, LF endings, written as bytes.

    Bytes rather than text, and "\\n" rather than the platform's newline, because
    the file is hashed into the manifest: a build on Windows and a build on Linux
    have to produce the same file or the reproducibility claim is about the
    operating system rather than the code.
    """
    path.parent.mkdir(parents=True, exist_ok=True)
    payload = "".join(canon.canonical_json(record.model_dump(mode="json")) + "\n"
                      for record in records)
    data = payload.encode("ascii")
    path.write_bytes(data)
    return len(data)


def read_bundles(path: Path = paths.BUNDLES) -> tuple[BundleRecord, ...]:
    """Read bundles.jsonl back. Used by steps 2.12 to 2.15."""
    if not path.is_file():
        raise FileNotFoundError(f"{paths.relative(path)} is missing; run python -m enrich build")
    return tuple(BundleRecord.model_validate(json.loads(line))
                 for line in path.read_text(encoding="ascii").splitlines() if line.strip())


def _pinned(path: Path) -> dict:
    return {"path": paths.relative(path),
            "sha256": canon.sha256_hex(path.read_bytes()),
            "bytes": path.stat().st_size}


def manifest(report: BuildReport,
             enrichers: Sequence[Enricher],
             bundles_path: Path = paths.BUNDLES,
             views_path: Path = paths.EVIDENCE_VIEWS,
             ) -> dict:
    """What this build was made from and what came out of it.

    Not model-facing: it names the alert files by path, which an evidence item
    never may (rule L4). It is the record a later validator re-checks a build
    against, and it is read by a human, so it is written indented and sorted.
    """
    return {
        "manifest_version": "1",
        "builder_version": BUILDER_VERSION,
        # Written as a literal, not read off the model: a serialised-format change
        # is a decision to record here by hand, not something to inherit silently.
        "bundle_version": "1",
        "budget": {"max_items": MAX_ITEMS, "max_chars": MAX_CHARS},
        "built_from": [_pinned(path) for path in
                       (*paths.ALERT_FILES, paths.MANIFEST_ENRICH)],
        "enrichers": [{"name": enricher.name, "version": enricher.version}
                      for enricher in enrichers],
        "outputs": {"bundles": {**_pinned(bundles_path), "records": len(report.records())},
                    "views": _pinned(views_path) if views_path.is_file() else None},
        "statistics": report.statistics(),
    }


def write_manifest(payload: dict, path: Path = paths.EVIDENCE_MANIFEST) -> int:
    path.parent.mkdir(parents=True, exist_ok=True)
    text = json.dumps(payload, indent=2, sort_keys=True) + "\n"
    path.write_bytes(text.encode("ascii"))
    return len(text.encode("ascii"))


# --------------------------------------------------------------------------- #
# CLI:  python -m enrich build
# --------------------------------------------------------------------------- #

def run(limit: int | None = None,
        allow_degraded: bool = False,
        verify_determinism: bool = False,
        ) -> int:
    try:
        alerts = load_alerts()
    except (FileNotFoundError, ValueError) as exc:
        print(f"FAIL  {exc}")
        return 1

    try:
        refs = Store()
    except Exception as exc:  # noqa: BLE001
        print(f"FAIL  reference data is not usable: {exc}")
        print("      run: python -m enrich refs")
        return 1

    missing = [namespace for enricher in all_enrichers() for namespace in enricher.requires
               if namespace not in refs.namespaces()]
    if missing:
        print(f"FAIL  reference namespace(s) {sorted(set(missing))} are not built")
        print("      run: python -m enrich refs")
        return 1

    preview = limit is not None
    chosen = alerts[:limit] if preview else alerts
    print(f"building {len(chosen)} of {len(alerts)} alert(s)"
          f"{' - preview only, nothing will be written' if preview else ''}")

    report = build_corpus(chosen, refs, verify_determinism=verify_determinism)

    if report.problems:
        print(f"\n{len(report.problems)} problem(s):")
        for problem in report.problems[:20]:
            print(f"  {problem}")
        if len(report.problems) > 20:
            print(f"  ... and {len(report.problems) - 20} more")
        if not allow_degraded:
            print("\nRESULT: build failed; nothing written. "
                  "Re-run with --allow-degraded to inspect the partial output.")
            return 1

    stats = report.statistics()
    items = stats["items"]
    chars = stats["rendered_chars"]
    print(f"\nbundles        {stats['bundles']}")
    print(f"evidence items {items['total']} "
          f"(min {items['min']}, median {items['median']}, mean {items['mean']}, "
          f"max {items['max']} of {MAX_ITEMS})")
    print(f"rendered chars (median {chars['median']}, max {chars['max']} of {MAX_CHARS})")
    for kind, count in items["by_kind"].items():
        print(f"  {kind:<18} {count}")
    withheld = stats["withheld"]
    if withheld["items"]:
        print(f"withheld       {withheld['items']} item(s) from {withheld['bundles']} bundle(s): "
              + ", ".join(f"{count} {kind}" for kind, count in withheld["by_kind"].items()))
    else:
        print("withheld       nothing: every bundle fits the budget")

    if preview:
        print("\nRESULT: preview only, nothing written")
        return 0

    from enrich import views

    written = write_bundles(report.records())
    rendered = views.write_views(report.records())
    payload = manifest(report, all_enrichers())
    write_manifest(payload)
    print(f"\nwrote {paths.relative(paths.BUNDLES)} ({written} bytes, "
          f"sha256 {payload['outputs']['bundles']['sha256'][:12]})")
    print(f"wrote {paths.relative(paths.EVIDENCE_VIEWS)} ({rendered} bytes, "
          f"sha256 {payload['outputs']['views']['sha256'][:12]})")
    print(f"wrote {paths.relative(paths.EVIDENCE_MANIFEST)}")
    print("RESULT: ok")
    return 0
