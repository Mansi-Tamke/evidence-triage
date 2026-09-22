"""The gate: everything Module 2 claims, re-checked against what is on disk.

`python -m enrich build` is a producer and trusts itself. This is the consumer,
and it trusts nothing. It reads `data/evidence/bundles.jsonl` as a stranger would
- as bytes that claim things - and tries to reproduce every claim from the pinned
inputs. Section 9 of docs/evidence-spec.md lists what it has to establish; each
one is a check below, named after the promise it keeps.

THE CHECK THAT MATTERS MOST is the first: a second Python process, with hash
randomisation deliberately set to a different seed, rebuilds all 158 bundles from
the alert files and the reference data, and every hash it computes must equal the
hash recorded on disk. Not a sample. Not a re-serialisation of what is already in
memory - a rebuild, in a process that has never seen the file it is checking.
Anything less would be the builder agreeing with itself.

THE CHECK THAT WILL MATTER MOST LATER is the second: every one of the 8,130
assertions is re-evaluated, with the same evaluator Module 4's verifier will use,
against the SafeAlert as stored and the reference files as pinned. Spec rule A3
says an assertion is true when the bundle is built; this is where "and still true
now" is established. A citation to an item whose assertion has quietly stopped
holding would verify against nothing.

WHAT THIS DOES NOT CHECK, and cannot: whether a statement is a fair reading of
its assertions (rule A5). That is a judgement, it was made when each enricher was
written, and it is audited by reading `docs/evidence-spec.md` against the code -
not by running anything. Saying so here is better than implying the gate covers
it.
"""

from __future__ import annotations

import json
import subprocess
import sys
import time
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path

from enrich import canon, leakage, paths, views
from enrich.assemble import (
    MAX_CHARS,
    MAX_ITEMS,
    read_bundles,
    rendered_evidence,
)
from enrich.evaluate import evaluate
from enrich.models import EvidenceCandidate, BundleRecord

# The longest statement any candidate may carry (enrich/models.py). Used to
# decide whether a bundle that dropped something was genuinely out of room.
MAX_STATEMENT = next(constraint.max_length
                     for constraint in EvidenceCandidate.model_fields["statement"].metadata
                     if hasattr(constraint, "max_length"))

MANIFESTS: tuple[Path, ...] = (
    paths.MANIFEST_RAW, paths.MANIFEST_RULES, paths.MANIFEST_ATTACK, paths.MANIFEST_ENRICH,
)


@dataclass(frozen=True)
class Check:
    name: str
    ok: bool
    detail: str
    seconds: float = 0.0


def _timed(name: str, function) -> Check:
    started = time.time()
    ok, detail = function()
    return Check(name, ok, detail, round(time.time() - started, 2))


# --------------------------------------------------------------------------- #
# 1. The bundles rebuild, byte for byte, in a process that has not seen them
# --------------------------------------------------------------------------- #

_REBUILD = """
import sys
sys.path.insert(0, {root!r})
from enrich.assemble import build_corpus, load_alerts
from enrich.refs import Store
for result in build_corpus(load_alerts(), Store()).results:
    record = result.record
    print(result.alert_id, record.bundle_hash if record else "BUILD-FAILED")
"""


def rebuild_matches(records: Sequence[BundleRecord], seed: str = "31337") -> tuple[bool, str]:
    process = subprocess.run(
        [sys.executable, "-c", _REBUILD.format(root=str(paths.PROJECT_ROOT))],
        capture_output=True, text=True, cwd=str(paths.PROJECT_ROOT),
        # The parent environment is kept and only the seed overridden: a stripped
        # environment loses SYSTEMROOT on Windows and the interpreter will not start.
        env={**__import__("os").environ, "PYTHONHASHSEED": seed},
    )
    if process.returncode != 0:
        return False, f"the rebuild process failed: {process.stderr.strip()[-400:]}"

    rebuilt = dict(line.split() for line in process.stdout.splitlines() if line.strip())
    recorded = {record.alert_id: record.bundle_hash for record in records}

    missing = sorted(set(recorded) - set(rebuilt))
    extra = sorted(set(rebuilt) - set(recorded))
    differing = sorted(alert_id for alert_id in set(recorded) & set(rebuilt)
                       if recorded[alert_id] != rebuilt[alert_id])
    if missing or extra or differing:
        return False, (f"{len(differing)} hash(es) differ {differing[:3]}; "
                       f"{len(missing)} missing, {len(extra)} unexpected")
    return True, (f"{len(rebuilt)} bundle(s) rebuilt in a fresh process "
                  f"(PYTHONHASHSEED={seed}); every hash matches")


def hashes_recompute(records: Sequence[BundleRecord]) -> tuple[bool, str]:
    """Cheaper sibling of the above: the hash on each line covers that line's bundle."""
    wrong = [record.alert_id for record in records
             if canon.bundle_hash(record.bundle) != record.bundle_hash]
    return not wrong, (f"{len(records)} recorded hash(es) recomputed; "
                       f"mismatches: {wrong[:3] or 'none'}")


# --------------------------------------------------------------------------- #
# 2. Every assertion still holds
# --------------------------------------------------------------------------- #

def assertions_hold(records: Sequence[BundleRecord], refs) -> tuple[bool, str]:
    total = 0
    failures: list[str] = []
    for record in records:
        for item in record.bundle.items:
            for assertion in item.assertions:
                total += 1
                verdict = evaluate(assertion, record.bundle.alert, refs)
                if not verdict.ok:
                    failures.append(f"{record.alert_id}/{item.evidence_id}: "
                                    f"{assertion.subject} {assertion.operator.value} "
                                    f"-> {verdict.detail}")
    return not failures, (f"{total} assertion(s) re-evaluated against the stored alert and the "
                          f"pinned references; failures: {failures[:3] or 'none'}")


# --------------------------------------------------------------------------- #
# 3. Every cited input is pinned, and the file still hashes to what was pinned
# --------------------------------------------------------------------------- #

def _pinned_index() -> dict[str, str]:
    """Every repo-relative path any manifest pins, mapped to its recorded SHA-256."""
    index: dict[str, str] = {}

    def walk(value) -> None:
        if isinstance(value, dict):
            if isinstance(value.get("path"), str) and isinstance(value.get("sha256"), str):
                index[value["path"]] = value["sha256"]
            for child in value.values():
                walk(child)
        elif isinstance(value, list):
            for child in value:
                walk(child)

    for manifest in MANIFESTS:
        if manifest.is_file():
            walk(json.loads(manifest.read_text(encoding="utf-8")))
    return index


def inputs_are_pinned(records: Sequence[BundleRecord]) -> tuple[bool, str]:
    index = _pinned_index()
    cited = {name for record in records for item in record.bundle.items
             for name in item.source.inputs if name != "alert"}

    problems: list[str] = []
    for name in sorted(cited):
        if name not in index:
            problems.append(f"{name}: cited but pinned in no manifest")
            continue
        path = paths.PROJECT_ROOT / name
        if not path.is_file():
            problems.append(f"{name}: pinned but not on disk")
            continue
        actual = canon.sha256_hex(path.read_bytes())
        if actual != index[name]:
            problems.append(f"{name}: on disk {actual[:12]}, manifest {index[name][:12]}")
    return not problems, (f"{len(cited)} distinct input(s) cited, {len(index)} pinned across "
                          f"{len(MANIFESTS)} manifest(s); problems: {problems[:3] or 'none'}")


# --------------------------------------------------------------------------- #
# 6. The budget rules hold, and every drop is disclosed
# --------------------------------------------------------------------------- #

def budget_holds(records: Sequence[BundleRecord]) -> tuple[bool, str]:
    problems: list[str] = []
    trimmed = 0
    for record in records:
        bundle = record.bundle
        rendered = rendered_evidence(bundle.items, bundle.withheld)
        if len(bundle.items) > MAX_ITEMS:
            problems.append(f"{record.alert_id}: {len(bundle.items)} items over {MAX_ITEMS}")
        if len(rendered) > MAX_CHARS:
            problems.append(f"{record.alert_id}: {len(rendered)} chars over {MAX_CHARS}")
        if bundle.withheld is None:
            continue
        trimmed += 1
        # B3 drops only while the bundle does not fit, so a bundle that dropped
        # anything must be pressed against one of its two ceilings. If it were
        # not, one more item could have been kept and was not.
        tight = (len(bundle.items) == MAX_ITEMS
                 or len(rendered) + MAX_STATEMENT > MAX_CHARS)
        if not tight:
            problems.append(f"{record.alert_id}: withheld {bundle.withheld.count} item(s) but "
                            f"sits at {len(bundle.items)} items / {len(rendered)} chars, "
                            "which is not at either ceiling")
        # B4: the drop has to reach the model, not just the JSON.
        if bundle.withheld.sentence() not in views.evidence(bundle):
            problems.append(f"{record.alert_id}: the drop is not disclosed in the view")
    return not problems, (f"{len(records)} bundle(s) within {MAX_ITEMS} items / {MAX_CHARS} "
                          f"chars; {trimmed} disclosed a drop; problems: {problems[:3] or 'none'}")


# --------------------------------------------------------------------------- #
# 7 and 8. The other two files agree with the bundles
# --------------------------------------------------------------------------- #

def views_match(records: Sequence[BundleRecord]) -> tuple[bool, str]:
    if not paths.EVIDENCE_VIEWS.is_file():
        return False, f"{paths.relative(paths.EVIDENCE_VIEWS)} is missing"
    written = views.read_views()
    problems: list[str] = []
    for record in records:
        entry = written.get(record.alert_id)
        if entry is None:
            problems.append(f"{record.alert_id}: no view recorded")
            continue
        for name in views.ViewName:
            fresh = views.view(name, record.bundle)
            if entry["sha256"][name.value] != views.digest(fresh):
                problems.append(f"{record.alert_id}/{name.value}: recorded view differs from "
                                "the one this bundle renders")
            elif entry["text"][name.value] != fresh:
                problems.append(f"{record.alert_id}/{name.value}: recorded text differs")
    extra = sorted(set(written) - {record.alert_id for record in records})
    if extra:
        problems.append(f"{len(extra)} view(s) with no bundle: {extra[:3]}")
    return not problems, (f"{len(written)} alert(s) in {paths.relative(paths.EVIDENCE_VIEWS)}, "
                          f"both views re-rendered; problems: {problems[:3] or 'none'}")


def manifest_matches(records: Sequence[BundleRecord]) -> tuple[bool, str]:
    if not paths.EVIDENCE_MANIFEST.is_file():
        return False, f"{paths.relative(paths.EVIDENCE_MANIFEST)} is missing"
    manifest = json.loads(paths.EVIDENCE_MANIFEST.read_text(encoding="utf-8"))
    problems: list[str] = []

    for name, path in (("bundles", paths.BUNDLES), ("views", paths.EVIDENCE_VIEWS)):
        entry = manifest.get("outputs", {}).get(name)
        if entry is None:
            problems.append(f"the manifest records no {name} output")
            continue
        actual = canon.sha256_hex(path.read_bytes())
        if actual != entry["sha256"]:
            problems.append(f"{name}: on disk {actual[:12]}, manifest {entry['sha256'][:12]}")

    for entry in manifest.get("built_from", []):
        path = paths.PROJECT_ROOT / entry["path"]
        if not path.is_file():
            problems.append(f"{entry['path']}: named as an input but not on disk")
            continue
        actual = canon.sha256_hex(path.read_bytes())
        if actual != entry["sha256"]:
            problems.append(f"{entry['path']}: changed since the build "
                            f"(on disk {actual[:12]}, manifest {entry['sha256'][:12]})")

    recorded = manifest.get("outputs", {}).get("bundles", {}).get("records")
    if recorded != len(records):
        problems.append(f"the manifest records {recorded} bundle(s), the file has {len(records)}")

    return not problems, (f"{len(manifest.get('built_from', []))} input(s) and 2 output(s) "
                          f"re-hashed; problems: {problems[:3] or 'none'}")


def bundles_are_well_formed(records: Sequence[BundleRecord]) -> tuple[bool, str]:
    """What pydantic already enforced on read, restated so a pass says it was checked."""
    problems: list[str] = []
    ids = [record.alert_id for record in records]
    if len(set(ids)) != len(ids):
        problems.append("two records share an alert_id")
    if ids != sorted(ids):
        problems.append("records are not in alert_id order")
    for record in records:
        numbers = [item.evidence_id for item in record.bundle.items]
        if numbers != [f"E{n}" for n in range(1, len(numbers) + 1)]:
            problems.append(f"{record.alert_id}: evidence ids are not E1..En")
        statements = [item.statement.casefold() for item in record.bundle.items]
        if len(set(statements)) != len(statements):
            problems.append(f"{record.alert_id}: two ids share a statement")
    return not problems, (f"{len(records)} bundle(s), "
                          f"{sum(len(r.bundle.items) for r in records)} item(s); "
                          f"problems: {problems[:3] or 'none'}")


# --------------------------------------------------------------------------- #
# The gate
# --------------------------------------------------------------------------- #

def validate(records: Sequence[BundleRecord], quick: bool = False) -> list[Check]:
    from enrich.refs import Store

    refs = Store()
    checks = [
        _timed("bundles.jsonl is well formed", lambda: bundles_are_well_formed(records)),
        _timed("every recorded hash recomputes", lambda: hashes_recompute(records)),
    ]
    if not quick:
        checks.append(_timed("every bundle rebuilds to the same hash in a fresh process",
                             lambda: rebuild_matches(records)))
    checks += [
        _timed("every assertion still holds", lambda: assertions_hold(records, refs)),
        _timed("every cited input is pinned and unchanged", lambda: inputs_are_pinned(records)),
        _timed("the budget holds and every drop is disclosed", lambda: budget_holds(records)),
        _timed("the recorded views are the ones these bundles render",
               lambda: views_match(records)),
        _timed("the manifest matches its inputs and its outputs",
               lambda: manifest_matches(records)),
    ]

    # The leakage rules are audited in full by step 2.13; re-run rather than
    # restate them, so there is one definition of each and no chance of drift.
    findings = leakage.source_checks() + leakage.bundle_checks(records)
    if not quick:
        findings += leakage.runtime_checks()
    checks += [Check(f"leakage: {finding.check}", finding.ok, finding.detail)
               for finding in findings]
    return checks


def run(quick: bool = False) -> int:
    try:
        records = read_bundles()
    except FileNotFoundError as exc:
        print(f"FAIL  {exc}")
        return 1

    if quick:
        print("running in --quick mode: the fresh-process rebuild and the runtime "
              "file audit are skipped\n")

    checks = validate(records, quick=quick)
    for check in checks:
        stamp = f"{check.seconds:5.2f}s" if check.seconds else "      "
        print(f"{'ok  ' if check.ok else 'FAIL'} {stamp}  {check.name}")
        print(f"                {check.detail}")

    failed = [check for check in checks if not check.ok]
    print()
    if failed:
        print(f"RESULT: {len(failed)} of {len(checks)} check(s) failed; "
              "these bundles are not trustworthy until they pass")
        return 1
    print(f"RESULT: all {len(checks)} checks passed on {len(records)} bundle(s)")
    return 0
