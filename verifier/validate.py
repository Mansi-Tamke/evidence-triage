"""The Module 4 gate: read the decision records as a stranger would and re-derive them.

    python -m verifier validate

Implements docs/verifier-spec.md section 10. `dev run` (and later `run`) are producers and trust
themselves; this trusts nothing. Every decision record is rebuilt from the run record, the
pinned bundle and the pinned tables, and compared byte for byte; then each property the
specification promises is checked on its own, so a failure names the rule it breaks.

    1   every decision traces to its run record (identity hash, cache key, response hash)
    2,3 every claim check and final decision re-derives            (rebuilt, compared)
    4   monotone - final_decision is the model's decision or abstain       (P5)
    5   blind to confidence, abstain reason and notes, by replacement     (P6, P7)
    6   failures pass through and are never decisions; counts balance     (P1, X2)
    7   the evidence-view configurations agree per alert                   (P8)
    8   the tables hash to the digest pinned for the recorded version      (X3, T5)
    9   no forbidden input opened (audit hook), no forbidden key or name   (G4, X1)
    10  byte-identical on a second build                                   (X4)

THE AUDIT HOOK
--------------
Module 3's OpenAudit, armed with Module 4's production list: everything Module 3 forbids, the
split, AND the quarantine list. Validation needs none of them - it takes the alerts to check
from the decision file itself - so a clean audit here is evidence that re-deriving every
decision never needed any of them either.
"""

from __future__ import annotations

import json
import sys
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from pathlib import Path

from llm.validate import OpenAudit

from verifier import paths

EXIT_OK, EXIT_FAILED, EXIT_NOTHING = 0, 1, 2


class VerifierAudit(OpenAudit):
    """OpenAudit watching Module 4's production list rather than Module 3's."""

    def arm(self) -> None:
        self._forbidden = tuple(str(p.resolve()) for p in paths.PRODUCTION_FORBIDDEN)
        self.armed = True
        sys.addaudithook(self._hook)


@dataclass
class Findings:
    name: str
    checked: int = 0
    problems: list[str] = field(default_factory=list)

    def fail(self, message: str) -> None:
        self.problems.append(message)


def decision_files() -> list[Path]:
    """Every decision file there is: the development run, and any production runs."""
    files = []
    dev_file = paths.VERIFIER_DATA / "dev-decisions.jsonl"
    if dev_file.is_file():
        files.append(dev_file)
    if paths.DECISIONS.is_dir():
        files.extend(sorted(paths.DECISIONS.glob("*/decisions.jsonl")))
    return files


def _keys(node, found: set[str]) -> None:
    if isinstance(node, dict):
        for key, value in node.items():
            found.add(key)
            _keys(value, found)
    elif isinstance(node, list):
        for value in node:
            _keys(value, found)


def _run_records(run_dir: Path, wanted: set[tuple[str, str, int]]):
    """The run records a decision file names, found by (alert, configuration, run index).
    Every other line is dropped on its identity alone."""
    from llm.models import RunRecord
    found = {}
    with (run_dir / "records.jsonl").open("r", encoding="utf-8", newline="") as handle:
        for line in handle:
            if not line.endswith("\n"):
                continue
            raw = json.loads(line)
            key = (raw.get("alert_id"), raw.get("configuration"), raw.get("run_index"))
            if key in wanted:
                found[key] = RunRecord.model_validate(raw)
    return found


def validate_file(path: Path) -> list[Findings]:
    from enrich.canon import canonical_json
    from enrich.refs import Store

    from verifier import tables
    from verifier.check import frozen_runs
    from verifier.claims import BundleIndex
    from verifier.dev import bundles_for
    from verifier.records import decision_records

    lines = path.read_bytes().decode("ascii").splitlines()
    decisions = [json.loads(line) for line in lines]
    f = {n: Findings(n) for n in ("1 traces to run record", "2-3 re-derives", "4 monotone",
                                  "5 blind to confidence/reason/notes",
                                  "6 failures pass through", "7 configurations agree",
                                  "8 tables pinned", "9 no forbidden key or name",
                                  "10 byte-identical rebuild")}

    # 8 - versions
    current = tables.TABLES_VERSION
    for d in decisions:
        f["8 tables pinned"].checked += 1
        version = d.get("verifier_spec_version")
        if tables.PINNED_TABLES_SHA256.get(version) != d.get("tables_sha256"):
            f["8 tables pinned"].fail(f"{d['alert_id']}/{d['configuration']}: tables digest is "
                                      f"not the one pinned for spec {version}")
    if tables.tables_sha256() != tables.PINNED_TABLES_SHA256.get(current):
        f["8 tables pinned"].fail(f"the tables in code do not hash to the digest pinned for {current}")
    stale = {d.get("verifier_spec_version") for d in decisions} - {current}
    if stale:
        f["2-3 re-derives"].fail(f"written under spec {sorted(stale)}, code is {current}: "
                                 "re-run to regenerate before validating")

    # 9 - X1 as a key at any depth, and in the file name
    for d in decisions:
        f["9 no forbidden key or name"].checked += 1
        keys: set[str] = set()
        _keys(d, keys)
        leaked = keys & set(paths.FORBIDDEN_FIELD_NAMES)
        if leaked:
            f["9 no forbidden key or name"].fail(f"{d['alert_id']}: key(s) {sorted(leaked)}")
    for part in Path(paths.relative(path)).parts:
        for name in paths.FORBIDDEN_FIELD_NAMES:
            if name in part.lower():
                f["9 no forbidden key or name"].fail(f"file path contains {name!r}")

    # 4, 6 - per record properties
    for d in decisions:
        f["4 monotone"].checked += 1
        f["6 failures pass through"].checked += 1
        has_failure, has_final = d.get("failure") is not None, d.get("final_decision") is not None
        if has_failure == has_final:
            f["6 failures pass through"].fail(f"{d['alert_id']}/{d['configuration']}: X2 broken")
        if has_final and d["final_decision"] not in (d["model_decision"], "abstain"):
            f["4 monotone"].fail(f"{d['alert_id']}/{d['configuration']}: "
                                 f"{d['model_decision']} became {d['final_decision']}")

    # 7 - evidence-view configurations agree per alert
    groups: dict[tuple[str, int], list[dict]] = defaultdict(list)
    for d in decisions:
        if d["configuration"] in ("evidence", "verified", "full"):
            groups[(d["alert_id"], d["run_index"])].append(d)
    for (alert_id, _), group in groups.items():
        f["7 configurations agree"].checked += 1
        if len({d["cache_key"] for d in group}) != 1:
            f["7 configurations agree"].fail(f"{alert_id}: cache keys differ across configurations")
        checked = [json.dumps(d["claims"], sort_keys=True) for d in group if d.get("verifier_applied")]
        if len(set(checked)) > 1:
            f["7 configurations agree"].fail(f"{alert_id}: claim checks differ between verified and full")

    # 1, 2-3, 5, 10 - rebuild from the run records. A production file is filed under its own
    # run id (data/decisions/<run_id>/), so when that run exists it names the run to rebuild
    # from, and the run must be one of the studies' frozen prompts. Otherwise - the development
    # file, or a file whose run is not in data/runs - it is rebuilt from Study 1's frozen run, as
    # before Study 2 existed.
    named = paths.RUNS / path.parent.name
    if path.parent.parent == paths.DECISIONS and (named / "manifest.json").is_file():
        run_dir = named
        manifest_path = run_dir / "manifest.json"
        version = (json.loads(manifest_path.read_text(encoding="utf-8")).get("prompt")
                   or {}).get("version")
        if version not in paths.PRODUCTION_PROMPT_VERSIONS:
            f["1 traces to run record"].fail(f"run {path.parent.name} is under prompt {version}, "
                                             f"not a study prompt {paths.PRODUCTION_PROMPT_VERSIONS}")
            return list(f.values())
    else:
        runs = frozen_runs()
        if len(runs) != 1:
            f["1 traces to run record"].fail(f"expected one frozen run, found {len(runs)}")
            return list(f.values())
        run_dir = paths.RUNS / runs[0][0]
    source = {}
    for d in decisions:
        own = d["derived_from_configuration"] or d["configuration"]
        source[(d["alert_id"], own, d["run_index"])] = None
    records = _run_records(run_dir, set(source))
    alert_ids = frozenset(a for a, _, _ in source)
    bundles = bundles_for(alert_ids)
    refs = Store()

    configurations_for: dict[tuple[str, str, int], list[str]] = defaultdict(list)
    for d in decisions:
        own = d["derived_from_configuration"] or d["configuration"]
        configurations_for[(d["alert_id"], own, d["run_index"])].append(d["configuration"])

    rebuilt: list[dict] = []
    blind: list[dict] = []
    for key, configurations in configurations_for.items():
        record = records.get(key)
        f["1 traces to run record"].checked += 1
        if record is None:
            f["1 traces to run record"].fail(f"{key}: no such run record")
            continue
        index = BundleIndex(bundles[record.alert_id], refs)
        rebuilt.extend(decision_records(record, index, configurations))
        if record.verdict is not None:
            # Every field P6 and P7 say must not matter, replaced with a different valid value.
            from llm.models import AbstainReason
            reason = record.verdict.abstain_reason
            swapped = None if reason is None else (
                AbstainReason.CONFLICTING_EVIDENCE if reason is AbstainReason.INSUFFICIENT_EVIDENCE
                else AbstainReason.INSUFFICIENT_EVIDENCE)
            other = record.model_copy(update={"verdict": record.verdict.model_copy(update={
                "confidence": 0.0 if record.verdict.confidence else 1.0,
                "notes": "REPLACED", "abstain_reason": swapped})})
            blind.extend(decision_records(other, index, configurations))

    by_key = {(d["alert_id"], d["configuration"], d["run_index"]): d for d in decisions}
    for d in rebuilt:
        stored = by_key.get((d["alert_id"], d["configuration"], d["run_index"]))
        f["2-3 re-derives"].checked += 1
        if stored is None:
            f["2-3 re-derives"].fail(f"{d['alert_id']}/{d['configuration']}: missing from the file")
            continue
        for field_name in ("run_record_identity_sha256", "cache_key", "response_sha256",
                           "bundle_hash"):
            if stored.get(field_name) != d.get(field_name):
                f["1 traces to run record"].fail(f"{d['alert_id']}/{d['configuration']}: "
                                                 f"{field_name} does not match the run record")
        if canonical_json(stored) != canonical_json(d):
            differing = sorted(k for k in set(d) | set(stored) if d.get(k) != stored.get(k))
            f["2-3 re-derives"].fail(f"{d['alert_id']}/{d['configuration']}: {differing[:4]}")

    for d, b in zip([d for d in rebuilt if d.get("final_decision")], blind):
        f["5 blind to confidence/reason/notes"].checked += 1
        if (d["final_decision"], d["policy_reason"], d["claims"]) != \
                (b["final_decision"], b["policy_reason"], b["claims"]):
            f["5 blind to confidence/reason/notes"].fail(f"{d['alert_id']}/{d['configuration']}")

    f["10 byte-identical rebuild"].checked = 1
    original = path.read_bytes()
    order = {(d["alert_id"], d["configuration"], d["run_index"]): i for i, d in enumerate(decisions)}
    rebuilt_sorted = sorted(rebuilt, key=lambda d: order.get(
        (d["alert_id"], d["configuration"], d["run_index"]), 1 << 30))
    if "".join(canonical_json(d) + "\n" for d in rebuilt_sorted).encode("ascii") != original:
        f["10 byte-identical rebuild"].fail("the rebuilt file differs from the file on disk")

    counts = Counter(d["configuration"] for d in decisions)
    f["6 failures pass through"].checked += 1
    if len(set(counts.values())) > 1:
        f["6 failures pass through"].fail(f"configurations have different record counts: {dict(counts)}")
    return list(f.values())


def run(echo=print) -> int:
    audit = VerifierAudit()
    audit.arm()                                     # before anything at all is read
    files = decision_files()
    if not files:
        echo("nothing to validate: no decision file found")
        return EXIT_NOTHING
    failed = 0
    for path in files:
        echo(f"validating {paths.relative(path)}")
        for finding in validate_file(path):
            ok = not finding.problems
            failed += not ok
            detail = f"{finding.checked} checked" if ok else "; ".join(finding.problems[:3])
            echo(f"  [{' OK ' if ok else 'FAIL'}] {finding.name:36s} {detail}")
    audit_ok = not audit.touched
    for touched, caller in audit.touched:
        echo(f"  [!] forbidden open: {paths.relative(Path(touched))} by {caller}")
    echo(f"  [{' OK ' if audit_ok else 'FAIL'}] {'9 audit hook':36s} "
         f"{len(paths.PRODUCTION_FORBIDDEN)} forbidden path(s) watched, "
         f"{len(audit.touched)} opened")
    failed += not audit_ok
    echo("RESULT: all checks passed" if not failed else f"RESULT: {failed} check(s) failed")
    return EXIT_OK if not failed else EXIT_FAILED
