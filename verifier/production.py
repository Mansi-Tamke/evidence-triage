"""The production pass:  python -m verifier run

Implements docs/verifier-spec.md rules T5 (the freeze), G3/G4 (no quarantine list, audited),
P1-P8 over the whole corpus, and X5 (predictions exported, not scored).

T5 - THE FREEZE IS MECHANICAL
-----------------------------
The pass refuses to start unless the specification version in code is the one declared frozen
(FROZEN_SPEC_VERSION) and the tables hash to the digest pinned for it. The freeze is declared
before this pass reads any record outside the quarantine, so nothing about the corpus can have
shaped a table.

COMPLETENESS - F2 CARRIED OVER
------------------------------
Every alert in the pinned bundles must have a `bare` and an `evidence` record at run index 0 -
a verdict or a failure, either is fine. A pass over a half-finished batch is refused rather
than written, because a decision file missing alerts would be scored as if they were errors.

`verified` and `full` records are used when the batch wrote them. Where it did not, their
decisions are derived from the alert's `evidence` record and marked as such (rule P8), which
is legitimate only because rule 7.2 of the triage spec makes the verdicts identical - and the
gate re-checks the cache keys.

AUDITED
-------
The whole pass runs under Module 4's audit hook watching PRODUCTION_FORBIDDEN: everything
Module 3 forbids, the split, and the quarantine list. A forbidden open fails the pass after the
fact and names the caller; nothing is written in that case.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path

from enrich.canon import canonical_json
from llm.models import Configuration, RunRecord

from verifier import paths, policy, tables

# Rule T5. Declared frozen by specification revision 1.6, before any record outside the
# quarantine was read, and carried forward unchanged by 1.7 (a P8 wording clarification; the
# tables digest is the same). Changing this, or the tables, invalidates every production decision.
FROZEN_SPEC_VERSION: str | None = "1.7"

CONFIGURATIONS: tuple[str, ...] = tuple(c.value for c in Configuration)


class ProductionError(RuntimeError):
    """The pass must not run, or must not be written. The message says why."""


def check_frozen() -> None:
    if FROZEN_SPEC_VERSION is None:
        raise ProductionError("T5: the tables are not frozen; the production pass may not read "
                              "any record outside the quarantine until a specification revision "
                              "declares the freeze")
    if tables.TABLES_VERSION != FROZEN_SPEC_VERSION:
        raise ProductionError(f"T5: code is at spec {tables.TABLES_VERSION}, frozen at "
                              f"{FROZEN_SPEC_VERSION}")
    if tables.tables_sha256() != tables.PINNED_TABLES_SHA256.get(FROZEN_SPEC_VERSION):
        raise ProductionError("T5: the tables do not hash to the digest pinned at the freeze")


def all_bundle_ids() -> list[str]:
    ids = []
    with paths.BUNDLES.open("r", encoding="ascii") as handle:
        for line in handle:
            ids.append(json.loads(line)["alert_id"])
    return ids


def load_records(run_dir: Path) -> dict[tuple[str, str], RunRecord]:
    """(alert_id, configuration) -> the run-index-0 record. A duplicate is an error."""
    records: dict[tuple[str, str], RunRecord] = {}
    with (run_dir / "records.jsonl").open("r", encoding="utf-8", newline="") as handle:
        for line in handle:
            if not line.endswith("\n"):
                raise ProductionError("records.jsonl ends in a half-written line; the batch is "
                                      "still running")
            record = RunRecord.model_validate_json(line)
            if record.run_index != 0:
                continue
            key = (record.alert_id, record.configuration.value)
            if key in records:
                raise ProductionError(f"{key} is recorded twice")
            records[key] = record
    return records


def complete_alerts(records: dict[tuple[str, str], RunRecord]) -> list[str]:
    """Study 2: the alerts its batch has reached, each required to have BOTH arms.

    Study 1 ran every bundle, so F2 could demand all 158. Study 2 runs a declared selection
    (the quarantine, the 10-alert dev rehearsal, the test split - study 2 spec R1-R2), and
    Module 4 may not open the split or the quarantine to learn which (G2, G3). So F2 is applied
    per alert instead: an alert with one arm and not the other means the batch is still running,
    and nothing is written. Whether the test split is complete is Module 5's question, because
    Module 5 is allowed to know what the test split is.
    """
    alerts = {alert_id for alert_id, _ in records}
    half = sorted(a for a in alerts
                  if (a, "bare") not in records or (a, "evidence") not in records)
    if half:
        raise ProductionError(f"F2: {len(half)} alert(s) have one arm but not the other, first "
                              f"{half[0]}; the batch is still running")
    return sorted(alerts)


@dataclass(frozen=True)
class Produced:
    decisions_path: Path
    decisions: list[dict]
    predictions: dict[str, Path]


def build(run_dir: Path, ids: list[str] | None = None) -> list[dict]:
    from enrich.refs import Store

    from verifier.claims import BundleIndex
    from verifier.dev import bundles_for
    from verifier.records import decision_records

    ids = ids if ids is not None else all_bundle_ids()
    records = load_records(run_dir)
    missing = [(a, c) for a in ids for c in ("bare", "evidence") if (a, c) not in records]
    if missing:
        raise ProductionError(f"F2: {len(missing)} required record(s) missing, first {missing[0]}; "
                              "the batch is not complete")

    bundles = bundles_for(frozenset(ids))
    refs = Store()
    decisions: list[dict] = []
    for alert_id in sorted(ids):
        index = BundleIndex(bundles[alert_id], refs)
        decisions.extend(decision_records(records[(alert_id, "bare")], index))
        derived = [c for c in ("verified", "full") if (alert_id, c) not in records]
        decisions.extend(decision_records(records[(alert_id, "evidence")], index,
                                          ("evidence", *derived)))
        for c in ("verified", "full"):
            if (alert_id, c) in records:
                decisions.extend(decision_records(records[(alert_id, c)], index))
    order = {c: i for i, c in enumerate(CONFIGURATIONS)}
    decisions.sort(key=lambda d: (d["alert_id"], order[d["configuration"]]))
    return decisions


class _Check:
    """A claim check rebuilt from its record, for the T6 variant."""

    def __init__(self, claim: dict):
        self.supports = claim["supports"]
        self.reasons = tuple(claim["reasons"])

    def passes(self, rules):
        return not any(r in rules for r in self.reasons)


def predictions(decisions: list[dict], variant: str = "strict") -> dict[str, list[dict]]:
    """Rule X5, in corpus/score.py's format. Failures are omitted, so the scorer counts them as
    errors (P1). The `lenient` variant is exported only for the configurations that verify."""
    out: dict[str, list[dict]] = {}
    for d in decisions:
        if d.get("final_decision") is None:
            continue
        config = d["configuration"]
        decision = d["final_decision"]
        if variant != "strict":
            if not d["verifier_applied"]:
                continue
            decision = policy.decide(config, d["model_decision"],
                                     [_Check(c) for c in d["claims"]], variant).final_decision
            config = f"{config}-{variant}"
        out.setdefault(config, []).append({"alert_id": d["alert_id"], "decision": decision,
                                           "confidence": d["confidence"], "config": config})
    return out


def run(run_dir: Path | None = None, study: str = "1") -> Produced:
    from verifier.check import frozen_runs
    from verifier.validate import VerifierAudit

    audit = VerifierAudit()
    audit.arm()                                         # G4: before anything is read
    try:
        check_frozen()
        if study not in paths.STUDY_PROMPT_VERSIONS:
            raise ProductionError(f"unknown study {study!r}; "
                                  f"known: {', '.join(paths.STUDY_PROMPT_VERSIONS)}")
        version = paths.STUDY_PROMPT_VERSIONS[study]
        if run_dir is None:
            runs = frozen_runs(version)
            if len(runs) != 1:
                raise ProductionError(f"expected one run under prompt {version}, "
                                      f"found {len(runs)}")
            run_dir = paths.RUNS / runs[0][0]
        ids = None if study == "1" else complete_alerts(load_records(run_dir))
        decisions = build(run_dir, ids)
        exported = {**predictions(decisions), **predictions(decisions, "lenient")}
    finally:
        audit.armed = False
    if audit.touched:
        names = ", ".join(f"{paths.relative(Path(p))} by {c}" for p, c in audit.touched[:3])
        raise ProductionError(f"G4: forbidden input(s) opened during the pass: {names}; "
                              "nothing was written")

    out_dir = paths.DECISIONS / run_dir.name
    out_dir.mkdir(parents=True, exist_ok=True)
    target = out_dir / "decisions.jsonl"
    target.write_bytes("".join(canonical_json(d) + "\n" for d in decisions).encode("ascii"))
    written: dict[str, Path] = {}
    for config, rows in sorted(exported.items()):
        path = out_dir / f"predictions-{config}.jsonl"
        path.write_bytes("".join(canonical_json(r) + "\n" for r in rows).encode("ascii"))
        written[config] = path
    return Produced(target, decisions, written)


def main(echo=print, study: str = "1") -> int:
    from collections import Counter
    try:
        produced = run(study=study)
    except ProductionError as exc:
        echo(f"ERROR: {exc}")
        return 1
    echo(f"production pass, study {study} (prompt {paths.STUDY_PROMPT_VERSIONS[study]}), under "
         f"frozen spec {FROZEN_SPEC_VERSION}, audit clean")
    echo(f"  wrote {paths.relative(produced.decisions_path)}  {len(produced.decisions)} records")
    for config in CONFIGURATIONS:
        rows = [d for d in produced.decisions if d["configuration"] == config]
        finals = Counter(d.get("final_decision") or f"failure:{d['failure']['kind']}" for d in rows)
        echo(f"  {config:9s} {dict(sorted(finals.items()))}")
    for config, path in produced.predictions.items():
        echo(f"  predictions {config:17s} {paths.relative(path)}")
    return 0
