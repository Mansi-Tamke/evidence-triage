"""The conformance report: everything about a run that can be measured WITHOUT ground truth.

Run with:  python -m llm conformance [--run <run_id>]
Output:    data/runs/<run_id>/conformance.json, and a printed summary.

WHY THIS EXISTS AT ALL
----------------------
Step 3.11 iterates the prompt, and a loop needs a measuring instrument. The instrument must not
be correctness, for two reasons.

The first is discipline: prompt development happens on the quarantine set
(`docs/labelling-protocol.md` section 8a), those alerts are scored nowhere, and most of them have
no label to read even if one wanted to. The second is that correctness is the wrong question for
this module. Module 3's job is to produce a parseable, citation-bearing, reproducible record.
Whether the verdict is RIGHT is Module 5's question, asked once, at the end, on the test split.

So every figure here is computable from the run records and the evidence layer alone. No label
file is opened - `llm/paths.py` forbids them, and step 3.12's audit hook proves it on a real run.

WHAT IS AND IS NOT A CONFORMANCE QUESTION
-----------------------------------------
"Did the model abstain on the five thinnest bundles?" IS one. Those five alerts were identified
by `python -m enrich health` from evidence coverage, before any model existed, and the evidence
datasheet stated in advance that Module 3 should abstain on them. Checking whether it does reads
the health report, not the answer key.

"Was the abstention correct?" is NOT one, and this module does not ask it.

"Does every citation point at an item that exists?" IS one. "Does the cited item SUPPORT the
claim?" is Module 4's, and the difference between those two questions is the whole project.
"""

from __future__ import annotations

import json
import statistics
from collections import Counter
from dataclasses import dataclass
from pathlib import Path

from llm import paths
from llm.models import CITATIONS_REQUIRED, Configuration, FailureKind, RunRecord

EXIT_OK = 0
EXIT_CONFIG = 2

REPORT_NAME = "conformance.json"
REPORT_VERSION = "1"


def _spread(values: list[int | float]) -> dict:
    if not values:
        return {"n": 0}
    return {"n": len(values), "min": min(values), "median": statistics.median(values),
            "max": max(values), "total": sum(values)}


@dataclass(frozen=True)
class Context:
    """The Module 2 facts a conformance report is allowed to read."""

    evidence_ids: dict[str, frozenset[str]]
    thin_alerts: frozenset[str]

    @classmethod
    def load(cls) -> "Context":
        ids: dict[str, frozenset[str]] = {}
        for line in paths.BUNDLES.read_text(encoding="ascii").splitlines():
            if line.strip():
                record = json.loads(line)
                ids[record["alert_id"]] = frozenset(
                    item["evidence_id"] for item in record["bundle"]["items"])
        thin: frozenset[str] = frozenset()
        health = paths.EVIDENCE / "health-report.json"
        if health.is_file():
            payload = json.loads(health.read_text(encoding="utf-8"))
            thin = frozenset((payload.get("coverage", {}).get("thin", {}) or {}).get("alerts") or [])
        return cls(evidence_ids=ids, thin_alerts=thin)


# --------------------------------------------------------------------------- #
# The report
# --------------------------------------------------------------------------- #

def report(records: list[RunRecord], context: Context) -> dict:
    parsed = [r for r in records if r.parse_ok]
    failed = [r for r in records if not r.parse_ok]
    # First attempts only. See the note on "cost" below for why a retry's timing cannot be pooled
    # with a cold call's.
    # First attempts that actually called a model. A retry can reuse the runtime's warm prefix
    # cache, and a record served from the response cache ran no model at all and reports zeros;
    # pooling either into the cost figures makes every projection built on them too cheap.
    cold = [r for r in records if r.attempt == 0 and not r.from_cache]

    kinds = Counter(r.failure.kind.value for r in failed)
    # Every declared kind appears, at zero if it never happened. A taxonomy that only lists what
    # occurred cannot show that something stopped occurring, which is exactly what an iteration
    # loop needs to see.
    by_kind = {kind.value: kinds.get(kind.value, 0) for kind in FailureKind}

    claims_per_verdict = [len(r.verdict.claims) for r in parsed]

    # SPLIT BY WHETHER CITING WAS EVEN POSSIBLE.
    #
    # Aggregating citation figures across configurations makes them meaningless, and the first
    # real report showed exactly how: `bare` verdicts cite nothing by design (section 7.3 - that
    # view has no ids), so a median over every record came out at 0.0 and nine perfectly correct
    # uncited claims were flagged with a warning marker. A number that mixes a case where citing
    # is required with one where it is impossible measures neither.
    citing = [r for r in parsed if r.configuration in CITATIONS_REQUIRED]
    non_citing = [r for r in parsed if r.configuration not in CITATIONS_REQUIRED]
    cites_per_claim = [len(claim.cites) for r in citing for claim in r.verdict.claims]
    uncited = [(r.alert_id, r.configuration.value, claim.claim_id)
               for r in citing for claim in r.verdict.claims if not claim.cites]
    uncited_in_bare = sum(1 for r in non_citing for claim in r.verdict.claims if not claim.cites)
    cited_in_bare = sum(1 for r in non_citing for claim in r.verdict.claims if claim.cites)

    # What share of the evidence a verdict actually used. Not a quality measure - a bundle's
    # items are not all relevant to every alert - but a prompt change that halves it has changed
    # how the model reads a bundle, and that is worth seeing.
    coverage = []
    for record in citing:
        available = context.evidence_ids.get(record.alert_id)
        if available:
            coverage.append(round(len(record.verdict.cited_ids & available) / len(available), 3))

    invented = sorted({
        f"{r.alert_id}:{identifier}" for r in parsed
        for identifier in r.verdict.cited_ids - context.evidence_ids.get(r.alert_id, frozenset())})

    # Rule D6: two runs of the same (alert, configuration) must agree byte for byte at
    # temperature zero. Disagreement is a measurement of the runtime, not a defect to hide.
    repeats: dict[tuple[str, str], set[str]] = {}
    for record in records:
        if record.response_sha256:
            repeats.setdefault((record.alert_id, record.configuration.value),
                               set()).add(record.response_sha256)
        # note: keyed without run_index on purpose - that is what makes repeats visible
    compared = {key: hashes for key, hashes in repeats.items() if len(hashes) > 0}
    disagreed = sorted(f"{alert}/{config}" for (alert, config), hashes in compared.items()
                       if len(hashes) > 1)
    repeated = [key for key, hashes in compared.items()
                if sum(1 for r in records if (r.alert_id, r.configuration.value) == key) > 1]

    thin_seen = sorted(context.thin_alerts & {r.alert_id for r in records})
    thin_decisions = Counter()
    for record in parsed:
        if record.alert_id in context.thin_alerts:
            thin_decisions[record.verdict.model_decision.value] += 1
    thin_failed = [r.alert_id for r in failed if r.alert_id in context.thin_alerts]

    return {
        "report_version": REPORT_VERSION,
        "note": "computed from run records and Module 2 outputs only; no label file is read",
        "counts": {
            "records": len(records),
            "alerts": len({r.alert_id for r in records}),
            "parsed": len(parsed),
            "failed": len(failed),
            "parse_rate": round(len(parsed) / len(records), 3) if records else None,
            "by_configuration": {
                configuration.value: {
                    "records": sum(1 for r in records if r.configuration is configuration),
                    "parsed": sum(1 for r in parsed if r.configuration is configuration),
                }
                for configuration in Configuration
                if any(r.configuration is configuration for r in records)},
        },
        "failures": {"by_kind": by_kind, "total": len(failed)},
        "decisions": {
            "model_decision": dict(sorted(Counter(
                r.verdict.model_decision.value for r in parsed).items())),
            "abstain_reason": dict(sorted(Counter(
                r.verdict.abstain_reason.value for r in parsed
                if r.verdict.abstain_reason).items())),
            "confidence": _spread([r.verdict.confidence for r in parsed]),
        },
        "claims": {
            "per_verdict": _spread(claims_per_verdict),
            "supports": dict(sorted(Counter(
                claim.supports.value for r in parsed for claim in r.verdict.claims).items())),
            "uncited_where_required": {
                "count": len(uncited), "examples": uncited[:5],
                "note": "a defect. The parser rejects these, so a non-zero count means the "
                        "parser and this report disagree"},
            "uncited_in_bare": {
                "count": uncited_in_bare,
                "note": "expected: the bare view contains no ids to cite (section 7.3)"},
            "cited_in_bare": {
                "count": cited_in_bare,
                "note": "an id named when none was shown - the parser rejects these too"},
            "notes_filled": sum(1 for r in parsed if r.verdict.notes),
        },
        "citations": {
            "measured_over": sorted(c.value for c in CITATIONS_REQUIRED),
            "verdicts_measured": len(citing),
            "per_claim": _spread(cites_per_claim),
            "distinct_ids_per_verdict": _spread(
                [len(r.verdict.cited_ids) for r in citing]),
            "share_of_bundle_cited": _spread(coverage),
            "ids_not_in_the_bundle": {"count": len(invented), "examples": invented[:5]},
        },
        "determinism": {
            "repeated_pairs": len(repeated),
            "disagreeing_pairs": len(disagreed),
            "examples": disagreed[:5],
            "note": "at temperature zero a repeated (alert, configuration) must return identical "
                    "bytes; disagreement measures the runtime, not the model",
        },
        "thin_bundles": {
            "criterion": "alerts python -m enrich health reports as thin, identified from "
                         "evidence coverage before any model existed",
            "in_this_run": thin_seen,
            "decisions": dict(sorted(thin_decisions.items())),
            "failed_to_parse": sorted(thin_failed),
            "note": "the evidence datasheet states Module 3 should abstain on these. Whether an "
                    "abstention is CORRECT is Module 5's question and is not asked here",
        },
        # Cost is reported over FIRST ATTEMPTS ONLY. A call retried after a timeout can reuse the
        # runtime's warm prefix cache, because the abandoned request went on computing server-side
        # after the client gave up: the three retries in the t3 quarantine pass ran at 0.52x their
        # predicted cost against 0.97x for the fifteen cold calls. Averaging those in would make
        # every projection built on this figure - step 3.13's runtime above all - too cheap.
        "cost": {
            "basis": "first attempts that actually called a model; retried calls may reuse a "
                     "warm prefix cache, and cache hits ran no model at all",
            "model_calls": sum(1 for r in records if r.attempt == 0 and not r.from_cache),
            "retried_calls_excluded": sum(1 for r in records if r.attempt > 0),
            "served_from_cache": sum(1 for r in records if r.from_cache),
            "prompt_tokens": _spread([r.prompt_tokens for r in cold if r.prompt_tokens]),
            "response_tokens": _spread([r.response_tokens for r in cold if r.response_tokens]),
            "seconds": _spread([round(r.elapsed_ms / 1000, 1) for r in cold if r.elapsed_ms]),
            "prefill_seconds": _spread([round(r.prefill_ms / 1000, 1)
                                        for r in cold if r.prefill_ms]),
            "generate_seconds": _spread([round(r.generate_ms / 1000, 1)
                                         for r in cold if r.generate_ms]),
            "thinking_chars": _spread([r.thinking_chars for r in cold if r.thinking_chars]),
            "done_reasons": dict(sorted(Counter(
                r.done_reason for r in records if r.done_reason).items())),
        },
    }


# --------------------------------------------------------------------------- #
# CLI
# --------------------------------------------------------------------------- #

def run_directories(run_id: str | None = None) -> list[Path]:
    if run_id:
        return [paths.RUNS / run_id]
    return sorted(path.parent for path in paths.RUNS.glob("*/records.jsonl"))


def write_report(path: Path, payload: dict) -> int:
    import os
    text = json.dumps(payload, indent=2, sort_keys=True, ensure_ascii=True) + "\n"
    temporary = path.with_name(path.name + ".tmp")
    temporary.write_text(text, encoding="utf-8", newline="\n")
    os.replace(temporary, path)
    return len(text.encode("utf-8"))


def summarise(payload: dict, echo=print) -> None:
    counts, failures = payload["counts"], payload["failures"]
    echo(f"  records {counts['records']} over {counts['alerts']} alert(s); "
         f"parsed {counts['parsed']}, failed {counts['failed']}, "
         f"parse rate {counts['parse_rate']}")
    fired = {kind: n for kind, n in failures["by_kind"].items() if n}
    echo(f"  failures        {', '.join(f'{k} {v}' for k, v in fired.items()) or 'none'}")
    echo(f"  decisions       {payload['decisions']['model_decision'] or 'none parsed'}")
    claims, citations = payload["claims"], payload["citations"]
    if claims["per_verdict"].get("n"):
        echo(f"  claims/verdict  min {claims['per_verdict']['min']}, "
             f"median {claims['per_verdict']['median']}, max {claims['per_verdict']['max']}")
        if citations["verdicts_measured"]:
            echo(f"  cites/claim     min {citations['per_claim']['min']}, "
                 f"median {citations['per_claim']['median']}, "
                 f"max {citations['per_claim']['max']}   "
                 f"(over {citations['verdicts_measured']} verdict(s) where citing is required)")
            echo(f"  bundle cited    median "
                 f"{citations['share_of_bundle_cited'].get('median')} of available ids")
        echo(f"  supports        {claims['supports']}")
    if claims["uncited_where_required"]["count"]:
        echo(f"  [!] {claims['uncited_where_required']['count']} uncited claim(s) where a "
             f"citation was required: {claims['uncited_where_required']['examples'][:3]}")
    if claims["cited_in_bare"]["count"]:
        echo(f"  [!] {claims['cited_in_bare']['count']} claim(s) cited an id in the bare "
             f"configuration, where none was shown")
    if citations["ids_not_in_the_bundle"]["count"]:
        echo(f"  [!] {citations['ids_not_in_the_bundle']['count']} cited id(s) are not in the "
             f"bundle - this should be impossible, the parser rejects them")
    thin = payload["thin_bundles"]
    if thin["in_this_run"]:
        echo(f"  thin bundles    {len(thin['in_this_run'])} in this run, "
             f"decisions {thin['decisions'] or 'none parsed'}"
             + (f", {len(thin['failed_to_parse'])} failed to parse"
                if thin["failed_to_parse"] else ""))
    determinism = payload["determinism"]
    if determinism["repeated_pairs"]:
        echo(f"  determinism     {determinism['repeated_pairs']} repeated pair(s), "
             f"{determinism['disagreeing_pairs']} disagreeing")
    cost = payload["cost"]
    if cost["served_from_cache"]:
        echo(f"  cache           {cost['served_from_cache']} of {counts['records']} record(s) "
             f"served from the response cache, no model call (rule D3)")
    if cost["seconds"].get("n"):
        echo(f"  cost            {cost['seconds']['total']:.0f}s over "
             f"{cost['seconds']['n']} model call(s), "
             f"median {cost['seconds']['median']:.0f}s/call, "
             f"{cost['response_tokens'].get('total', 0)} response tokens")
        if cost["seconds"]["n"] != cost["model_calls"]:
            echo(f"  [!] timings      {cost['model_calls']} call(s) were made but "
                 f"{cost['seconds']['n']} reported a duration; the rest are not in the figures")
        if cost["retried_calls_excluded"]:
            echo(f"  [!] excluded     {cost['retried_calls_excluded']} retried call(s) from the "
                 f"cost figures; a retry can reuse a warm prefix cache and run several times "
                 f"faster than a cold call")
        if cost["prefill_seconds"].get("n"):
            echo(f"  phases          prefill median "
                 f"{cost['prefill_seconds']['median']:.0f}s, generation median "
                 f"{cost['generate_seconds']['median']:.0f}s")
        elif cost["seconds"].get("n"):
            echo("  phases          not recorded on these records; re-run to measure prefill "
                 "and generation separately")


def run(run_id: str | None = None) -> int:
    from llm.run import read_records
    directories = run_directories(run_id)
    if not directories or not any((d / "records.jsonl").is_file() for d in directories):
        print("FAIL  no run records found under data/runs; "
              "run python -m llm triage first")
        return EXIT_CONFIG
    try:
        context = Context.load()
    except (FileNotFoundError, OSError) as exc:
        print(f"FAIL  {exc}")
        return EXIT_CONFIG

    for directory in directories:
        source = directory / "records.jsonl"
        if not source.is_file():
            continue
        records = list(read_records(source).values())
        payload = report(records, context)
        size = write_report(directory / REPORT_NAME, payload)
        print(f"llm conformance  {directory.name}")
        summarise(payload)
        print(f"  wrote           {paths.relative(directory / REPORT_NAME)} ({size} bytes)")
    print("RESULT: no ground truth was read; correctness is Module 5's question")
    return EXIT_OK
