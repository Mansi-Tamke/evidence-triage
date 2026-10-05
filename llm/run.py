"""The run harness. Implements docs/triage-spec.md sections 8, 9, 10 and 11.

One (alert, configuration, run index) at a time: read the pinned view, build the prompt, check it
fits, call the backend through the cache, parse the answer, and record everything needed to
re-derive the result without a model.

FIVE DECISIONS WORTH STATING HERE
---------------------------------

**The default selection is the quarantine, not the corpus.** `--alerts` defaults to the 18
quarantined alerts, so a careless invocation cannot touch an alert a result will be computed from.
Running the corpus takes `--alerts all` and says so loudly. The protection has to be in the
default, because the mistake it prevents is the kind you make at 2am.

**This module owns the three failure kinds the parser cannot see.** `context_overflow`,
`backend_error` and `timeout` happen before or instead of a response, so `llm/parse.py` never
assigns them (its `FAILURE_PRECEDENCE` deliberately excludes them). They are assigned here.

**Rule D5 is checked twice, and the pre-call check is honestly an estimate.** No local runtime
exposes a tokeniser before generation, so the prompt is measured in characters against a
deliberately pessimistic characters-per-token floor. Under-estimating the token count would let an
over-long prompt through, so the floor assumes FEWER characters per token than any real tokeniser
produces, and a refusal is therefore conservative rather than sharp. The real check is the one
after the call, against the count the runtime reports.

**A cache miss on a replay backend aborts the run.** It is not recorded as a `backend_error`. A
replay run that misses means this configuration has never actually been executed, and grinding on
to write 632 identical failure records would bury that under its own output.

**Records are rewritten whole and sorted, after every one.** Appending would make the file's bytes
depend on the order calls happened to complete, so two runs with the same result would differ. The
file is small enough that rewriting it 632 times costs nothing, and writing atomically after every
record means a run interrupted after nine hours loses at most the call in flight.
"""

from __future__ import annotations

import json
import math
import time
from dataclasses import dataclass
from pathlib import Path

from enrich import canon
from llm import cache, parse, paths, prompt, schema
from llm.backends.base import Backend, BackendError, BackendTimeout, CacheMiss, Completion
from llm.models import (
    CONFIGURATION_VIEW,
    Configuration,
    Failure,
    FailureKind,
    Params,
    PromptSpec,
    RETRYABLE_FAILURES,
    RunRecord,
)

EXIT_OK = 0
EXIT_FAILED = 1
EXIT_CONFIG = 2
EXIT_ABORTED = 3

# Rule D1's pinned defaults. Declared here rather than passed in, so a run that does not name
# them still records exactly what it used.
DEFAULT_SEED = 20260923
# max_output_tokens is generous because it costs nothing unless used: generation time is paid per
# token PRODUCED. What bounds the real cost is MAX_CLAIMS, so the ceiling exists only to make sure
# a compliant response is never truncated - 768 cut one off mid-string after twenty minutes.
DEFAULT_PARAMS = Params(temperature=0.0, top_p=1.0, seed=DEFAULT_SEED, num_ctx=8192,
                        max_output_tokens=1024, format_constrained=True)

# Characters per token for rule D5's pre-call estimate, applied to the WHOLE assembled prompt -
# instructions, fencing and view together - not to the evidence view alone.
#
# This constant is bounded on BOTH sides, and that is the whole subtlety of it:
#
#   too HIGH and it stops being a floor: the estimate drops below the true token count and an
#           over-long prompt is admitted, which is the failure D5 exists to prevent.
#   too LOW  and it refuses prompts that would have fitted: the estimate rises above the budget for
#           a prompt the runtime would have accepted, and the refusal lands on the LARGEST bundles
#           because they are the ones near the limit. That is a size-correlated exclusion wearing a
#           legitimate failure kind - precisely what rule D8 forbids, arriving through the estimator
#           instead of through a deadline.
#
# Measured directly over the 18 records of the t3 quarantine pass, as reported prompt tokens divided
# into reconstructed whole-prompt characters - no regression, no decomposition into view plus
# instructions, because an earlier attempt at that decomposition produced an intercept extrapolated
# far outside the data and a conclusion that was simply wrong (see revision 1.10):
#
#   whole-prompt density: min 2.842, median 4.263, max 4.818 characters per token
#
# and under prompt t4 the longest evidence prompt in the corpus is 15,020 characters against a
# 7,168-token budget. So:
#
#   floor >= 15020/7168 = 2.095  or a valid prompt is refused
#   floor <= 2.842               or it is not a floor
#
# 2.5 sits inside that window with margin at both ends, which is where it started. It is NOT a
# guess: tests/test_llm_prompt.py asserts the second bound against every real prompt in the corpus,
# so narrowing the window from either side fails there rather than in a batch run.
CHARS_PER_TOKEN_FLOOR = 2.5

# A records file touched more recently than this means another triage process is probably live.
# Generous, because one call on this hardware takes minutes: anything under it is certainly live.
RECENT_WRITE_SECONDS = 120

RECORDS_NAME = "records.jsonl"
MANIFEST_NAME = "manifest.json"

FAILURE_FOR_EXCEPTION: tuple[tuple[type[BaseException], FailureKind], ...] = (
    (BackendTimeout, FailureKind.TIMEOUT),
    (BackendError, FailureKind.BACKEND_ERROR),
)


# --------------------------------------------------------------------------- #
# Budget
# --------------------------------------------------------------------------- #

def estimate_tokens(text: str) -> int:
    return math.ceil(len(text) / CHARS_PER_TOKEN_FLOOR)


def prompt_budget(params: Params) -> int:
    """Tokens the prompt may occupy: the context window less the reserve for the answer."""
    return params.num_ctx - params.output_reserve


# --------------------------------------------------------------------------- #
# Identity of a run
# --------------------------------------------------------------------------- #

def run_id_for(prompt_version: str, model_id: str, model_digest: str,
               params: Params) -> str:
    """Derived from what makes a run's results comparable, and from nothing else.

    Not from the alert selection: records are keyed by (alert, configuration, run index), so a
    quarantine pass and a later corpus pass under the same prompt, model and parameters belong in
    one place and accumulate. Re-invoking the same command therefore resumes rather than starting
    something new, which is what makes a ten-hour run survivable.
    """
    # The schema is the one THIS prompt version is decoded under, not whichever is current, so a
    # Study 1 (t4, s2) run id derives the same today as on the day it was recorded.
    schema_version = schema.schema_version_for(prompt_version)
    fingerprint = canon.digest({
        "prompt_version": prompt_version,
        "model_id": model_id,
        "model_digest": model_digest,
        "params_sha256": params.sha256,
        "schema_version": schema_version,
        "schema_sha256": schema.digest(schema_version),
    })
    safe_model = "".join(c if c.isalnum() else "-" for c in model_id).strip("-")
    return f"{prompt_version}-{safe_model}-{fingerprint[:12]}"


@dataclass(frozen=True)
class RunPaths:
    root: Path

    @property
    def records(self) -> Path:
        return self.root / RECORDS_NAME

    @property
    def manifest(self) -> Path:
        return self.root / MANIFEST_NAME


def run_paths(run_id: str, runs_root: Path | None = None) -> RunPaths:
    return RunPaths((paths.RUNS if runs_root is None else runs_root) / run_id)


# --------------------------------------------------------------------------- #
# Inputs
# --------------------------------------------------------------------------- #

@dataclass(frozen=True)
class Inputs:
    views: dict[str, dict]
    bundles: dict[str, dict]

    def alert_ids(self) -> tuple[str, ...]:
        return tuple(sorted(self.bundles))


def load_inputs() -> Inputs:
    from enrich.views import read_views
    views = read_views(paths.VIEWS)
    bundles = {}
    for line in paths.BUNDLES.read_text(encoding="ascii").splitlines():
        if line.strip():
            record = json.loads(line)
            bundles[record["alert_id"]] = record
    missing = sorted(set(views) ^ set(bundles))
    if missing:
        raise ValueError(f"{len(missing)} alert(s) are in one of bundles.jsonl and views.jsonl "
                         f"and not the other; run python -m enrich build")
    return Inputs(views=views, bundles=bundles)


def select_alerts(selector: str, inputs: Inputs) -> tuple[str, ...]:
    """`quarantine` (the default), `all`, or a comma-separated list of ids."""
    from corpus.quarantine import quarantined_ids
    if selector == "quarantine":
        chosen = quarantined_ids() & set(inputs.bundles)
        if not chosen:
            raise ValueError("the quarantine set is empty or unbuilt; "
                             "run python -m corpus quarantine")
        return tuple(sorted(chosen))
    if selector == "all":
        return inputs.alert_ids()
    named = tuple(part.strip() for part in selector.split(",") if part.strip())
    unknown = [alert_id for alert_id in named if alert_id not in inputs.bundles]
    if unknown:
        raise ValueError(f"no bundle for {len(unknown)} named alert(s): {', '.join(unknown[:3])}")
    return tuple(sorted(set(named)))


def select_configurations(selector: str) -> tuple[Configuration, ...]:
    if selector == "all":
        return tuple(Configuration)
    try:
        return tuple(Configuration(part.strip()) for part in selector.split(",") if part.strip())
    except ValueError as exc:
        raise ValueError(f"{exc}; known: {', '.join(c.value for c in Configuration)}") from exc


# --------------------------------------------------------------------------- #
# Records on disk
# --------------------------------------------------------------------------- #

Key = tuple[str, str, int]


def key_of(record: RunRecord) -> Key:
    return (record.alert_id, record.configuration.value, record.run_index)


def read_records(path: Path) -> dict[Key, RunRecord]:
    if not path.is_file():
        return {}
    out: dict[Key, RunRecord] = {}
    for number, line in enumerate(path.read_text(encoding="ascii").splitlines(), start=1):
        if not line.strip():
            continue
        try:
            record = RunRecord.model_validate_json(line)
        except Exception as exc:
            raise ValueError(f"{paths.relative(path)} line {number} is not a valid run "
                             f"record: {exc}") from exc
        out[key_of(record)] = record
    return out


def write_records(path: Path, records: dict[Key, RunRecord]) -> int:
    """Whole, sorted, atomic. See the module docstring on why this is not an append."""
    import os
    path.parent.mkdir(parents=True, exist_ok=True)
    payload = "".join(
        canon.canonical_json(records[key].model_dump(mode="json")) + "\n"
        for key in sorted(records))
    data = payload.encode("ascii")
    temporary = path.with_name(path.name + ".tmp")
    temporary.write_bytes(data)
    os.replace(temporary, path)
    return len(data)


# --------------------------------------------------------------------------- #
# One call
# --------------------------------------------------------------------------- #

def execute_one(alert_id: str, configuration: Configuration, run_index: int, *,
                inputs: Inputs, backend: Backend, params: Params,
                prompt_version: str = prompt.PROMPT_VERSION, attempt: int = 0) -> RunRecord:
    """Everything that happens to one alert under one configuration. Never raises for a model
    failure - that is what the taxonomy is for - but does raise CacheMiss, which is not one."""
    view_name = CONFIGURATION_VIEW[configuration]
    entry = inputs.views[alert_id]
    view_text = entry["text"][view_name.value]
    bundle = inputs.bundles[alert_id]

    spec = prompt.build(view_text, configuration, version=prompt_version)
    from llm.models import cache_key as derive_key
    key = derive_key(spec.sha256, backend.model_id, backend.model_digest, params.sha256)

    common = dict(
        alert_id=alert_id, configuration=configuration, run_index=run_index,
        view_name=view_name, view_sha256=entry["sha256"][view_name.value],
        bundle_hash=bundle["bundle_hash"],
        prompt_version=spec.version, prompt_sha256=spec.sha256,
        model_id=backend.model_id, model_digest=backend.model_digest,
        params=params, params_sha256=params.sha256, cache_key=key, attempt=attempt,
    )

    # Rule D5, first half: refuse before the call.
    estimated = estimate_tokens(spec.text)
    budget = prompt_budget(params)
    if estimated > budget:
        return RunRecord(**common, called=False, response_sha256=None, parse_ok=False,
                         failure=Failure(kind=FailureKind.CONTEXT_OVERFLOW,
                                         detail=f"prompt is {len(spec.text)} characters, an "
                                                f"estimated {estimated} tokens at "
                                                f"{CHARS_PER_TOKEN_FLOOR} chars/token, over the "
                                                f"{budget}-token budget "
                                                f"(num_ctx {params.num_ctx} less "
                                                f"{params.output_reserve} reserved). Not sent."),
                         prompt_tokens=estimated, response_tokens=0, elapsed_ms=0)

    # Timed here, not only inside the backend: a call that RAISES never reaches the backend's own
    # measurement, and recording zero for it understated the total cost of step 3.11c by the three
    # full deadlines actually spent waiting. A cost figure that omits its failures is not a cost.
    call_started = time.monotonic()
    try:
        completion: Completion = backend.complete(spec, params)
    except CacheMiss:
        raise
    except BaseException as exc:
        waited_ms = int((time.monotonic() - call_started) * 1000)
        for exception_type, kind in FAILURE_FOR_EXCEPTION:
            if isinstance(exc, exception_type):
                return RunRecord(**common, called=True, response_sha256=None, parse_ok=False,
                                 failure=Failure(kind=kind, detail=str(exc)),
                                 prompt_tokens=0, response_tokens=0, elapsed_ms=waited_ms,
                                 done_reason="raised")
        raise

    response_sha256 = canon.sha256_hex(completion.response)
    measured = dict(prompt_tokens=completion.prompt_tokens,
                    response_tokens=completion.response_tokens,
                    elapsed_ms=completion.elapsed_ms,
                    prefill_ms=completion.prefill_ms,
                    generate_ms=completion.generate_ms,
                    done_reason=completion.done_reason,
                    thinking_chars=completion.thinking_chars,
                    from_cache=completion.from_cache)

    # Rule D5, second half, and the one that matters. A runtime asked for a prompt longer than
    # its context window does not refuse: it drops the FRONT of the prompt and answers anyway.
    # The response looks entirely normal and is worthless.
    if completion.token_count_known and completion.prompt_tokens > budget:
        return RunRecord(**common, called=True, response_sha256=response_sha256, parse_ok=False,
                         failure=Failure(kind=FailureKind.CONTEXT_OVERFLOW,
                                         detail=f"the runtime reports {completion.prompt_tokens} "
                                                f"prompt tokens, over the {budget}-token budget, "
                                                f"so the front of the prompt was dropped before "
                                                f"the model saw it. Response discarded."),
                         **measured)

    outcome = parse.parse_for_bundle(completion.response, bundle, configuration,
                                     prompt_version=spec.version)
    if not outcome.ok:
        detail = outcome.failure.detail
        if completion.truncated_output:
            detail = (f"{detail} [the runtime stopped at the output token limit, so the response "
                      f"was cut off rather than written badly: raise max_output_tokens]")
        return RunRecord(**common, called=True, response_sha256=response_sha256, parse_ok=False,
                         failure=Failure(kind=outcome.failure.kind, detail=detail[:500]),
                         **measured)

    return RunRecord(**common, called=True, response_sha256=response_sha256, parse_ok=True,
                     verdict=outcome.verdict, **measured)


# --------------------------------------------------------------------------- #
# The loop
# --------------------------------------------------------------------------- #

@dataclass
class Progress:
    done: int = 0
    skipped: int = 0
    parsed: int = 0
    failed: int = 0
    by_kind: dict[str, int] = None

    def __post_init__(self) -> None:
        if self.by_kind is None:
            self.by_kind = {}

    def note(self, record: RunRecord) -> None:
        self.done += 1
        if record.parse_ok:
            self.parsed += 1
        else:
            self.failed += 1
            kind = record.failure.kind.value
            self.by_kind[kind] = self.by_kind.get(kind, 0) + 1


def execute(alert_ids: tuple[str, ...], configurations: tuple[Configuration, ...], *,
            inputs: Inputs, backend: Backend, params: Params, runs: int,
            records: dict[Key, RunRecord], records_path: Path,
            prompt_version: str = prompt.PROMPT_VERSION,
            attempts: dict[Key, int] | None = None,
            echo=print) -> Progress:
    progress = Progress()
    total = len(alert_ids) * len(configurations) * runs
    position = 0
    for run_index in range(runs):
        for alert_id in alert_ids:
            for configuration in configurations:
                position += 1
                key = (alert_id, configuration.value, run_index)
                if key in records:
                    progress.skipped += 1
                    continue
                record = execute_one(alert_id, configuration, run_index, inputs=inputs,
                                     backend=backend, params=params,
                                     prompt_version=prompt_version,
                                     attempt=(attempts or {}).get(key, 0))
                records[key] = record
                write_records(records_path, records)
                progress.note(record)
                outcome = "ok" if record.parse_ok else record.failure.kind.value
                echo(f"  [{position:>4}/{total}] {alert_id} {configuration.value:<9} "
                     f"run{run_index}  {outcome:<23} "
                     f"{record.prompt_tokens:>5}tok {record.elapsed_ms / 1000:>6.1f}s")
    return progress


# --------------------------------------------------------------------------- #
# The manifest
# --------------------------------------------------------------------------- #

def manifest(run_id: str, *, backend: Backend, params: Params,
             records: dict[Key, RunRecord],
             prompt_version: str = prompt.PROMPT_VERSION) -> dict:
    """What this run was, and what came out. No timestamp: a run re-executed from the cache
    produces a byte-identical manifest, so `git diff` shows only what actually changed."""
    by_configuration: dict[str, dict] = {}
    for record in records.values():
        bucket = by_configuration.setdefault(
            record.configuration.value, {"records": 0, "parsed": 0, "failed": 0, "by_kind": {}})
        bucket["records"] += 1
        if record.parse_ok:
            bucket["parsed"] += 1
        else:
            bucket["failed"] += 1
            kind = record.failure.kind.value
            bucket["by_kind"][kind] = bucket["by_kind"].get(kind, 0) + 1

    evidence = json.loads(paths.EVIDENCE_MANIFEST.read_text(encoding="utf-8"))
    from corpus.quarantine import read as read_quarantine
    try:
        quarantine_sha = read_quarantine(paths.QUARANTINE).get("sha256")
    except (FileNotFoundError, OSError):
        quarantine_sha = None

    return {
        "run_version": "1",
        "run_id": run_id,
        "prompt": {
            "version": prompt_version,
            "instruction_digests": {
                name: prompt.instruction_digest(configuration, prompt_version)
                for name, configuration in (("evidence", Configuration.EVIDENCE),
                                            ("bare", Configuration.BARE))},
        },
        "model": {"id": backend.model_id, "digest": backend.model_digest,
                  "backend": backend.describe()},
        "params": params.model_dump(mode="json"),
        "params_sha256": params.sha256,
        "schema": {"version": schema.schema_version_for(prompt_version),
                   "sha256": schema.digest(schema.schema_version_for(prompt_version))},
        "budget": {"num_ctx": params.num_ctx, "output_reserve": params.output_reserve,
                   "prompt_budget_tokens": prompt_budget(params),
                   "chars_per_token_floor": CHARS_PER_TOKEN_FLOOR},
        "evidence": {
            "bundles_sha256": evidence["outputs"]["bundles"]["sha256"],
            "views_sha256": evidence["outputs"]["views"]["sha256"],
        },
        "quarantine_sha256": quarantine_sha,
        "counts": {
            "records": len(records),
            "alerts": len({r.alert_id for r in records.values()}),
            "parsed": sum(1 for r in records.values() if r.parse_ok),
            "failed": sum(1 for r in records.values() if not r.parse_ok),
            "by_configuration": dict(sorted(by_configuration.items())),
        },
        "cache_keys": sorted({r.cache_key for r in records.values()}),
    }


def write_manifest(path: Path, payload: dict) -> int:
    import os
    path.parent.mkdir(parents=True, exist_ok=True)
    text = json.dumps(payload, indent=2, sort_keys=True, ensure_ascii=True) + "\n"
    temporary = path.with_name(path.name + ".tmp")
    temporary.write_text(text, encoding="utf-8", newline="\n")
    os.replace(temporary, path)
    return len(text.encode("utf-8"))


# --------------------------------------------------------------------------- #
# CLI:  python -m llm triage
# --------------------------------------------------------------------------- #

def dry_run(alert_ids: tuple[str, ...], configurations: tuple[Configuration, ...], *,
            inputs: Inputs, params: Params, echo=print) -> int:
    """Everything except the call: build each prompt, measure it, and report.

    Worth its own mode. It answers "would rule D5 refuse anything on this corpus, and how big do
    these prompts actually get" without a model installed, and it is how a prompt change is
    checked for size before ten hours of inference are spent on it.
    """
    budget = prompt_budget(params)
    worst: tuple[int, str] = (0, "")
    refused = 0
    for alert_id in alert_ids:
        for configuration in configurations:
            view_name = CONFIGURATION_VIEW[configuration]
            text = prompt.build(inputs.views[alert_id]["text"][view_name.value],
                                configuration).text
            estimated = estimate_tokens(text)
            if estimated > budget:
                refused += 1
                echo(f"  [REFUSE] {alert_id} {configuration.value:<9} {estimated} tokens "
                     f"> {budget}")
            if estimated > worst[0]:
                worst = (estimated, f"{alert_id} {configuration.value}")
    echo(f"  {len(alert_ids)} alert(s) x {len(configurations)} configuration(s) = "
         f"{len(alert_ids) * len(configurations)} prompt(s)")
    echo(f"  budget           {budget} tokens (num_ctx {params.num_ctx} less "
         f"{params.output_reserve} reserved)")
    echo(f"  largest prompt   {worst[0]} estimated tokens  ({worst[1]})")
    echo(f"  headroom         {budget - worst[0]} tokens")
    if refused:
        echo(f"RESULT: {refused} prompt(s) would be refused under rule D5")
        return EXIT_FAILED
    echo("RESULT: every prompt fits; nothing was sent and nothing was written")
    return EXIT_OK


def run(backend_name: str = "replay", model: str = "", model_digest: str = "",
        alerts: str = "quarantine", configs: str = "all", runs: int = 1,
        dry: bool = False, host: str | None = None, retry_failed: bool = False) -> int:
    try:
        inputs = load_inputs()
        alert_ids = select_alerts(alerts, inputs)
        configurations = select_configurations(configs)
    except (FileNotFoundError, ValueError) as exc:
        print(f"FAIL  {exc}")
        return EXIT_CONFIG

    params = DEFAULT_PARAMS
    if alerts == "all":
        print("NOTE  running EVERY alert. Prompt development belongs on the quarantine set "
              "(--alerts quarantine); a prompt tuned against these alerts cannot be scored.")

    if dry:
        print(f"llm triage --dry-run  ({len(alert_ids)} alert(s))")
        return dry_run(alert_ids, configurations, inputs=inputs, params=params)

    if not model:
        print("FAIL  --model is required (the tag whose weights a result is pinned to)")
        return EXIT_CONFIG

    from llm import backends
    options = {"host": host} if host and backend_name == "ollama" else {}
    try:
        backend = backends.create(backend_name, model_id=model,
                                  model_digest=model_digest or None, **options)
        digest = backend.model_digest
    except (ValueError, ImportError, BackendError) as exc:
        print(f"FAIL  {exc}")
        return EXIT_CONFIG

    run_id = run_id_for(prompt.PROMPT_VERSION, backend.model_id, digest, params)
    where = run_paths(run_id)
    try:
        records = read_records(where.records)
    except ValueError as exc:
        print(f"FAIL  {exc}")
        return EXIT_CONFIG

    # A record already present is skipped, which is what makes a long run resumable. That would
    # also make an infrastructure failure permanent, so --retry-failed drops the records a re-run is
    # permitted to attempt again. Only those: RETRYABLE_FAILURES is deliberately narrow, because
    # retrying a model's own output until it parses would select for lucky answers.
    retried: list[Key] = []
    attempts: dict[Key, int] = {}
    if retry_failed:
        for key, record in list(records.items()):
            if record.failure is not None and record.failure.kind in RETRYABLE_FAILURES:
                del records[key]
                retried.append(key)
                attempts[key] = record.attempt + 1

    # Two triage processes against one local runtime do not run twice as fast; they queue, and
    # the second produces nothing for however long the first takes per call. Worse, a process
    # started before an edit to the prompt or schema keeps the OLD ones in memory - Python imports
    # once - so it goes on writing records under a configuration that has been superseded. Both
    # happened. A records file written seconds ago is the cheapest evidence that another run is
    # live, so it is checked before anything is sent.
    live = [path for path in paths.RUNS.glob("*/records.jsonl")
            if time.time() - path.stat().st_mtime < RECENT_WRITE_SECONDS]
    if live:
        print(f"WARN  {len(live)} run(s) were written to within the last "
              f"{RECENT_WRITE_SECONDS}s, so another triage process is probably still going:")
        for path in live:
            age = int(time.time() - path.stat().st_mtime)
            print(f"        {paths.relative(path)}  ({age}s ago)")
        print("      Two runs against one local runtime QUEUE rather than share it, and a "
              "process started before an edit keeps the old prompt in memory.")
        print("      Stop the other one first. Continuing anyway in 10 seconds; Ctrl-C to stop.")
        try:
            time.sleep(10)
        except KeyboardInterrupt:
            print("\nABORT nothing was sent.")
            return EXIT_ABORTED

    print(f"llm triage  run {run_id}")
    print(f"  backend        {backend.describe()}")
    print(f"  prompt         {prompt.PROMPT_VERSION}, "
          f"schema {schema.schema_version_for(prompt.PROMPT_VERSION)}")
    print(f"  params         {params.sha256[:12]}  num_ctx {params.num_ctx}, "
          f"budget {prompt_budget(params)} tokens")
    print(f"  selection      {len(alert_ids)} alert(s) x {len(configurations)} "
          f"configuration(s) x {runs} run(s)")
    print(f"  already done   {len(records)} record(s) in {paths.relative(where.records)}")
    if retry_failed:
        kinds = ", ".join(sorted(k.value for k in RETRYABLE_FAILURES))
        print(f"  retrying       {len(retried)} record(s) that failed as: {kinds}")
        for alert_id, configuration, run_index in sorted(retried):
            print(f"                 {alert_id} {configuration} run{run_index}")

    try:
        progress = execute(alert_ids, configurations, inputs=inputs, backend=backend,
                           params=params, runs=runs, records=records,
                           records_path=where.records, attempts=attempts)
    except CacheMiss as exc:
        print(f"ABORT {exc}")
        print("      A replay backend does not call a model. Nothing further was attempted, and "
              "the records written so far are intact.")
        return EXIT_ABORTED
    except KeyboardInterrupt:
        print("\nABORT interrupted. Every completed record is written; re-run the same command "
              "to resume.")
        return EXIT_ABORTED

    size = write_manifest(where.manifest, manifest(run_id, backend=backend, params=params,
                                                  records=records))
    print(f"  wrote          {paths.relative(where.manifest)} ({size} bytes)")
    print(f"RESULT: {progress.done} new, {progress.skipped} already done, "
          f"{progress.parsed} parsed, {progress.failed} failed"
          + (f"  ({', '.join(f'{k} {v}' for k, v in sorted(progress.by_kind.items()))})"
             if progress.by_kind else ""))
    return EXIT_OK
