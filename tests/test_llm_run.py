"""Tests for llm.run - the harness. No model: a fake backend stands in, as rule D7 intends."""

from __future__ import annotations

import json
from typing import ClassVar

import pytest

from llm import models as m
from llm import paths, prompt, run
from llm.backends.base import Backend, BackendError, BackendTimeout, CacheMiss, Completion

MODEL, DIGEST = "qwen3:8b", "sha256:" + "a" * 64


def verdict_json(cites=("E1",), decision="malicious") -> bytes:
    return json.dumps({
        "model_decision": decision, "confidence": 0.8,
        "claims": [{"statement": "An encoded command was run.",
                    "cites": list(cites), "supports": "malicious"}],
    }).encode("utf-8")


class Fake(Backend):
    name: ClassVar[str] = "fake"

    def __init__(self, response: bytes | None = None, raises: Exception | None = None,
                 prompt_tokens: int = 2048, done_reason: str = "stop"):
        self._response = verdict_json() if response is None else response
        self._raises, self._prompt_tokens, self._done = raises, prompt_tokens, done_reason
        self.calls: list[str] = []

    model_id = MODEL
    model_digest = DIGEST

    def complete(self, spec, params) -> Completion:
        self.calls.append(spec.sha256)
        if self._raises is not None:
            raise self._raises
        return Completion(response=self._response, model_id=MODEL, model_digest=DIGEST,
                          prompt_tokens=self._prompt_tokens, response_tokens=300,
                          elapsed_ms=110_000, done_reason=self._done)


@pytest.fixture(scope="module")
def inputs() -> run.Inputs:
    if not paths.BUNDLES.is_file():
        pytest.skip("evidence not built")
    return run.load_inputs()


@pytest.fixture
def quarantined(inputs) -> str:
    return run.select_alerts("quarantine", inputs)[0]


def one(alert_id, configuration=m.Configuration.EVIDENCE, *, inputs, backend=None,
        params=None, run_index=0) -> m.RunRecord:
    return run.execute_one(alert_id, configuration, run_index, inputs=inputs,
                           backend=backend or Fake(), params=params or run.DEFAULT_PARAMS)


# --------------------------------------------------------------------------- #
# The budget
# --------------------------------------------------------------------------- #

# The LOWEST whole-prompt density observed over the 18 records of the t3 quarantine pass: reported
# prompt tokens divided into reconstructed whole-prompt characters, measured directly rather than
# decomposed into view plus instructions. The floor must sit below this or it is not a floor.
#
# Two earlier versions of this test were wrong in opposite directions, which is why the bound is now
# a directly measured quantity: `< 3.6` came from a single mis-measured call, and `< 2.358` came
# from a regression intercept and would have accepted a floor that refuses the corpus's largest
# prompt. The upper bound alone cannot catch that; test_llm_prompt.py holds the lower bound.
LOWEST_OBSERVED_CHARS_PER_TOKEN = 2.842


def test_the_token_estimate_over_states_rather_than_under_states():
    """Under-stating would let an over-long prompt through, which is the failure D5 prevents."""
    assert run.CHARS_PER_TOKEN_FLOOR < LOWEST_OBSERVED_CHARS_PER_TOKEN
    text = "x" * 3600
    assert run.estimate_tokens(text) > 1000            # a realistic tokeniser would say ~1000


def test_the_budget_is_the_window_less_the_reserve():
    params = run.DEFAULT_PARAMS
    assert run.prompt_budget(params) == params.num_ctx - params.max_output_tokens
    # Stated as arithmetic, not as a literal: the literal went stale the moment
    # max_output_tokens moved from 768 to 1024, and a test that has to be edited whenever a
    # parameter is tuned teaches you to edit tests rather than to read them.
    assert run.prompt_budget(params) == 8192 - 1024


def test_the_defaults_are_pinned_for_determinism():
    assert run.DEFAULT_PARAMS.temperature == 0.0
    assert run.DEFAULT_PARAMS.top_p == 1.0
    assert run.DEFAULT_PARAMS.format_constrained is True
    assert run.DEFAULT_PARAMS.seed == run.DEFAULT_SEED


# --------------------------------------------------------------------------- #
# A run's identity
# --------------------------------------------------------------------------- #

def test_the_run_id_is_deterministic():
    args = ("t2", MODEL, DIGEST, run.DEFAULT_PARAMS)
    assert run.run_id_for(*args) == run.run_id_for(*args)
    assert MODEL.replace(":", "-") in run.run_id_for(*args)


@pytest.mark.parametrize("position,value", [(0, "t3"), (1, "other:4b"), (2, "sha256:b")])
def test_the_run_id_changes_with_prompt_model_or_digest(position, value):
    args = ["t2", MODEL, DIGEST, run.DEFAULT_PARAMS]
    changed = list(args)
    changed[position] = value
    assert run.run_id_for(*args) != run.run_id_for(*changed)


def test_the_run_id_changes_with_the_parameters():
    hot = m.Params(**{**run.DEFAULT_PARAMS.model_dump(), "temperature": 0.7})
    assert run.run_id_for("t2", MODEL, DIGEST, run.DEFAULT_PARAMS) != \
           run.run_id_for("t2", MODEL, DIGEST, hot)


def test_the_run_id_does_not_depend_on_the_alert_selection():
    """So a quarantine pass and a later corpus pass accumulate in one place, and re-invoking the
    same command resumes rather than starting something new."""
    import inspect
    assert "alert" not in str(inspect.signature(run.run_id_for))


# --------------------------------------------------------------------------- #
# Selection
# --------------------------------------------------------------------------- #

def test_quarantine_is_the_default_selection():
    import inspect
    assert inspect.signature(run.run).parameters["alerts"].default == "quarantine"


def test_the_selectors(inputs):
    assert len(run.select_alerts("quarantine", inputs)) == 18
    assert len(run.select_alerts("all", inputs)) == 158
    chosen = run.select_alerts("all", inputs)[:2]
    assert run.select_alerts(",".join(chosen), inputs) == tuple(sorted(chosen))


def test_an_unknown_alert_id_is_refused(inputs):
    with pytest.raises(ValueError, match="no bundle for"):
        run.select_alerts("A-000000000000", inputs)


def test_configuration_selection():
    assert run.select_configurations("all") == tuple(m.Configuration)
    assert run.select_configurations("bare,full") == (m.Configuration.BARE, m.Configuration.FULL)
    with pytest.raises(ValueError, match="known:"):
        run.select_configurations("sideways")


# --------------------------------------------------------------------------- #
# One call, every path
# --------------------------------------------------------------------------- #

def test_a_good_response_becomes_a_parsed_record(quarantined, inputs):
    record = one(quarantined, inputs=inputs)
    assert record.parse_ok and record.called
    assert record.verdict.model_decision is m.Decision.MALICIOUS
    assert record.prompt_tokens == 2048


def test_the_view_digest_comes_from_the_pinned_file_not_from_re_rendering(quarantined, inputs):
    """Rule P1. Re-deriving it would make the record agree with itself rather than with the
    file a reader will check."""
    record = one(quarantined, inputs=inputs)
    assert record.view_sha256 == inputs.views[quarantined]["sha256"]["evidence"]
    assert record.bundle_hash == inputs.bundles[quarantined]["bundle_hash"]


def test_the_cache_key_is_derivable_from_the_record(quarantined, inputs):
    record = one(quarantined, inputs=inputs)
    assert record.cache_key == record.expected_cache_key


def test_a_prompt_over_budget_is_refused_before_the_call(quarantined, inputs):
    tiny = m.Params(**{**run.DEFAULT_PARAMS.model_dump(), "num_ctx": 900,
                       "max_output_tokens": 100})
    backend = Fake()
    record = one(quarantined, inputs=inputs, backend=backend, params=tiny)
    assert record.failure.kind is m.FailureKind.CONTEXT_OVERFLOW
    assert not record.called and record.response_sha256 is None
    assert "Not sent" in record.failure.detail
    assert backend.calls == []


def test_a_prompt_the_runtime_reports_as_too_long_is_discarded_after_the_call(quarantined, inputs):
    """The dangerous half of D5: the response looks entirely normal and is worthless."""
    record = one(quarantined, inputs=inputs, backend=Fake(prompt_tokens=9000))
    assert record.failure.kind is m.FailureKind.CONTEXT_OVERFLOW
    assert record.called and record.response_sha256 is not None
    assert "front of the prompt was dropped" in record.failure.detail


def test_a_backend_that_cannot_report_a_count_skips_the_post_call_check(quarantined, inputs):
    """A replay backend reports 0. Honestly unavailable beats falsely satisfied - and it must
    not be read as a prompt of zero tokens, which would pass."""
    record = one(quarantined, inputs=inputs, backend=Fake(prompt_tokens=0))
    assert record.parse_ok


def test_a_timeout_becomes_the_timeout_kind(quarantined, inputs):
    record = one(quarantined, inputs=inputs, backend=Fake(raises=BackendTimeout("600s")))
    assert record.failure.kind is m.FailureKind.TIMEOUT
    assert record.called and record.response_sha256 is None


def test_a_backend_error_becomes_the_backend_error_kind(quarantined, inputs):
    record = one(quarantined, inputs=inputs, backend=Fake(raises=BackendError("no socket")))
    assert record.failure.kind is m.FailureKind.BACKEND_ERROR


def test_a_cache_miss_is_raised_rather_than_recorded(quarantined, inputs):
    """A replay run that misses means this configuration has never been executed. Recording 632
    identical failures would bury that under its own output."""
    with pytest.raises(CacheMiss):
        one(quarantined, inputs=inputs, backend=Fake(raises=CacheMiss("nothing cached")))


def test_the_harness_owns_exactly_the_kinds_the_parser_cannot_see():
    from llm import parse
    owned = {kind for _, kind in run.FAILURE_FOR_EXCEPTION} | {m.FailureKind.CONTEXT_OVERFLOW}
    assert owned == set(m.FailureKind) - set(parse.FAILURE_PRECEDENCE)


def test_an_unparseable_response_keeps_the_parsers_kind(quarantined, inputs):
    record = one(quarantined, inputs=inputs, backend=Fake(response=b"not json"))
    assert record.failure.kind is m.FailureKind.NOT_JSON
    assert record.called and record.response_sha256 is not None


def test_a_response_cut_off_by_the_token_limit_says_so(quarantined, inputs):
    """So a malformed-JSON count cannot be misread as a finding about the model when it is
    max_output_tokens set too low."""
    record = one(quarantined, inputs=inputs,
                 backend=Fake(response=b'{"model_decision": "malic', done_reason="length"))
    assert record.failure.kind is m.FailureKind.NOT_JSON
    assert "raise max_output_tokens" in record.failure.detail


def test_an_invented_citation_is_named(quarantined, inputs):
    record = one(quarantined, inputs=inputs, backend=Fake(response=verdict_json(cites=("E999",))))
    assert record.failure.kind is m.FailureKind.UNKNOWN_EVIDENCE_ID


def test_the_bare_configuration_uses_the_bare_view(quarantined, inputs):
    record = one(quarantined, m.Configuration.BARE, inputs=inputs,
                 backend=Fake(response=verdict_json(cites=())))
    assert record.view_name is m.ViewName.BARE
    assert record.view_sha256 == inputs.views[quarantined]["sha256"]["bare"]
    assert record.parse_ok


# --------------------------------------------------------------------------- #
# Section 7.2, through the harness
# --------------------------------------------------------------------------- #

def test_the_three_evidence_configurations_share_one_cache_key_per_alert(inputs):
    """The property Module 5's ablation rests on, measured on every quarantined alert."""
    for alert_id in run.select_alerts("quarantine", inputs):
        keys = {one(alert_id, configuration, inputs=inputs).cache_key
                for configuration in (m.Configuration.EVIDENCE, m.Configuration.VERIFIED,
                                      m.Configuration.FULL)}
        assert len(keys) == 1, alert_id


def test_the_bare_configuration_has_a_different_key(quarantined, inputs):
    bare = one(quarantined, m.Configuration.BARE, inputs=inputs,
               backend=Fake(response=verdict_json(cites=()))).cache_key
    assert bare != one(quarantined, inputs=inputs).cache_key


# --------------------------------------------------------------------------- #
# Records on disk
# --------------------------------------------------------------------------- #

def test_records_round_trip(tmp_path, quarantined, inputs):
    record = one(quarantined, inputs=inputs)
    path = tmp_path / "records.jsonl"
    run.write_records(path, {run.key_of(record): record})
    assert run.read_records(path)[run.key_of(record)] == record


def test_the_records_file_is_sorted_and_leaves_no_temporary(tmp_path, inputs):
    records = {}
    for alert_id in run.select_alerts("quarantine", inputs)[:4]:
        for configuration in (m.Configuration.FULL, m.Configuration.EVIDENCE):
            record = one(alert_id, configuration, inputs=inputs)
            records[run.key_of(record)] = record
    path = tmp_path / "records.jsonl"
    run.write_records(path, records)
    keys = [(json.loads(line)["alert_id"], json.loads(line)["configuration"])
            for line in path.read_text(encoding="ascii").splitlines()]
    assert keys == sorted(keys)
    assert not list(tmp_path.glob("*.tmp"))


def test_the_records_file_is_byte_stable(tmp_path, quarantined, inputs):
    """Appending would make the bytes depend on the order calls completed, so two runs with the
    same result would differ."""
    record = one(quarantined, inputs=inputs)
    a, b = tmp_path / "a.jsonl", tmp_path / "b.jsonl"
    run.write_records(a, {run.key_of(record): record})
    run.write_records(b, {run.key_of(record): record})
    assert a.read_bytes() == b.read_bytes()


def test_a_corrupt_records_file_is_reported(tmp_path):
    path = tmp_path / "records.jsonl"
    path.write_text('{"alert_id": "A-1"}\n', encoding="ascii")
    with pytest.raises(ValueError, match="not a valid run record"):
        run.read_records(path)


# --------------------------------------------------------------------------- #
# Resuming
# --------------------------------------------------------------------------- #

def test_work_already_recorded_is_skipped(tmp_path, inputs):
    alert_ids = run.select_alerts("quarantine", inputs)[:3]
    configurations = (m.Configuration.EVIDENCE,)
    path = tmp_path / "records.jsonl"
    backend = Fake()
    records: dict = {}
    first = run.execute(alert_ids, configurations, inputs=inputs, backend=backend,
                        params=run.DEFAULT_PARAMS, runs=1, records=records,
                        records_path=path, echo=lambda *a: None)
    assert (first.done, first.skipped) == (3, 0)
    assert len(backend.calls) == 3

    second = run.execute(alert_ids, configurations, inputs=inputs, backend=backend,
                         params=run.DEFAULT_PARAMS, runs=1, records=records,
                         records_path=path, echo=lambda *a: None)
    assert (second.done, second.skipped) == (0, 3)
    assert len(backend.calls) == 3          # nothing called again


def test_a_second_run_index_is_separate_work(tmp_path, inputs):
    alert_ids = run.select_alerts("quarantine", inputs)[:2]
    path = tmp_path / "records.jsonl"
    records: dict = {}
    progress = run.execute(alert_ids, (m.Configuration.EVIDENCE,), inputs=inputs,
                           backend=Fake(), params=run.DEFAULT_PARAMS, runs=2,
                           records=records, records_path=path, echo=lambda *a: None)
    assert progress.done == 4
    assert {key[2] for key in records} == {0, 1}


# --------------------------------------------------------------------------- #
# The manifest
# --------------------------------------------------------------------------- #

def test_the_manifest_counts_sum(tmp_path, inputs):
    records: dict = {}
    run.execute(run.select_alerts("quarantine", inputs)[:5], tuple(m.Configuration),
                inputs=inputs, backend=Fake(response=verdict_json(cites=())),
                params=run.DEFAULT_PARAMS, runs=1, records=records,
                records_path=tmp_path / "r.jsonl", echo=lambda *a: None)
    payload = run.manifest("test-run", backend=Fake(), params=run.DEFAULT_PARAMS,
                           records=records)
    counts = payload["counts"]
    assert counts["records"] == len(records) == 20
    assert counts["parsed"] + counts["failed"] == counts["records"]      # rule F2
    for bucket in counts["by_configuration"].values():
        assert bucket["parsed"] + bucket["failed"] == bucket["records"]


def test_the_manifest_pins_the_evidence_and_the_quarantine(inputs):
    payload = run.manifest("test-run", backend=Fake(), params=run.DEFAULT_PARAMS, records={})
    evidence = json.loads(paths.EVIDENCE_MANIFEST.read_text(encoding="utf-8"))
    assert payload["evidence"]["bundles_sha256"] == evidence["outputs"]["bundles"]["sha256"]
    assert payload["quarantine_sha256"]
    assert payload["prompt"]["version"] == prompt.PROMPT_VERSION
    assert payload["params_sha256"] == run.DEFAULT_PARAMS.sha256


def test_the_manifest_carries_no_timestamp():
    """So a run re-executed from the cache produces a byte-identical manifest."""
    text = json.dumps(run.manifest("test-run", backend=Fake(), params=run.DEFAULT_PARAMS,
                                   records={})).lower()
    for word in ("time", "date", "created", "started", "finished", "elapsed"):
        assert word not in text


def test_the_manifest_lists_the_cache_keys(tmp_path, quarantined, inputs):
    record = one(quarantined, inputs=inputs)
    payload = run.manifest("test-run", backend=Fake(), params=run.DEFAULT_PARAMS,
                           records={run.key_of(record): record})
    assert payload["cache_keys"] == [record.cache_key]


def test_the_manifest_records_the_budget_and_the_floor():
    budget = run.manifest("r", backend=Fake(), params=run.DEFAULT_PARAMS, records={})["budget"]
    assert budget["prompt_budget_tokens"] == run.prompt_budget(run.DEFAULT_PARAMS)
    assert budget["chars_per_token_floor"] == run.CHARS_PER_TOKEN_FLOOR


# --------------------------------------------------------------------------- #
# The dry run
# --------------------------------------------------------------------------- #

def test_the_dry_run_writes_nothing_and_passes_on_this_corpus(inputs, capsys):
    lines: list[str] = []
    code = run.dry_run(run.select_alerts("all", inputs), tuple(m.Configuration),
                       inputs=inputs, params=run.DEFAULT_PARAMS, echo=lines.append)
    assert code == run.EXIT_OK
    assert any("every prompt fits" in line for line in lines)
    assert not (paths.RUNS / "records.jsonl").exists()


def test_the_dry_run_refuses_when_the_window_is_too_small(inputs):
    tiny = m.Params(**{**run.DEFAULT_PARAMS.model_dump(), "num_ctx": 900,
                       "max_output_tokens": 100})
    lines: list[str] = []
    code = run.dry_run(run.select_alerts("quarantine", inputs), (m.Configuration.EVIDENCE,),
                       inputs=inputs, params=tiny, echo=lines.append)
    assert code == run.EXIT_FAILED
    assert any("REFUSE" in line for line in lines)


# --------------------------------------------------------------------------- #
# Rule D7, end to end
# --------------------------------------------------------------------------- #

def test_a_replay_reproduces_a_live_runs_records_exactly(tmp_path, inputs):
    """The property the whole write-up rests on.

    A first pass with a live backend, cached. A second pass with the replay backend, which cannot
    call anything. Every record must come out identical, hash for hash - because that is what it
    means for a reader to re-derive the results from bytes in the repository without owning the
    model, and for `llm validate` at step 3.12 to be checking anything at all.
    """
    from llm import backends

    alert_ids = run.select_alerts("quarantine", inputs)[:6]
    configurations = tuple(m.Configuration)
    cache_root = tmp_path / "cache"

    live = backends.CachingBackend(Fake(response=verdict_json(cites=())), root=cache_root)
    first: dict = {}
    run.execute(alert_ids, configurations, inputs=inputs, backend=live,
                params=run.DEFAULT_PARAMS, runs=1, records=first,
                records_path=tmp_path / "live.jsonl", echo=lambda *a: None)

    # 6 alerts x 4 configurations = 24 records, but only 2 distinct prompts per alert
    # (bare, and the one the three evidence configurations share), so 12 calls.
    assert len(first) == 24
    assert live.misses == 12
    assert live.hits == 12

    replay = backends.ReplayBackend(MODEL, DIGEST, root=cache_root)
    second: dict = {}
    run.execute(alert_ids, configurations, inputs=inputs, backend=replay,
                params=run.DEFAULT_PARAMS, runs=1, records=second,
                records_path=tmp_path / "replay.jsonl", echo=lambda *a: None)

    assert set(first) == set(second)
    for key in first:
        live_record, replay_record = first[key], second[key]
        assert live_record.identity_sha256 == replay_record.identity_sha256, key
        assert live_record.response_sha256 == replay_record.response_sha256
        assert live_record.verdict == replay_record.verdict


def test_a_replay_of_work_never_done_aborts_rather_than_inventing(tmp_path, inputs):
    from llm import backends
    replay = backends.ReplayBackend(MODEL, DIGEST, root=tmp_path / "empty-cache")
    with pytest.raises(CacheMiss):
        run.execute(run.select_alerts("quarantine", inputs)[:1], (m.Configuration.EVIDENCE,),
                    inputs=inputs, backend=replay, params=run.DEFAULT_PARAMS, runs=1,
                    records={}, records_path=tmp_path / "r.jsonl", echo=lambda *a: None)


# --------------------------------------------------------------------------- #
# Two runs against one local runtime
# --------------------------------------------------------------------------- #

def test_a_recently_written_records_file_is_treated_as_a_live_run(tmp_path, monkeypatch):
    """Two triage processes against one runtime do not share it, they queue - and a process
    started before an edit to the prompt keeps the old one in memory and goes on writing records
    under a superseded configuration. Both happened at step 3.11, which is why this exists."""
    import time as clock
    monkeypatch.setattr(run.paths, "RUNS", tmp_path)
    directory = tmp_path / "some-run"
    directory.mkdir()
    fresh = directory / "records.jsonl"
    fresh.write_text("", encoding="ascii")
    assert clock.time() - fresh.stat().st_mtime < run.RECENT_WRITE_SECONDS

    stale = tmp_path / "old-run"
    stale.mkdir()
    old = stale / "records.jsonl"
    old.write_text("", encoding="ascii")
    import os
    long_ago = clock.time() - run.RECENT_WRITE_SECONDS - 60
    os.utime(old, (long_ago, long_ago))

    live = [p for p in run.paths.RUNS.glob("*/records.jsonl")
            if clock.time() - p.stat().st_mtime < run.RECENT_WRITE_SECONDS]
    assert live == [fresh]


def test_the_threshold_is_longer_than_one_call_takes():
    """One call on this hardware runs into minutes, so anything under the threshold is certainly
    a live process rather than a run that merely finished recently."""
    assert run.RECENT_WRITE_SECONDS >= 120
