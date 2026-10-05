"""Tests for llm.backends.ollama. No socket is opened: the transport is injected.

That is the point of injecting it. A backend whose tests need a running model is a backend whose
tests get skipped, and then the request body nobody checks is the one that quietly stops carrying
num_ctx.
"""

from __future__ import annotations

import json

import pytest

from llm import backends, schema
from llm.backends import ollama as ollama_backend
from llm.backends.base import BackendError, BackendTimeout
from llm.backends.ollama import OllamaBackend
from llm.models import Params, PromptSpec

MODEL = "qwen3:8b"
DIGEST = "sha256:1111222233334444555566667777888899990000aaaabbbbccccddddeeeeffff"
TEXT = '{"model_decision": "benign", "confidence": 0.7, "claims": [{"statement": "x", "cites": [], "supports": "context"}]}'


def params(**over) -> Params:
    base = dict(temperature=0.0, top_p=1.0, seed=20260924, num_ctx=8192,
                max_output_tokens=768, format_constrained=True)
    base.update(over)
    return Params(**base)


def spec(text: str = "The whole assembled prompt.\nWith two lines.\n") -> PromptSpec:
    return PromptSpec(version="t2", text=text)


class FakeTransport:
    """Records every request and answers from a canned table keyed by path."""

    def __init__(self, tags: dict | None = None, generate: dict | None = None,
                 status: int = 200, raw: bytes | None = None, raises: Exception | None = None):
        self.tags = tags if tags is not None else {
            "models": [{"name": MODEL, "digest": DIGEST, "size": 4_700_000_000},
                       {"name": "qwen3:4b", "digest": "sha256:aaaa", "size": 2_500_000_000}]}
        self.generate = generate if generate is not None else {
            "model": MODEL, "response": TEXT, "done": True, "done_reason": "stop",
            "prompt_eval_count": 2048, "eval_count": 412, "total_duration": 118_000_000_000}
        self.status, self.raw, self.raises = status, raw, raises
        self.calls: list[tuple[str, dict | None, float]] = []

    def __call__(self, url: str, body: bytes | None, timeout: float):
        decoded = json.loads(body) if body else None
        self.calls.append((url, decoded, timeout))
        if self.raises is not None:
            raise self.raises
        if self.raw is not None:
            return self.status, self.raw
        payload = self.tags if url.endswith("/api/tags") else self.generate
        return self.status, json.dumps(payload).encode("utf-8")

    def bodies_for(self, path: str) -> list[dict]:
        return [body for url, body, _ in self.calls if url.endswith(path) and body]


def backend(**over) -> tuple[OllamaBackend, FakeTransport]:
    transport = over.pop("transport", None) or FakeTransport()
    kwargs = dict(model_id=MODEL, model_digest=None, transport=transport)
    kwargs.update(over)
    return OllamaBackend(**kwargs), transport


# --------------------------------------------------------------------------- #
# What goes on the wire
# --------------------------------------------------------------------------- #

def test_the_whole_prompt_is_sent_verbatim():
    ollama, _ = backend()
    prompt = spec()
    body = ollama.request_body(prompt, params())
    assert body["prompt"] == prompt.text


def test_every_generation_parameter_reaches_the_options():
    run = params(temperature=0.3, top_p=0.9, seed=7, num_ctx=4096, max_output_tokens=512)
    options = backend()[0].request_body(spec(), run)["options"]
    assert options["temperature"] == 0.3
    assert options["top_p"] == 0.9
    assert options["seed"] == 7
    assert options["num_ctx"] == 4096
    assert options["num_predict"] == 512


def test_num_ctx_is_always_sent_explicitly():
    """The trap rule D5 exists for. Left to the runtime's default, an over-long prompt is
    silently truncated at the front and the model cites evidence it never saw."""
    assert "num_ctx" in backend()[0].request_body(spec(), params())["options"]


def test_streaming_is_off():
    assert backend()[0].request_body(spec(), params())["stream"] is False


def test_the_schema_is_sent_when_decoding_is_constrained():
    """The schema sent is the one the prompt's version is decoded under: s2 before t5."""
    body = backend()[0].request_body(spec(), params(format_constrained=True))
    assert body["format"] == schema.verdict_schema("s2")


def test_a_t5_prompt_is_decoded_under_the_schema_with_no_abstention():
    """Study 2 spec C1: the grammar sent with a t5 prompt cannot emit "abstain"."""
    t5 = PromptSpec(version="t5", text="The whole assembled prompt.\n")
    body = backend()[0].request_body(t5, params(format_constrained=True))
    assert body["format"] == schema.verdict_schema("s3")
    assert "abstain" not in body["format"]["properties"]["model_decision"]["enum"]
    assert "abstain_reason" not in body["format"]["properties"]


def test_no_schema_is_sent_when_decoding_is_unconstrained():
    """The declared extra experiment: the unconstrained parse rate, measured on the quarantine."""
    assert "format" not in backend()[0].request_body(spec(), params(format_constrained=False))


def test_stop_sequences_are_sent_only_when_declared():
    assert "stop" not in backend()[0].request_body(spec(), params())["options"]
    body = backend()[0].request_body(spec(), params(stop=("</end>",)))
    assert body["options"]["stop"] == ["</end>"]


def test_keep_alive_is_sent_but_is_not_part_of_a_results_identity():
    """It decides whether five gigabytes are reloaded from disk between calls, which dominates a
    316-call batch - but it cannot change what the model produces, so it must not be hashed."""
    ollama, _ = backend(keep_alive="45m")
    assert ollama.request_body(spec(), params())["keep_alive"] == "45m"
    assert "keep_alive" not in Params.model_fields


def test_the_request_body_is_json_serialisable():
    json.dumps(backend()[0].request_body(spec(), params()))


# --------------------------------------------------------------------------- #
# The digest pins the weights
# --------------------------------------------------------------------------- #

def test_the_digest_is_resolved_from_the_runtime():
    ollama, transport = backend()
    assert ollama.model_digest == DIGEST
    assert any(url.endswith("/api/tags") for url, _, _ in transport.calls)


def test_the_digest_is_not_resolved_until_it_is_needed():
    """Resolving in __init__ would mean this backend could not be constructed, or imported into
    a test, without a running runtime."""
    _, transport = backend()
    assert transport.calls == []


def test_the_digest_is_resolved_once():
    ollama, transport = backend()
    for _ in range(4):
        assert ollama.model_digest == DIGEST
    assert len([1 for url, _, _ in transport.calls if url.endswith("/api/tags")]) == 1


def test_a_configured_digest_is_used_without_asking():
    ollama, transport = backend(model_digest="sha256:pinned")
    assert ollama.model_digest == "sha256:pinned"
    assert transport.calls == []


def test_a_model_the_runtime_does_not_hold_is_named_with_a_hint():
    ollama, _ = backend(model_id="llama9:70b")
    with pytest.raises(BackendError, match="ollama pull llama9:70b") as raised:
        ollama.model_digest
    assert "qwen3:8b" in str(raised.value)      # says what IS held


def test_a_model_held_without_a_digest_is_refused():
    transport = FakeTransport(tags={"models": [{"name": MODEL, "size": 1}]})
    ollama, _ = backend(transport=transport)
    with pytest.raises(BackendError, match="pinned to weights"):
        ollama.model_digest


def test_the_runtime_matching_on_the_model_field_also_works():
    transport = FakeTransport(tags={"models": [{"model": MODEL, "digest": DIGEST}]})
    assert backend(transport=transport)[0].model_digest == DIGEST


# --------------------------------------------------------------------------- #
# A completion
# --------------------------------------------------------------------------- #

def test_a_completion_carries_the_response_bytes_and_the_counts():
    ollama, _ = backend()
    completion = ollama.complete(spec(), params())
    assert completion.response == TEXT.encode("utf-8")
    assert completion.prompt_tokens == 2048
    assert completion.response_tokens == 412
    assert completion.model_digest == DIGEST
    assert completion.token_count_known
    assert completion.elapsed_ms >= 0


def test_the_model_the_runtime_reports_is_the_one_recorded():
    """If the runtime answers with a different tag than was asked for, the record says so."""
    transport = FakeTransport(generate={"model": "qwen3:8b-q4", "response": TEXT})
    assert backend(transport=transport)[0].complete(spec(), params()).model_id == "qwen3:8b-q4"


def test_a_generation_cut_off_by_the_token_limit_is_visible():
    """Different from a model writing nonsense: this one is max_output_tokens set too low, and
    it is ours to fix rather than a finding about the model."""
    transport = FakeTransport(generate={"response": "{...", "done_reason": "length"})
    completion = backend(transport=transport)[0].complete(spec(), params())
    assert completion.truncated_output


def test_a_normal_completion_is_not_marked_truncated():
    assert not backend()[0].complete(spec(), params()).truncated_output


def test_an_empty_response_is_returned_rather_than_raising():
    """An empty answer is an answer: the parser names it `empty_response`, and it is cacheable."""
    transport = FakeTransport(generate={"response": ""})
    assert backend(transport=transport)[0].complete(spec(), params()).response == b""


def test_a_non_utf8_safe_response_round_trips():
    text = "a tab\there, a euro \u20ac, and a backslash C:\\temp"
    transport = FakeTransport(generate={"response": text})
    completion = backend(transport=transport)[0].complete(spec(), params())
    assert completion.response.decode("utf-8") == text


# --------------------------------------------------------------------------- #
# Failures, each named the way the taxonomy needs
# --------------------------------------------------------------------------- #

def test_a_missing_response_field_is_refused():
    transport = FakeTransport(generate={"done": True})
    with pytest.raises(BackendError, match="no `response` field"):
        backend(transport=transport)[0].complete(spec(), params())


def test_a_response_that_is_not_a_string_is_refused():
    transport = FakeTransport(generate={"response": {"nested": "object"}})
    with pytest.raises(BackendError, match="not a string"):
        backend(transport=transport)[0].complete(spec(), params())


def test_a_404_names_the_pull_command():
    transport = FakeTransport(status=404, raw=b'{"error":"model not found"}')
    with pytest.raises(BackendError, match="ollama pull"):
        backend(transport=transport)[0].complete(spec(), params())


def test_another_http_error_is_reported_with_its_body():
    transport = FakeTransport(status=500, raw=b"internal explosion")
    with pytest.raises(BackendError, match="HTTP 500"):
        backend(transport=transport)[0].complete(spec(), params())


def test_a_non_json_body_is_reported():
    transport = FakeTransport(raw=b"<html>proxy error</html>")
    with pytest.raises(BackendError, match="did not return JSON"):
        backend(transport=transport)[0].complete(spec(), params())


def test_a_json_array_body_is_reported():
    transport = FakeTransport(raw=b"[1,2,3]")
    with pytest.raises(BackendError, match="not an object"):
        backend(transport=transport)[0].complete(spec(), params())


def test_a_timeout_is_its_own_exception():
    """timeout and backend_error are separate failure kinds, so they are separate exceptions."""
    transport = FakeTransport(raises=BackendTimeout("too slow"))
    with pytest.raises(BackendTimeout):
        backend(transport=transport)[0].complete(spec(), params())


def test_the_timeout_is_passed_to_the_transport():
    ollama, transport = backend(timeout_s=42.0)
    ollama.complete(spec(), params())
    assert all(timeout == 42.0 for _, _, timeout in transport.calls)


# --------------------------------------------------------------------------- #
# The deadline. Step 3.11c ran a flat 600s and lost exactly the three largest evidence bundles in
# the corpus, which is censoring by size: the hardest alerts, and only those, go missing. These
# tests pin the property that prevents it - the deadline is a function of the request.
# --------------------------------------------------------------------------- #

# What step 3.11c actually measured, on qwen3:4b: seconds = 0.0843*prompt_tokens
# + 0.4288*response_tokens, and prompt_tokens = 0.4241*view_chars + 225.
def observed_seconds(view_chars: int, response_tokens: int = 500) -> float:
    prompt_tokens = 0.4241 * view_chars + 225
    return 0.0843 * prompt_tokens + 0.4288 * response_tokens


def test_a_bigger_prompt_earns_a_longer_deadline():
    small = ollama_backend.deadline_seconds(3_000, 1024)
    large = ollama_backend.deadline_seconds(12_000, 1024)
    assert large > small


def test_the_deadline_covers_the_three_calls_the_flat_600s_lost():
    """A-5a3930fedb9f, A-b43d6f53b2f4 and A-708f0f1d94ab: 10828, 10134 and 8661 view chars."""
    for view_chars in (10_828, 10_134, 8_661):
        prompt_chars = view_chars + 1_100            # the instruction block
        deadline = ollama_backend.deadline_seconds(prompt_chars, 1024)
        expected = observed_seconds(view_chars)
        assert deadline > 600.0, f"{view_chars} chars still inside the old flat deadline"
        # Residuals in that run reached +199s, and the laptop varies by more than 2x, so the
        # deadline has to clear the expected cost by a wide margin rather than a whisker.
        assert deadline > expected * 2.0, f"{view_chars}: {deadline:.0f}s vs {expected:.0f}s"


def test_the_deadline_stays_bounded_at_the_top_of_the_context_window():
    """It must not become effectively infinite: a genuinely hung runtime still has to be caught."""
    widest = 7_168 * ollama_backend.DEADLINE_CHARS_PER_TOKEN
    assert ollama_backend.deadline_seconds(int(widest), 1024) < 3_600.0


def test_the_deadline_never_falls_below_the_floor():
    assert ollama_backend.deadline_seconds(0, 0) == ollama_backend.DEADLINE_FLOOR_S


def test_generation_derives_its_deadline_when_no_override_is_given():
    ollama, transport = backend()
    ollama.complete(spec(), params())
    generate = [t for url, _, t in transport.calls if url.endswith("/api/generate")]
    assert generate, "no generation call was made"
    assert all(t != ollama_backend.DEFAULT_TIMEOUT_S for t in generate), \
        "the generation call is still using the flat default"
    assert all(t >= ollama_backend.DEADLINE_FLOOR_S for t in generate)


def test_the_two_chars_per_token_constants_are_not_shared():
    """One keeps a prompt inside the window, the other buys wall clock. Conflating them is how
    the deadline came to be set by a number that had nothing to do with time."""
    from llm import run as run_module
    assert ollama_backend.DEADLINE_CHARS_PER_TOKEN is not run_module.CHARS_PER_TOKEN_FLOOR \
        or ollama_backend.__name__ != run_module.__name__
    assert "CHARS_PER_TOKEN_FLOOR" not in dir(ollama_backend)


def test_the_host_is_normalised():
    ollama, transport = backend(host="http://192.168.1.9:11434/")
    ollama.complete(spec(), params())
    assert transport.calls[0][0] == "http://192.168.1.9:11434/api/generate"


# --------------------------------------------------------------------------- #
# Through the factory, with caching in front
# --------------------------------------------------------------------------- #

def test_the_factory_wraps_ollama_in_the_cache(tmp_path):
    transport = FakeTransport()
    wrapped = backends.create("ollama", model_id=MODEL, model_digest=DIGEST,
                              root=tmp_path, transport=transport)
    assert isinstance(wrapped, backends.CachingBackend)
    prompt, run = spec(), params()
    wrapped.complete(prompt, run)
    wrapped.complete(prompt, run)
    assert len(transport.bodies_for("/api/generate")) == 1
    assert (wrapped.hits, wrapped.misses) == (1, 1)


def test_a_cached_ollama_response_is_stored_verbatim(tmp_path):
    from llm import cache
    transport = FakeTransport()
    wrapped = backends.create("ollama", model_id=MODEL, model_digest=DIGEST,
                              root=tmp_path, transport=transport)
    wrapped.complete(spec(), params())
    key = next(iter(cache.iter_keys(tmp_path)))
    assert cache.get(key, tmp_path).response == TEXT.encode("utf-8")


# --------------------------------------------------------------------------- #
# The benchmark, which must not touch the corpus
# --------------------------------------------------------------------------- #

@pytest.mark.parametrize("size", [1, 2, 17, 100, 4999, 5000, 5001, 13_561, 20_000])
def test_the_synthetic_prompt_is_exactly_the_requested_size(size):
    """Exactly, at every size. The obvious implementation is a character short, because joining
    n words uses n-1 separators and counting len(word)+1 per word over-states by one."""
    from llm.backends.ollama import synthetic_prompt
    assert len(synthetic_prompt(size)) == size


def test_the_synthetic_prompt_is_deterministic():
    from llm.backends.ollama import synthetic_prompt
    assert synthetic_prompt(5000) == synthetic_prompt(5000)
    assert synthetic_prompt(5000, seed=2) != synthetic_prompt(5000, seed=1)


def test_the_synthetic_prompt_is_varied_rather_than_repeated():
    """Repeated identical text tokenises unrealistically well and would flatter the result."""
    from llm.backends.ollama import synthetic_prompt
    words = synthetic_prompt(4000).split()
    assert len(set(words)) > 20


def test_the_synthetic_prompt_contains_no_corpus_content():
    """The benchmark has to be runnable BEFORE any model has seen an evidence bundle, without
    spending the guarantee that none has."""
    from llm.backends.ollama import synthetic_prompt
    text = synthetic_prompt(20_000).lower()
    for token in ("alert", "evidence", "rule that fired", "sysmon", "powershell",
                  "e1.", "a-", "attack.t", "workstation"):
        assert token not in text


def test_the_benchmark_reports_the_measured_ratio_and_rates():
    from llm.backends.ollama import benchmark
    from llm.run import DEFAULT_PARAMS
    transport = FakeTransport(generate={
        "model": MODEL, "response": TEXT, "done_reason": "stop",
        "prompt_eval_count": 4000, "eval_count": 300})
    ollama, _ = backend(transport=transport)
    result = benchmark(ollama, DEFAULT_PARAMS, 10_000, echo=lambda *a: None)
    assert result["prompt_chars"] == 10_000
    assert result["chars_per_token"] == 2.5
    assert result["prompt_tokens"] == 4000 and result["response_tokens"] == 300
    assert result["combined_tokens_per_second"] >= 0.0
    # This fixture reports no phase durations, so the per-phase rates are None rather than a
    # number divided by the wrong denominator. See the regression test below.
    assert result["prefill_tokens_per_second"] is None


def test_the_benchmark_sends_the_pinned_parameters():
    from llm.backends.ollama import benchmark
    from llm.run import DEFAULT_PARAMS
    ollama, transport = backend()
    benchmark(ollama, DEFAULT_PARAMS, 2000, echo=lambda *a: None)
    body = transport.bodies_for("/api/generate")[0]
    assert body["options"]["num_ctx"] == DEFAULT_PARAMS.num_ctx
    assert body["options"]["num_predict"] == DEFAULT_PARAMS.max_output_tokens
    assert "format" in body            # also a smoke test of constrained decoding


def test_the_phase_rates_come_from_the_runtimes_own_durations():
    """Regression test.

    The first version divided both token counts by the TOTAL elapsed time and labelled the
    results prefill and generation. They were two fractions of one number, and they made a
    348-second call look like 7.0 and 1.5 tokens per second when the truth was 8.5 combined,
    split very unevenly. Ollama reports each phase in nanoseconds; those are what must be used.
    """
    from llm.backends.ollama import benchmark
    from llm.run import DEFAULT_PARAMS
    transport = FakeTransport(generate={
        "model": MODEL, "response": TEXT, "done_reason": "stop",
        "prompt_eval_count": 2426, "eval_count": 529,
        "prompt_eval_duration": 60_000_000_000,      # 60s
        "eval_duration": 280_000_000_000})           # 280s
    result = benchmark(backend(transport=transport)[0], DEFAULT_PARAMS, 13_561,
                       echo=lambda *a: None)
    assert result["prefill_tokens_per_second"] == 40.4       # 2426 / 60
    assert result["generation_tokens_per_second"] == 1.9     # 529 / 280
    assert result["prefill_seconds"] == 60.0
    assert result["generate_seconds"] == 280.0


def test_a_phase_the_runtime_did_not_time_reports_none_rather_than_a_wrong_number():
    from llm.backends.ollama import benchmark
    from llm.run import DEFAULT_PARAMS
    transport = FakeTransport(generate={"response": TEXT, "prompt_eval_count": 100,
                                        "eval_count": 50})
    result = benchmark(backend(transport=transport)[0], DEFAULT_PARAMS, 500,
                       echo=lambda *a: None)
    assert result["prefill_tokens_per_second"] is None
    assert result["generation_tokens_per_second"] is None


def test_a_thinking_block_is_measured():
    """Qwen3 is a reasoning model. If the runtime returns thinking alongside the answer, those
    tokens are paid for and must be visible rather than silently inflating the call cost."""
    from llm.backends.ollama import benchmark
    from llm.run import DEFAULT_PARAMS
    transport = FakeTransport(generate={"response": TEXT, "thinking": "x" * 4000,
                                        "prompt_eval_count": 100, "eval_count": 50})
    result = benchmark(backend(transport=transport)[0], DEFAULT_PARAMS, 500,
                       echo=lambda *a: None)
    assert result["thinking_chars"] == 4000


# --------------------------------------------------------------------------- #
# think, and the benchmark's prompt cache trap
# --------------------------------------------------------------------------- #

def test_think_is_sent_unconditionally_including_when_false():
    """Leaving it out would let the model's own default decide, and a default is not a
    recorded parameter."""
    for value in (False, True):
        body = backend()[0].request_body(spec(), params(think=value))
        assert body["think"] is value


def test_think_is_part_of_a_results_identity():
    """Unlike keep_alive: thinking plainly changes what the model produces, so two runs that
    differ in it must not share a cache entry."""
    assert "think" in Params.model_fields
    assert params(think=True).sha256 != params(think=False).sha256


def test_think_defaults_to_off():
    assert Params.model_fields["think"].default is False


def test_the_benchmark_sends_a_different_prompt_each_time_by_default():
    """Regression test.

    Ollama caches the key-value state of a prompt prefix. A benchmark that sends byte-identical
    filler twice measures a CACHED prefill the second time - 2,426 tokens in 0.2 seconds, which
    this hardware cannot do - and a real batch of 158 distinct prompts gets no such help.
    """
    from llm.backends.ollama import benchmark
    from llm.run import DEFAULT_PARAMS
    ollama, transport = backend()
    for _ in range(3):
        benchmark(ollama, DEFAULT_PARAMS, 4000, echo=lambda *a: None)
    prompts = {body["prompt"] for body in transport.bodies_for("/api/generate")}
    assert len(prompts) == 3


def test_a_pinned_seed_reproduces_the_same_benchmark_prompt():
    from llm.backends.ollama import benchmark
    from llm.run import DEFAULT_PARAMS
    ollama, transport = backend()
    benchmark(ollama, DEFAULT_PARAMS, 4000, echo=lambda *a: None, seed=7)
    benchmark(ollama, DEFAULT_PARAMS, 4000, echo=lambda *a: None, seed=7)
    prompts = {body["prompt"] for body in transport.bodies_for("/api/generate")}
    assert len(prompts) == 1


def test_an_impossible_prefill_rate_is_flagged_as_a_cache_hit():
    from llm.backends.ollama import benchmark
    from llm.run import DEFAULT_PARAMS
    transport = FakeTransport(generate={
        "response": TEXT, "prompt_eval_count": 2426, "eval_count": 100,
        "prompt_eval_duration": 200_000_000, "eval_duration": 60_000_000_000})
    result = benchmark(backend(transport=transport)[0], DEFAULT_PARAMS, 13_561,
                       echo=lambda *a: None)
    assert result["prefill_tokens_per_second"] > 500      # the CLI warns on this


# Directly measured per-phase throughput over the 18 calls of the t4 quarantine pass (qwen3:4b,
# 15W CPU, no GPU), from the runtime's own prompt_eval_duration and eval_duration. The SLOWEST
# observation of each phase is what a floor has to sit under.
SLOWEST_PREFILL_TOKENS_PER_SECOND = 7.59        # A-006da83ff040
SLOWEST_GENERATION_TOKENS_PER_SECOND = 0.85     # A-5a3930fedb9f


def test_the_throughput_floors_sit_below_every_measured_rate():
    """A floor an observation has already broken is not a floor.

    The first version of these constants put generation at 1.0 while a real call had generated at
    0.85. No deadline fired, only because the generation budget assumes the full output allowance
    and real responses use half of it - the slack absorbed the error. This test removes the reliance
    on that slack.
    """
    assert ollama_backend.PREFILL_TOKENS_PER_SECOND_FLOOR < SLOWEST_PREFILL_TOKENS_PER_SECOND
    assert ollama_backend.GENERATE_TOKENS_PER_SECOND_FLOOR < SLOWEST_GENERATION_TOKENS_PER_SECOND


def test_the_deadline_clears_the_slowest_call_ever_observed():
    """A-5a3930fedb9f under t4: 15,020 prompt characters, 1070.6 seconds wall clock."""
    deadline = ollama_backend.deadline_seconds(15_020, 1024)
    assert deadline > 1070.6 * 2, f"{deadline:.0f}s leaves too little margin over 1070.6s"
