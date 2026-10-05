"""The Ollama backend. A local model over HTTP, on the machine this runs on.

NO NEW DEPENDENCY
-----------------
`urllib.request` from the standard library, not `requests` or `httpx`. One fewer pinned version
in a project whose whole argument is that its results can be reproduced, and one fewer thing
that has to still exist in two years for a reader to re-run this.

WHAT IS SENT
------------
`POST /api/generate`, `stream: false`, the whole assembled prompt in the `prompt` field, and
`format` set to the schema from `llm/schema.py` when constrained decoding is on. Every
generation setting comes from `Params`, which is hashed into the cache key, so nothing that
changes the output can fail to change the identity of the result.

`keep_alive` is deliberately NOT in `Params`. It controls how long the runtime keeps the weights
in memory between calls, which matters enormously for a 316-call batch - reloading five gigabytes
from disk each time would dominate the run - but it cannot change what the model produces, so it
is a backend option rather than part of a result's identity.

THE TEMPLATE, STATED HONESTLY
-----------------------------
Ollama applies the model's own chat template to the prompt before tokenising it. So
`prompt_sha256` identifies OUR input exactly, and not the token sequence the model saw. That is
not a gap that can be closed from here, and the thing that pins the template is `model_digest`:
the same digest implies the same template. Worth stating in the datasheet rather than leaving a
reader to assume the hash covers more than it does.

WHY THE DIGEST IS RESOLVED LAZILY
---------------------------------
A model tag is a moving target - the same `qwen3:8b` can be re-pointed at different weights - so
what pins a result is the digest the runtime reports for the weights it actually holds, read from
`GET /api/tags`. That is a network call, and doing it in `__init__` would mean this backend could
not be constructed, or even imported into a test, without a running Ollama. So it happens on
first use and is then remembered.

THIS BACKEND DOES NOT JUDGE
---------------------------
It reports `prompt_tokens` and `done_reason` and stops there. Rule D5's post-call check - was the
prompt silently truncated - belongs to the run harness, which is the component that knows what
to do about it. A backend that decided for itself would be making a measurement decision inside
a component nobody is measuring.
"""

from __future__ import annotations

import json
import time
import urllib.error
import urllib.request
from typing import Callable, ClassVar

from llm import schema
from llm.backends.base import Backend, BackendError, BackendTimeout, Completion
from llm.models import Params, PromptSpec

DEFAULT_HOST = "http://127.0.0.1:11434"
# The HTTP deadline. A flat 600s censored by SIZE: at step 3.11c the three largest evidence
# bundles in the corpus - and only those three - timed out, which would have quietly dropped the
# hardest alerts out of every downstream number. A deadline must be derived from the work the
# request actually asks for, never fixed.
#
# Measured DIRECTLY, per phase, over the 18 calls of the t4 quarantine pass - the first run whose
# records keep prompt_eval_duration and eval_duration rather than one wall-clock total (rule D10):
#     prefill     min  7.59  median 14.40  max 24.42  tokens/second
#     generation  min  0.85  median  1.97  max  3.64  tokens/second
#
# The earlier floors here were 6.0 and 1.0, derived from a least-squares fit of total seconds on
# token counts, which claimed 11.9 and 2.3. Direct measurement contradicts both: the fit overstated
# prefill throughput by 1.6x, and - the part that matters - GENERATION FELL BELOW ITS OWN FLOOR on
# A-5a3930fedb9f at 0.85 tokens/second. No deadline fired, because the generation budget assumes the
# full 1024-token output allowance while actual responses run 344-525 tokens, so the slack absorbed
# it. That is luck, not design: a floor an observation has already broken is not a floor.
#
# Both are now set below every observation with margin. Note also that prefill throughput DEGRADES
# with prompt length - the two slowest prefills, 7.59 and 7.69, are the two longest prompts - so cost
# is super-linear in prompt size and extrapolating past the corpus maximum would be unsafe.
PREFILL_TOKENS_PER_SECOND_FLOOR = 5.0
GENERATE_TOKENS_PER_SECOND_FLOOR = 0.6
# Characters per token for the deadline only. Deliberately NOT the context-budget floor in
# llm/run.py: that one keeps a prompt inside the window, this one buys wall clock. They are
# different measurements and sharing a constant would conflate them. Measured density on the
# evidence prompts is 2.36 chars/token; 2.0 over-states the token count, lengthening the deadline.
DEADLINE_CHARS_PER_TOKEN = 2.0
DEADLINE_FLOOR_S = 180.0
DEFAULT_TIMEOUT_S = 600.0        # metadata calls (/api/tags) only; generation derives its own
DEFAULT_KEEP_ALIVE = "30m"

# (url, body or None, timeout) -> (status, response bytes). Injected so the tests never open a
# socket, and so a different client can be substituted without touching this file.
Transport = Callable[[str, bytes | None, float], tuple[int, bytes]]


def urllib_transport(url: str, body: bytes | None, timeout: float) -> tuple[int, bytes]:
    request = urllib.request.Request(
        url, data=body, method="POST" if body is not None else "GET",
        headers={"Content-Type": "application/json"} if body is not None else {})
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            return response.status, response.read()
    except urllib.error.HTTPError as exc:          # a status, with a body worth reading
        return exc.code, exc.read()
    except TimeoutError as exc:
        raise BackendTimeout(f"no response from {url} within {timeout:g}s") from exc
    except urllib.error.URLError as exc:
        reason = getattr(exc, "reason", exc)
        if isinstance(reason, TimeoutError):
            raise BackendTimeout(f"no response from {url} within {timeout:g}s") from exc
        raise BackendError(
            f"cannot reach {url}: {reason}. Is Ollama running? "
            f"`ollama serve` starts it, and `ollama list` shows the models it holds.") from exc


def deadline_seconds(prompt_chars: int, max_output_tokens: int) -> float:
    """How long this one request may run before it is called hung, derived from its own size.

    Both phases are budgeted because they scale on different things: prefill on how much prompt
    there is to read, generation on how many tokens the request permits the model to write.
    """
    prefill = (prompt_chars / DEADLINE_CHARS_PER_TOKEN) / PREFILL_TOKENS_PER_SECOND_FLOOR
    generate = max_output_tokens / GENERATE_TOKENS_PER_SECOND_FLOOR
    return max(DEADLINE_FLOOR_S, prefill + generate)


class OllamaBackend(Backend):
    name: ClassVar[str] = "ollama"

    def __init__(self, model_id: str, model_digest: str | None = None, *,
                 host: str = DEFAULT_HOST, timeout_s: float | None = None,
                 keep_alive: str = DEFAULT_KEEP_ALIVE,
                 transport: Transport | None = None) -> None:
        self._model_id = model_id
        self._model_digest = model_digest or None
        self.host = host.rstrip("/")
        self.timeout_s = timeout_s
        self.keep_alive = keep_alive
        self._transport: Transport = transport or urllib_transport

    # ----------------------------------------------------------------- #
    # Identity
    # ----------------------------------------------------------------- #

    @property
    def model_id(self) -> str:
        return self._model_id

    @property
    def model_digest(self) -> str:
        if self._model_digest is None:
            self._model_digest = self._resolve_digest()
        return self._model_digest

    def _get_json(self, path: str, body: dict | None = None,
                  timeout_s: float | None = None) -> dict:
        payload = json.dumps(body).encode("utf-8") if body is not None else None
        # An explicit timeout_s on the backend is a flat override for every call, including the
        # metadata ones. Left unset, a generation call passes its own derived deadline and a
        # metadata call falls back to the fixed default.
        effective = self.timeout_s if self.timeout_s is not None else (
            timeout_s if timeout_s is not None else DEFAULT_TIMEOUT_S)
        status, raw = self._transport(f"{self.host}{path}", payload, effective)
        if status == 404:
            raise BackendError(
                f"{path} returned 404 for model {self._model_id!r}. "
                f"`ollama pull {self._model_id}` fetches it; `ollama list` shows what is held.")
        if status >= 400:
            raise BackendError(f"{path} returned HTTP {status}: {raw[:200]!r}")
        try:
            decoded = json.loads(raw)
        except (json.JSONDecodeError, UnicodeDecodeError) as exc:
            raise BackendError(f"{path} did not return JSON: {raw[:200]!r}") from exc
        if not isinstance(decoded, dict):
            raise BackendError(f"{path} returned a JSON {type(decoded).__name__}, not an object")
        return decoded

    def available_models(self) -> list[dict]:
        """Every model the runtime holds, with its digest and size."""
        return list(self._get_json("/api/tags").get("models") or [])

    def _resolve_digest(self) -> str:
        """The digest of the weights behind this tag, as the runtime reports them."""
        models = self.available_models()
        for entry in models:
            if entry.get("name") == self._model_id or entry.get("model") == self._model_id:
                digest = entry.get("digest")
                if not digest:
                    raise BackendError(f"{self._model_id!r} is held but reports no digest; "
                                       f"without one a result cannot be pinned to weights")
                return str(digest)
        held = ", ".join(sorted(str(e.get("name")) for e in models)) or "none"
        raise BackendError(f"{self._model_id!r} is not held by the runtime at {self.host}. "
                           f"Held: {held}. `ollama pull {self._model_id}` fetches it.")

    # ----------------------------------------------------------------- #
    # Generation
    # ----------------------------------------------------------------- #

    def request_body(self, prompt: PromptSpec, params: Params) -> dict:
        """Exactly what goes on the wire. Separate from complete() so a test can read it."""
        body: dict = {
            "model": self._model_id,
            "prompt": prompt.text,
            "stream": False,
            "keep_alive": self.keep_alive,
            "options": {
                "temperature": params.temperature,
                "top_p": params.top_p,
                "seed": params.seed,
                "num_ctx": params.num_ctx,
                "num_predict": params.max_output_tokens,
            },
        }
        if params.stop:
            body["options"]["stop"] = list(params.stop)
        # Sent unconditionally, including when false: leaving it out would let the model's own
        # default decide, and a default is not a recorded parameter.
        body["think"] = params.think
        if params.format_constrained:
            # The schema this prompt version is decoded under (s2 for Study 1, s3 for Study 2).
            body["format"] = schema.verdict_schema(schema.schema_version_for(prompt.version))
        return body

    def complete(self, prompt: PromptSpec, params: Params) -> Completion:
        started = time.monotonic()
        deadline = deadline_seconds(len(prompt.text), params.max_output_tokens)
        payload = self._get_json("/api/generate", self.request_body(prompt, params), deadline)
        elapsed_ms = int((time.monotonic() - started) * 1000)

        if "response" not in payload:
            raise BackendError(f"/api/generate returned no `response` field; keys: "
                               f"{sorted(payload)}")
        text = payload["response"]
        if not isinstance(text, str):
            raise BackendError(f"`response` is a {type(text).__name__}, not a string")

        # Stored as the model's own UTF-8 bytes. The runtime hands back a decoded string, so
        # this is the closest thing to verbatim available on this path, and it is what the
        # response digest covers.
        reported = payload.get("model")
        # Ollama reports nanosecond durations per phase. Using them instead of one wall-clock
        # figure is the difference between knowing a call was slow and knowing WHY: prefill is
        # compute-bound, generation is memory-bandwidth-bound, and on a 15W laptop the second is
        # an order of magnitude slower per token than the first.
        thinking = payload.get("thinking") or ""
        return Completion(
            response=text.encode("utf-8"),
            model_id=str(reported) if reported else self._model_id,
            model_digest=self.model_digest,
            prompt_tokens=int(payload.get("prompt_eval_count") or 0),
            response_tokens=int(payload.get("eval_count") or 0),
            elapsed_ms=elapsed_ms,
            done_reason=str(payload.get("done_reason") or ""),
            prefill_ms=int((payload.get("prompt_eval_duration") or 0) / 1e6),
            generate_ms=int((payload.get("eval_duration") or 0) / 1e6),
            thinking_chars=len(thinking) if isinstance(thinking, str) else 0,
        )


# --------------------------------------------------------------------------- #
# Benchmarking, without touching the corpus
# --------------------------------------------------------------------------- #

# Filler words for a synthetic prompt. Ordinary English, deliberately nothing like an alert:
# the point of this benchmark is to measure the machine, and it must be possible to run it
# before any model has seen an evidence bundle without spending the guarantee that none has.
# Repeated identical text would tokenise unrealistically well and flatter the result, so the
# filler is drawn pseudo-randomly from a fixed list with a fixed seed - varied, and the same
# every time it is run.
_FILLER = (
    "the quick brown fox jumps over a lazy dog while several distant bells ring across an "
    "open field where farmers gather early and speak quietly about weather prices and the "
    "long summer that followed a difficult winter in which very little grew at all").split()


def synthetic_prompt(chars: int, seed: int = 1) -> str:
    """Pseudo-random filler of exactly `chars` characters. Deterministic for a given seed.

    The length arithmetic is spelled out because the obvious version is wrong: joining n words
    with single spaces produces n-1 separators, not n, so counting len(word)+1 per word
    over-states by one and the result comes back a character short.
    """
    import random
    rng = random.Random(seed)
    words: list[str] = []
    total = 0                      # characters in the words themselves
    while total + max(len(words) - 1, 0) < chars:
        word = rng.choice(_FILLER)
        words.append(word)
        total += len(word)
    return " ".join(words)[:chars]


def benchmark(backend: "OllamaBackend", params: Params, chars: int, echo=print,
              seed: int | None = None) -> dict:
    """One generation over synthetic filler, reporting what the machine actually does.

    Doubles as a smoke test of constrained decoding: with `format` set, a model that honours it
    returns a schema-valid verdict about nonsense, and one that ignores it returns prose. Better
    to discover which before spending ten hours.
    """
    # A DIFFERENT prompt each time unless a seed is pinned. Ollama caches the key-value state
    # of a prompt prefix, so a benchmark that sends byte-identical filler twice measures a cached
    # prefill the second time - 2,426 tokens in 0.2 seconds, or 13,043 tokens per second, which
    # this machine cannot do. A real batch has 158 distinct prompts and gets no such help, so
    # the default has to be a fresh one.
    if seed is None:
        import time as _time
        seed = _time.time_ns() % 1_000_000
    text = synthetic_prompt(chars, seed=seed)
    spec = PromptSpec(version="benchmark", text=text)
    echo(f"  sending {len(text):,} characters of synthetic filler, seed {seed} "
         f"(no alert, no bundle, no corpus)")
    completion = backend.complete(spec, params)
    seconds = completion.elapsed_ms / 1000 or 1e-9

    def rate(tokens: int, milliseconds: int) -> float | None:
        """Tokens per second for ONE phase, or None when the runtime did not time that phase.

        The first version of this divided both token counts by the TOTAL elapsed time and
        labelled the results "prefill" and "generation". They were two fractions of one number,
        and they made a 348-second call look like 7.0 and 1.5 tokens per second when the truth
        was 8.5 combined split very unevenly between the phases. Returning None rather than a
        number computed from the wrong denominator is the point.
        """
        if not tokens or milliseconds <= 0:
            return None
        return round(tokens / (milliseconds / 1000), 1)

    return {
        "prompt_chars": len(text),
        "prompt_tokens": completion.prompt_tokens,
        "response_tokens": completion.response_tokens,
        "seconds": round(seconds, 1),
        "prefill_seconds": round(completion.prefill_ms / 1000, 1),
        "generate_seconds": round(completion.generate_ms / 1000, 1),
        "chars_per_token": round(len(text) / completion.prompt_tokens, 2)
        if completion.prompt_tokens else None,
        "combined_tokens_per_second": round(
            (completion.prompt_tokens + completion.response_tokens) / seconds, 1),
        "prefill_tokens_per_second": rate(completion.prompt_tokens, completion.prefill_ms),
        "generation_tokens_per_second": rate(completion.response_tokens, completion.generate_ms),
        "thinking_chars": completion.thinking_chars,
        "done_reason": completion.done_reason,
        "response_head": completion.response[:120].decode("utf-8", "replace"),
    }


# --------------------------------------------------------------------------- #
# CLI:  python -m llm backend --model <tag>
# --------------------------------------------------------------------------- #

def run(model: str | None = None, host: str = DEFAULT_HOST,
        bench: bool = False, chars: int = 13_561) -> int:
    """Probe the runtime. Lists what it holds and resolves a digest. Generates nothing."""
    backend = OllamaBackend(model_id=model or "", host=host)
    print(f"llm backend  (ollama at {backend.host})")
    try:
        models = backend.available_models()
    except BackendError as exc:
        print(f"  [FAIL] {exc}")
        return 1
    if not models:
        print("  [FAIL] the runtime holds no models - `ollama pull <tag>` first")
        return 1
    print(f"  {'tag':<28} {'size':>10}  digest")
    for entry in sorted(models, key=lambda e: str(e.get("name"))):
        size = int(entry.get("size") or 0)
        print(f"  {str(entry.get('name')):<28} {size / 1e9:>8.1f}GB  "
              f"{str(entry.get('digest'))[:16]}")
    if not model:
        print("RESULT: pass --model <tag> to resolve one digest")
        return 0
    try:
        digest = backend.model_digest
    except BackendError as exc:
        print(f"  [FAIL] {exc}")
        return 1
    print(f"  {model} resolves to {digest[:32]}")
    if not bench:
        print("RESULT: pass --benchmark to measure throughput on synthetic filler")
        return 0

    from llm.run import DEFAULT_PARAMS, prompt_budget
    print(f"  benchmark  num_ctx {DEFAULT_PARAMS.num_ctx}, "
          f"num_predict {DEFAULT_PARAMS.max_output_tokens}, "
          f"format {'constrained' if DEFAULT_PARAMS.format_constrained else 'free'}, "
          f"think {DEFAULT_PARAMS.think}")
    try:
        result = benchmark(backend, DEFAULT_PARAMS, chars)
    except BackendError as exc:
        print(f"  [FAIL] {exc}")
        return 1

    for label, key in (("prompt chars", "prompt_chars"),
                       ("prompt tokens", "prompt_tokens"),
                       ("chars per token", "chars_per_token"),
                       ("response tokens", "response_tokens"),
                       ("thinking chars", "thinking_chars"),
                       ("total seconds", "seconds"),
                       ("  prefill seconds", "prefill_seconds"),
                       ("  generate seconds", "generate_seconds"),
                       ("prefill tok/s", "prefill_tokens_per_second"),
                       ("generation tok/s", "generation_tokens_per_second"),
                       ("combined tok/s", "combined_tokens_per_second"),
                       ("done reason", "done_reason")):
        print(f"  {label:<20} {result[key]}")
    print(f"  response begins      {result['response_head']!r}")

    seconds = result["seconds"]
    print(f"  --> one call at this size costs about {seconds:.0f}s")
    print(f"  --> 316 calls (158 alerts x 2 views) is about {316 * seconds / 3600:.1f} hours")
    print(f"      this is the WORST case: the median evidence prompt is about half this size")
    if result["thinking_chars"]:
        print(f"  [WARN] the runtime returned {result['thinking_chars']} characters of thinking "
              f"even with think={DEFAULT_PARAMS.think}; those tokens are paid for and reach "
              f"neither the verdict nor the record")
    if result["prefill_tokens_per_second"] and result["prefill_tokens_per_second"] > 500:
        print(f"  [WARN] {result['prefill_tokens_per_second']} prefill tok/s is not possible on "
              f"a CPU; the prompt prefix was served from the runtime's cache, so this figure "
              f"under-states what a batch of distinct prompts will cost")
    if result["chars_per_token"] and result["chars_per_token"] < 2.5:
        print(f"  [WARN] {result['chars_per_token']} chars/token is below the "
              f"{2.5} floor llm/run.py assumes; rule D5's pre-call estimate would "
              f"under-state and must be lowered")
    budget = prompt_budget(DEFAULT_PARAMS)
    if result["prompt_tokens"] > budget:
        print(f"  [WARN] {result['prompt_tokens']} prompt tokens is over the {budget} budget, "
              f"so this benchmark prompt was itself truncated")
    print("RESULT: measured on synthetic filler; no evidence bundle was involved")
    return 0
