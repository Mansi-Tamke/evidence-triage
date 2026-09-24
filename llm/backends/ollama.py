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
DEFAULT_TIMEOUT_S = 600.0        # CPU inference on a laptop; measured for real at step 3.10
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


class OllamaBackend(Backend):
    name: ClassVar[str] = "ollama"

    def __init__(self, model_id: str, model_digest: str | None = None, *,
                 host: str = DEFAULT_HOST, timeout_s: float = DEFAULT_TIMEOUT_S,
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

    def _get_json(self, path: str, body: dict | None = None) -> dict:
        payload = json.dumps(body).encode("utf-8") if body is not None else None
        status, raw = self._transport(f"{self.host}{path}", payload, self.timeout_s)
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
        if params.format_constrained:
            body["format"] = schema.verdict_schema()
        return body

    def complete(self, prompt: PromptSpec, params: Params) -> Completion:
        started = time.monotonic()
        payload = self._get_json("/api/generate", self.request_body(prompt, params))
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
        return Completion(
            response=text.encode("utf-8"),
            model_id=str(reported) if reported else self._model_id,
            model_digest=self.model_digest,
            prompt_tokens=int(payload.get("prompt_eval_count") or 0),
            response_tokens=int(payload.get("eval_count") or 0),
            elapsed_ms=elapsed_ms,
            done_reason=str(payload.get("done_reason") or ""),
        )


# --------------------------------------------------------------------------- #
# CLI:  python -m llm backend --model <tag>
# --------------------------------------------------------------------------- #

def run(model: str | None = None, host: str = DEFAULT_HOST) -> int:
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
    print(f"RESULT: {model} resolves to {digest[:32]}")
    return 0
