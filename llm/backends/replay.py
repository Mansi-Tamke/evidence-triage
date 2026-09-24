"""A backend that only reads the cache. Rule D7.

This is what makes the rest of Module 3 testable and re-derivable: the whole pipeline runs, the
whole test suite passes, and every reported number is reproduced, with no Ollama running, no
network, and no cost. It is also how a reader of the write-up checks the results without owning
the model.

It never fabricates. A key it does not hold raises `CacheMiss`, which is deliberately not the
same as `BackendError`: a miss does not mean a model was unreachable, it means this run needs a
call that has never been made. Silently returning something plausible would make every
downstream check meaningless, so the one thing this backend must never do is succeed quietly.
"""

from __future__ import annotations

from pathlib import Path
from typing import ClassVar

from llm import cache
from llm.backends.base import Backend, CacheMiss, Completion
from llm.models import Params, PromptSpec, cache_key


class ReplayBackend(Backend):
    name: ClassVar[str] = "replay"

    def __init__(self, model_id: str, model_digest: str, root: Path | None = None) -> None:
        self._model_id = model_id
        self._model_digest = model_digest
        self._root = root

    @property
    def model_id(self) -> str:
        return self._model_id

    @property
    def model_digest(self) -> str:
        return self._model_digest

    def complete(self, prompt: PromptSpec, params: Params) -> Completion:
        key = cache_key(prompt.sha256, self._model_id, self._model_digest, params.sha256)
        entry = cache.get(key, self._root)
        if entry is None:
            raise CacheMiss(
                f"{key[:12]}: nothing cached for prompt {prompt.sha256[:12]} under "
                f"{self.describe()}. Replay does not call a model, so this run needs a pass "
                f"with a live backend first.")
        # Timings and token counts are not stored: they are properties of the call that was
        # made, not of the response, and rule D6 keeps them outside a record's identity anyway.
        # Reporting 0 rather than inventing a plausible number keeps D5's post-call check
        # honestly unavailable on a replay rather than falsely satisfied.
        return Completion(response=entry.response, model_id=self._model_id,
                          model_digest=self._model_digest)
