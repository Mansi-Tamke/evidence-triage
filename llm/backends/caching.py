"""A backend wrapper that reads the cache first and stores what it fetches.

Caching lives here rather than inside each backend, so there is one definition of when a call
is skipped and one place a response is written. `ReplayBackend` is what this degenerates to
when there is nothing to fall through to.

A cache hit returns 0 for the token counts and the elapsed time, because those describe the
call that was made rather than the response, and this is not that call. Rule D6 keeps them out
of a record's identity for the same reason.
"""

from __future__ import annotations

from pathlib import Path
from typing import ClassVar

from llm import cache
from llm.backends.base import Backend, Completion
from llm.models import Params, PromptSpec, cache_key


class CachingBackend(Backend):
    name: ClassVar[str] = "caching"

    def __init__(self, inner: Backend, root: Path | None = None) -> None:
        self.inner = inner
        self._root = root
        self.hits = 0
        self.misses = 0

    @property
    def model_id(self) -> str:
        return self.inner.model_id

    @property
    def model_digest(self) -> str:
        return self.inner.model_digest

    def describe(self) -> str:
        return f"cached({self.inner.describe()})"

    def key_for(self, prompt: PromptSpec, params: Params) -> str:
        return cache_key(prompt.sha256, self.inner.model_id, self.inner.model_digest,
                         params.sha256)

    def complete(self, prompt: PromptSpec, params: Params) -> Completion:
        key = self.key_for(prompt, params)
        entry = cache.get(key, self._root)
        if entry is not None:
            self.hits += 1
            return Completion(response=entry.response, model_id=self.inner.model_id,
                              model_digest=self.inner.model_digest, from_cache=True)
        self.misses += 1
        completion = self.inner.complete(prompt, params)
        # Store under the inner backend's own reported identity, not the one it was configured
        # with: a runtime that loaded different weights than the tag suggested must not have its
        # response filed under the tag's key.
        cache.put(response=completion.response, prompt_sha256=prompt.sha256,
                  model_id=completion.model_id, model_digest=completion.model_digest,
                  params_sha256=params.sha256, root=self._root)
        return completion
