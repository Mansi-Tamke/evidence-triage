"""Backends, behind one interface.

`ollama` is imported lazily, so `replay` works in an environment with no HTTP client installed
and the test suite never needs a running model.
"""

from __future__ import annotations

from pathlib import Path

from llm.backends.base import (
    Backend,
    BackendError,
    BackendTimeout,
    CacheMiss,
    Completion,
)
from llm.backends.caching import CachingBackend
from llm.backends.replay import ReplayBackend

NAMES: tuple[str, ...] = ("replay", "ollama")


def create(name: str, *, model_id: str, model_digest: str,
           root: Path | None = None, **options) -> Backend:
    """A backend by name, wrapped so every live call is cached (rule D2).

    `replay` is not wrapped: it already reads only the cache, and wrapping it would add a
    second lookup that can only ever agree with the first.
    """
    if name == "replay":
        return ReplayBackend(model_id=model_id, model_digest=model_digest, root=root)
    if name == "ollama":
        from llm.backends.ollama import OllamaBackend      # step 3.8b
        return CachingBackend(
            OllamaBackend(model_id=model_id, model_digest=model_digest, **options), root=root)
    raise ValueError(f"unknown backend {name!r}; known: {', '.join(NAMES)}")


__all__ = ["Backend", "BackendError", "BackendTimeout", "CacheMiss", "Completion",
           "CachingBackend", "ReplayBackend", "NAMES", "create"]
