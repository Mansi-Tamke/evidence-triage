"""The model interface. One method, and a result that carries everything a record needs.

Every backend is interchangeable behind `complete()`, which is what lets the same run harness
drive a local model, a hosted one, or nothing at all (the replay backend). A backend's job is
narrow on purpose: send a prompt, return the bytes that came back, and report what it used. It
does not parse, does not retry, does not cache, and does not judge.

WHAT A BACKEND MUST REPORT, AND WHY
-----------------------------------
`model_digest` is not decoration. A model tag like `qwen3:8b` is a moving target - the same tag
can be re-pointed at different weights - so the digest the runtime reports for the weights it
actually loaded is what pins a result. It is part of the cache key for the same reason.

`prompt_tokens` is how rule D5's second check is possible. A local runtime asked for a prompt
longer than its context window does not refuse; it drops the front of the prompt and answers.
The count it reports afterwards is the only evidence, so a backend that cannot report one
returns 0 and the harness treats that as "unverifiable" rather than "fine".
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass
from typing import ClassVar

from llm.models import Params, PromptSpec


class BackendError(RuntimeError):
    """The backend could not produce a response. Becomes a `backend_error` failure."""


class BackendTimeout(BackendError):
    """The call exceeded its deadline. Becomes a `timeout` failure."""


class CacheMiss(BackendError):
    """A replay backend was asked for something it does not hold.

    Its own class because it means something different from every other backend failure: not
    that a model was unreachable, but that this run needs a call that has never been made. A
    replay backend must never paper over one.
    """


@dataclass(frozen=True)
class Completion:
    """What came back, and what produced it."""

    response: bytes
    model_id: str
    model_digest: str
    prompt_tokens: int = 0      # 0 means the backend could not report one
    response_tokens: int = 0
    elapsed_ms: int = 0
    # Why the runtime stopped generating, in its own words, or "" if it does not say.
    # "length" means the token limit was reached, which is the difference between a response
    # that did not parse because the model wrote nonsense and one that did not parse because
    # it was cut off mid-object. The first is a finding about the model; the second is
    # max_output_tokens set too low, and is ours to fix.
    done_reason: str = ""
    # The two phases, separately, when the runtime reports them. Prefill is compute-bound and
    # generation is memory-bandwidth-bound, so on a laptop they differ by an order of magnitude
    # and one combined figure hides which of them a long call was actually spent in.
    prefill_ms: int = 0
    generate_ms: int = 0
    thinking_chars: int = 0
    # True when these bytes came from the response cache and no model ran. The distinction is not
    # visible in the timings - a cache hit reports zeros, and so would a runtime that declined to
    # report - so it is stated rather than inferred.
    from_cache: bool = False

    @property
    def token_count_known(self) -> bool:
        """Rule D5's post-call check needs a real count; 0 means it cannot be run."""
        return self.prompt_tokens > 0

    @property
    def truncated_output(self) -> bool:
        """The runtime stopped because it ran out of output budget, not because it finished."""
        return self.done_reason == "length"


class Backend(ABC):
    """Send one prompt, return one response. Nothing else."""

    name: ClassVar[str]

    @property
    @abstractmethod
    def model_id(self) -> str:
        """The tag a run record stores, e.g. a model name and size."""

    @property
    @abstractmethod
    def model_digest(self) -> str:
        """The digest of the weights actually loaded. Part of the cache key."""

    @abstractmethod
    def complete(self, prompt: PromptSpec, params: Params) -> Completion:
        """Raises BackendError or BackendTimeout; never returns a partial result."""

    def describe(self) -> str:
        return f"{self.name}:{self.model_id}@{self.model_digest[:19]}"
