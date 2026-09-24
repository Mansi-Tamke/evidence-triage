"""Tests for llm.backends - the interface, the replay backend and the caching wrapper.

No model and no network anywhere. A fake backend stands in for a live one, which is exactly the
arrangement rule D7 exists to make possible.
"""

from __future__ import annotations

from typing import ClassVar

import pytest

from llm import backends, cache, prompt
from llm.backends.base import Backend, BackendError, BackendTimeout, CacheMiss, Completion
from llm.models import Configuration, Params, PromptSpec, cache_key

MODEL = "qwen3:8b"
DIGEST = "sha256:0123456789abcdef"
RESPONSE = b'{"model_decision": "benign", "confidence": 0.7, "claims": []}'


def params(**over) -> Params:
    base = dict(temperature=0.0, top_p=1.0, seed=20260924, num_ctx=8192,
                max_output_tokens=768, format_constrained=True)
    base.update(over)
    return Params(**base)


def spec(text: str = "Some prompt text.\n") -> PromptSpec:
    return PromptSpec(version="t2", text=text)


class FakeBackend(Backend):
    """Stands in for a live model. Counts its calls, so a cache hit is observable."""

    name: ClassVar[str] = "fake"

    def __init__(self, response: bytes = RESPONSE, model_id: str = MODEL,
                 model_digest: str = DIGEST, raises: Exception | None = None,
                 prompt_tokens: int = 1600) -> None:
        self._response, self._id, self._digest = response, model_id, model_digest
        self._raises, self._prompt_tokens = raises, prompt_tokens
        self.calls = 0

    @property
    def model_id(self) -> str:
        return self._id

    @property
    def model_digest(self) -> str:
        return self._digest

    def complete(self, prompt_spec: PromptSpec, run_params: Params) -> Completion:
        self.calls += 1
        if self._raises is not None:
            raise self._raises
        return Completion(response=self._response, model_id=self._id,
                          model_digest=self._digest, prompt_tokens=self._prompt_tokens,
                          response_tokens=400, elapsed_ms=118_000)


# --------------------------------------------------------------------------- #
# The interface
# --------------------------------------------------------------------------- #

def test_a_backend_must_implement_the_whole_interface():
    class Incomplete(Backend):
        name = "incomplete"
    with pytest.raises(TypeError):
        Incomplete()


def test_the_error_hierarchy_is_what_the_taxonomy_needs():
    """timeout and backend_error are separate failure kinds, so their exceptions are too, and
    a CacheMiss is neither: it means a call has never been made, not that a model failed."""
    assert issubclass(BackendTimeout, BackendError)
    assert issubclass(CacheMiss, BackendError)
    assert not issubclass(BackendTimeout, CacheMiss)


def test_a_completion_reports_whether_its_token_count_is_usable():
    assert Completion(response=b"x", model_id=MODEL, model_digest=DIGEST,
                      prompt_tokens=1600).token_count_known
    assert not Completion(response=b"x", model_id=MODEL, model_digest=DIGEST).token_count_known


def test_describe_names_the_model_and_its_digest():
    assert FakeBackend().describe() == f"fake:{MODEL}@{DIGEST[:19]}"


# --------------------------------------------------------------------------- #
# Replay: rule D7
# --------------------------------------------------------------------------- #

def test_replay_returns_a_cached_response(tmp_path):
    p, run = spec(), params()
    cache.put(response=RESPONSE, prompt_sha256=p.sha256, model_id=MODEL,
              model_digest=DIGEST, params_sha256=run.sha256, root=tmp_path)
    backend = backends.ReplayBackend(MODEL, DIGEST, root=tmp_path)
    assert backend.complete(p, run).response == RESPONSE


def test_replay_raises_rather_than_inventing(tmp_path):
    """The one thing this backend must never do is succeed quietly."""
    backend = backends.ReplayBackend(MODEL, DIGEST, root=tmp_path)
    with pytest.raises(CacheMiss, match="does not call a model"):
        backend.complete(spec(), params())


def test_replay_reports_no_token_count(tmp_path):
    """Reporting 0 rather than a plausible number keeps rule D5's post-call check honestly
    unavailable on a replay rather than falsely satisfied."""
    p, run = spec(), params()
    cache.put(response=RESPONSE, prompt_sha256=p.sha256, model_id=MODEL,
              model_digest=DIGEST, params_sha256=run.sha256, root=tmp_path)
    completion = backends.ReplayBackend(MODEL, DIGEST, root=tmp_path).complete(p, run)
    assert not completion.token_count_known
    assert completion.elapsed_ms == 0


def test_replay_misses_when_any_key_input_differs(tmp_path):
    p, run = spec(), params()
    cache.put(response=RESPONSE, prompt_sha256=p.sha256, model_id=MODEL,
              model_digest=DIGEST, params_sha256=run.sha256, root=tmp_path)
    for backend, other, label in (
            (backends.ReplayBackend("other:4b", DIGEST, root=tmp_path), (p, run), "model"),
            (backends.ReplayBackend(MODEL, "sha256:zzz", root=tmp_path), (p, run), "digest"),
            (backends.ReplayBackend(MODEL, DIGEST, root=tmp_path),
             (spec("different text\n"), run), "prompt"),
            (backends.ReplayBackend(MODEL, DIGEST, root=tmp_path),
             (p, params(temperature=0.7)), "params")):
        with pytest.raises(CacheMiss):
            backend.complete(*other)


# --------------------------------------------------------------------------- #
# The caching wrapper
# --------------------------------------------------------------------------- #

def test_the_first_call_goes_through_and_the_second_does_not(tmp_path):
    inner = FakeBackend()
    wrapped = backends.CachingBackend(inner, root=tmp_path)
    p, run = spec(), params()
    first = wrapped.complete(p, run)
    second = wrapped.complete(p, run)
    assert inner.calls == 1
    assert (wrapped.hits, wrapped.misses) == (1, 1)
    assert first.response == second.response == RESPONSE


def test_a_cached_call_is_stored_under_the_expected_key(tmp_path):
    inner = FakeBackend()
    wrapped = backends.CachingBackend(inner, root=tmp_path)
    p, run = spec(), params()
    wrapped.complete(p, run)
    expected = cache_key(p.sha256, MODEL, DIGEST, run.sha256)
    assert wrapped.key_for(p, run) == expected
    assert cache.get(expected, tmp_path).response == RESPONSE


def test_the_response_is_filed_under_what_the_backend_actually_loaded(tmp_path):
    """A runtime that loaded different weights than the tag suggested must not have its
    response filed under the tag's key, or a later run would be served the wrong answer."""
    inner = FakeBackend(model_digest="sha256:actually-something-else")
    wrapped = backends.CachingBackend(inner, root=tmp_path)
    p, run = spec(), params()
    wrapped.complete(p, run)
    stored = next(iter(cache.iter_keys(tmp_path)))
    assert stored == cache_key(p.sha256, MODEL, "sha256:actually-something-else", run.sha256)


def test_a_failing_inner_backend_caches_nothing(tmp_path):
    wrapped = backends.CachingBackend(FakeBackend(raises=BackendTimeout("too slow")),
                                      root=tmp_path)
    with pytest.raises(BackendTimeout):
        wrapped.complete(spec(), params())
    assert list(cache.iter_keys(tmp_path)) == []


def test_the_three_evidence_configurations_share_one_call(tmp_path):
    """Specification section 7.2, end to end through the backend.

    The three configurations are given a byte-identical prompt, so with caching in front of the
    model there must be exactly ONE call for all three - not three. This is the property that
    turns 632 model calls into 316.
    """
    view = "ALERT\n  id  A-1\n\nEVIDENCE\nE1. Something.\n"
    inner = FakeBackend()
    wrapped = backends.CachingBackend(inner, root=tmp_path)
    run = params()
    for configuration in (Configuration.EVIDENCE, Configuration.VERIFIED, Configuration.FULL):
        wrapped.complete(prompt.build(view, configuration), run)
    assert inner.calls == 1
    assert (wrapped.hits, wrapped.misses) == (2, 1)


def test_the_bare_configuration_is_a_separate_call(tmp_path):
    inner = FakeBackend()
    wrapped = backends.CachingBackend(inner, root=tmp_path)
    run = params()
    wrapped.complete(prompt.build("ALERT\n  id A-1\n", Configuration.BARE), run)
    wrapped.complete(prompt.build("ALERT\n  id A-1\n\nEVIDENCE\nE1. x\n",
                                  Configuration.EVIDENCE), run)
    assert inner.calls == 2


def test_the_wrapper_reports_the_inner_identity(tmp_path):
    wrapped = backends.CachingBackend(FakeBackend(), root=tmp_path)
    assert wrapped.model_id == MODEL and wrapped.model_digest == DIGEST
    assert "fake" in wrapped.describe() and wrapped.describe().startswith("cached(")


# --------------------------------------------------------------------------- #
# The factory
# --------------------------------------------------------------------------- #

def test_replay_is_created_unwrapped(tmp_path):
    """Wrapping replay would add a second cache lookup that can only agree with the first."""
    backend = backends.create("replay", model_id=MODEL, model_digest=DIGEST, root=tmp_path)
    assert isinstance(backend, backends.ReplayBackend)


def test_an_unknown_backend_is_refused():
    with pytest.raises(ValueError, match="unknown backend"):
        backends.create("gpt-oracle", model_id=MODEL, model_digest=DIGEST)


def test_the_declared_names_are_the_ones_the_factory_accepts():
    assert backends.NAMES == ("replay", "ollama")


def test_ollama_is_imported_lazily():
    """So replay works with no HTTP client installed and the suite needs no running model.

    Checked against the parsed module, not its text. The first version of this test searched the
    source for the word "ollama" and failed on the docstring that explains the rule - the same
    mistake as matching a bare "metadata" or a bare "origin". What matters is where the import
    STATEMENT sits, and only the AST knows that.
    """
    import ast
    from pathlib import Path as P

    import llm.backends as package
    tree = ast.parse(P(package.__file__).read_text(encoding="utf-8"))

    def mentions_ollama(node) -> bool:
        return isinstance(node, ast.ImportFrom) and "ollama" in (node.module or "")

    assert not any(mentions_ollama(node) for node in tree.body), (
        "llm/backends/__init__.py imports ollama at module level")
    nested = [node for node in ast.walk(tree) if mentions_ollama(node)]
    assert nested, "ollama is never imported at all, so create('ollama') cannot work"
