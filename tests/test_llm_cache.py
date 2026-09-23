"""Tests for llm.cache. No model, no network - every response here is a literal.

Everything runs against a tmp_path root, so the tests never touch data/runs/cache. The one
exception is the signature test, which reads code rather than files.
"""

from __future__ import annotations

import json

import pytest

from enrich import canon
from llm import cache
from llm.models import Params, cache_key

PROMPT = "a" * 64
MODEL = "qwen3:8b"
DIGEST = "sha256:0123456789abcdef"
PARAMS = "b" * 64
RESPONSE = b'{"model_decision": "malicious", "confidence": 0.9}'


def store(root, response=RESPONSE, prompt=PROMPT, model=MODEL, digest=DIGEST, params=PARAMS):
    return cache.put(response=response, prompt_sha256=prompt, model_id=model,
                     model_digest=digest, params_sha256=params, root=root)


def key_of(prompt=PROMPT, model=MODEL, digest=DIGEST, params=PARAMS):
    return cache_key(prompt, model, digest, params)


# --------------------------------------------------------------------------- #
# Rule D3: the cache cannot be told about the alert
# --------------------------------------------------------------------------- #

def test_no_writing_function_accepts_anything_about_the_alert():
    """The enforcement is the signature.

    If an alert id or a configuration could reach the key, the three evidence configurations
    would stop sharing one entry per alert: three model calls where one should be, a run three
    times longer, and nothing failing to say so.
    """
    import inspect
    for function in (cache.put, cache.put_for, cache.get, cache.has, cache.compare,
                     cache.verify, cache.response_path, cache.meta_path):
        names = set(inspect.signature(function).parameters)
        for banned in ("alert_id", "alert", "origin", "configuration", "config",
                       "view_name", "view", "label", "split"):
            assert banned not in names, f"{function.__name__} accepts {banned!r}"


def test_the_stored_metadata_names_nothing_about_the_alert(tmp_path):
    store(tmp_path)
    meta = json.loads(cache.meta_path(key_of(), tmp_path).read_text(encoding="ascii"))
    for banned in ("alert_id", "origin", "configuration", "view_name", "label", "split"):
        assert banned not in meta


def test_the_key_is_exactly_the_four_declared_inputs(tmp_path):
    entry, _ = store(tmp_path)
    assert entry.key == cache_key(PROMPT, MODEL, DIGEST, PARAMS)
    assert entry.derived_key == entry.key


# --------------------------------------------------------------------------- #
# Section 7.2: one entry serves the three evidence configurations
# --------------------------------------------------------------------------- #

def test_one_entry_serves_every_configuration_sharing_a_prompt(tmp_path):
    """The three evidence configurations are given a byte-identical prompt, so a second
    lookup for the same prompt must be a hit, not a second call."""
    _, was_new = store(tmp_path)
    assert was_new
    for _ in range(3):
        entry, again = store(tmp_path)
        assert not again
        assert entry.response == RESPONSE
    assert len(list(cache.iter_keys(tmp_path))) == 1


# --------------------------------------------------------------------------- #
# Round trip and verbatim storage
# --------------------------------------------------------------------------- #

def test_a_response_round_trips_byte_for_byte(tmp_path):
    store(tmp_path)
    assert cache.get(key_of(), tmp_path).response == RESPONSE


@pytest.mark.parametrize("payload", [
    b"", b"   ", b"not json at all",
    b"```json\n{}\n```",
    b"\xff\xfe invalid utf-8 \x00",
    b'{"notes": "\xe2\x82\xac and a tab\there"}',
    bytes(range(256)),
])
def test_any_bytes_survive_storage(tmp_path, payload):
    """Verbatim means verbatim. A response that is not valid UTF-8 has to survive being
    stored, or it could not be classified as not_json from what actually arrived."""
    entry, _ = cache.put(response=payload, prompt_sha256=PROMPT, model_id=MODEL,
                         model_digest=DIGEST, params_sha256=PARAMS, root=tmp_path)
    assert cache.get(entry.key, tmp_path).response == payload


def test_get_returns_none_for_an_unstored_key(tmp_path):
    assert cache.get(key_of(), tmp_path) is None
    assert not cache.has(key_of(), tmp_path)


def test_the_response_digest_is_over_the_stored_bytes(tmp_path):
    entry, _ = store(tmp_path)
    assert entry.response_sha256 == canon.sha256_hex(RESPONSE)
    meta = json.loads(cache.meta_path(entry.key, tmp_path).read_text(encoding="ascii"))
    assert meta["response_sha256"] == canon.sha256_hex(RESPONSE)
    assert meta["response_bytes"] == len(RESPONSE)


def test_put_for_accepts_a_params_object(tmp_path):
    params = Params(temperature=0.0, top_p=1.0, seed=1, num_ctx=8192,
                    max_output_tokens=768, format_constrained=True)
    entry, _ = cache.put_for(RESPONSE, PROMPT, MODEL, DIGEST, params, root=tmp_path)
    assert entry.params_sha256 == params.sha256


# --------------------------------------------------------------------------- #
# A conflict is evidence
# --------------------------------------------------------------------------- #

def test_an_identical_response_is_idempotent(tmp_path):
    first, new_first = store(tmp_path)
    second, new_second = store(tmp_path)
    assert new_first and not new_second
    assert first.key == second.key


def test_a_differing_response_for_the_same_key_raises(tmp_path):
    """Same prompt, same model, same parameters, different answer. At temperature zero that is
    runtime non-determinism, and overwriting would delete the finding."""
    store(tmp_path)
    with pytest.raises(cache.CacheConflict, match="non-determinism"):
        store(tmp_path, response=b'{"model_decision": "benign"}')


def test_the_conflict_message_names_both_digests(tmp_path):
    store(tmp_path)
    other = b'{"model_decision": "benign"}'
    with pytest.raises(cache.CacheConflict) as raised:
        store(tmp_path, response=other)
    message = str(raised.value)
    assert canon.sha256_hex(RESPONSE)[:12] in message
    assert canon.sha256_hex(other)[:12] in message


def test_a_conflict_leaves_the_stored_entry_untouched(tmp_path):
    store(tmp_path)
    with pytest.raises(cache.CacheConflict):
        store(tmp_path, response=b"something else")
    assert cache.get(key_of(), tmp_path).response == RESPONSE


def test_compare_measures_instead_of_raising(tmp_path):
    assert cache.compare(key_of(), RESPONSE, tmp_path) is None
    store(tmp_path)
    assert cache.compare(key_of(), RESPONSE, tmp_path) is True
    assert cache.compare(key_of(), b"different", tmp_path) is False


# --------------------------------------------------------------------------- #
# Changing any input changes the entry
# --------------------------------------------------------------------------- #

@pytest.mark.parametrize("field,value", [
    ("prompt", "c" * 64), ("model", "other:4b"),
    ("digest", "sha256:ffff"), ("params", "d" * 64)])
def test_changing_any_key_input_makes_a_new_entry(tmp_path, field, value):
    store(tmp_path)
    store(tmp_path, response=b"a different answer", **{field: value})
    assert len(list(cache.iter_keys(tmp_path))) == 2


# --------------------------------------------------------------------------- #
# Integrity
# --------------------------------------------------------------------------- #

def test_a_sound_entry_verifies(tmp_path):
    entry, _ = store(tmp_path)
    assert cache.verify(entry.key, tmp_path) == []


def test_a_tampered_response_is_caught(tmp_path):
    entry, _ = store(tmp_path)
    cache.response_path(entry.key, tmp_path).write_bytes(b"edited afterwards")
    problems = cache.verify(entry.key, tmp_path)
    assert any("does not hash" in p for p in problems)


def test_an_entry_filed_under_the_wrong_key_is_caught(tmp_path):
    """The one corruption that silently swaps answers between alerts: an entry returned for a
    prompt that did not generate it."""
    entry, _ = store(tmp_path)
    wrong = "f" * 64
    cache.response_path(wrong, tmp_path).parent.mkdir(parents=True, exist_ok=True)
    cache.response_path(wrong, tmp_path).write_bytes(RESPONSE)
    meta = json.loads(cache.meta_path(entry.key, tmp_path).read_text(encoding="ascii"))
    meta["cache_key"] = wrong
    cache.meta_path(wrong, tmp_path).write_bytes(canon.canonical_bytes(meta) + b"\n")
    problems = cache.verify(wrong, tmp_path)
    assert any("wrong key" in p for p in problems)


def test_a_half_written_entry_is_reported(tmp_path):
    entry, _ = store(tmp_path)
    meta = cache.meta_path(entry.key, tmp_path)
    meta.rename(meta.with_suffix(".gone"))
    with pytest.raises(cache.CacheCorrupt, match="half written"):
        cache.get(entry.key, tmp_path)
    assert cache.verify(entry.key, tmp_path)


def test_a_wrong_entry_version_is_reported(tmp_path):
    entry, _ = store(tmp_path)
    path = cache.meta_path(entry.key, tmp_path)
    meta = json.loads(path.read_text(encoding="ascii"))
    meta["entry_version"] = "99"
    path.write_bytes(canon.canonical_bytes(meta) + b"\n")
    assert any("entry_version" in p for p in cache.verify(entry.key, tmp_path))


# --------------------------------------------------------------------------- #
# Byte stability and layout
# --------------------------------------------------------------------------- #

def test_the_metadata_carries_no_timestamp(tmp_path):
    """So a cache written twice from the same inputs is byte-identical and re-running produces
    an empty git diff rather than a thousand-line one."""
    store(tmp_path)
    first = cache.meta_path(key_of(), tmp_path).read_bytes()
    other = tmp_path / "again"
    store(other)
    assert cache.meta_path(key_of(), other).read_bytes() == first
    text = first.decode("ascii").lower()
    for word in ("time", "date", "when", "created", "fetched", "at\":"):
        assert word not in text


def test_entries_are_sharded_by_the_first_two_characters(tmp_path):
    entry, _ = store(tmp_path)
    assert cache.response_path(entry.key, tmp_path).parent.name == entry.key[:2]


@pytest.mark.parametrize("bad", ["", "abc", "A" * 64, "z" * 64, "a" * 63, "a" * 65])
def test_a_malformed_key_is_refused(bad):
    with pytest.raises(ValueError, match="not a cache key"):
        cache.shard(bad)


def test_iter_keys_is_sorted_and_complete(tmp_path):
    keys = set()
    for n in range(12):
        entry, _ = store(tmp_path, prompt=f"{n:064x}", response=f"answer {n}".encode())
        keys.add(entry.key)
    listed = list(cache.iter_keys(tmp_path))
    assert set(listed) == keys
    assert listed == sorted(listed)


def test_stats_counts_entries_and_bytes(tmp_path):
    store(tmp_path)
    store(tmp_path, prompt="e" * 64, response=b"another")
    summary = cache.stats(tmp_path)
    assert summary["entries"] == 2
    assert summary["response_bytes"] == len(RESPONSE) + len(b"another")
    assert sum(summary["by_model"].values()) == 2


def test_stats_on_a_missing_directory_is_empty(tmp_path):
    assert cache.stats(tmp_path / "nothing here") == {
        "entries": 0, "response_bytes": 0, "by_model": {}}


def test_no_temporary_file_survives_a_write(tmp_path):
    """Writes go through a temporary name and a rename, so a crash cannot leave a half-written
    entry - but nothing may be left behind on the happy path either."""
    store(tmp_path)
    assert not list(tmp_path.rglob("*.tmp"))
