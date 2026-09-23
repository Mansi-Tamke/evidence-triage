"""The response cache. Implements docs/triage-spec.md rules D2, D3, D4 and D7.

WHAT IT IS FOR
--------------
Three things, and the third is the one that matters for the write-up.

  1. A re-run costs nothing. The headline pass is about ten hours of CPU inference; it is paid
     once, and every later `validate`, every re-derivation, every look at a transcript reads
     from here.
  2. The replay backend (step 3.8) makes the whole pipeline testable with no model and no
     network, so the test suite never depends on a running Ollama.
  3. A reader can re-derive every reported number from bytes in the repository without
     owning the model, without a GPU, and without trusting that the run happened as described.

CONTENT-ADDRESSED, AND DELIBERATELY BLIND TO THE ALERT
-----------------------------------------------------
The key is `llm.models.cache_key(prompt_sha256, model_id, model_digest, params_sha256)` and
nothing else (rules D2, D3). This module cannot be told which alert an entry is for: no function
here takes an `alert_id`, and none of them takes a configuration either.

That is a property, not an omission. The `evidence`, `verified` and `full` configurations are
given a byte-identical prompt for the same alert (specification section 7.2), so they must
resolve to ONE entry and one model call. If an alert id or a configuration name could reach the
key, they would silently stop sharing: three calls where one should be, a run three times
longer, and nothing failing to say so. The alert-to-key mapping lives in the run record, which
is where a question about one alert belongs.

TWO FILES PER ENTRY
-------------------
    <shard>/<key>.response    the bytes the backend returned, verbatim (rule D4)
    <shard>/<key>.meta.json   what produced them, in canonical form

Verbatim means verbatim: the response file is written from the bytes, not from a string that was
decoded and re-encoded, so a response that is not valid UTF-8 survives being stored and can be
classified as `not_json` from what actually arrived. Keeping it in its own file also means it can
be read with `cat` while auditing a transcript, rather than unpacked out of a JSON string.

The metadata carries no timestamp. A cache written twice from the same inputs is byte-identical,
so re-running produces an empty `git diff` rather than a thousand-line one. When a response was
obtained is provenance about a run, and it belongs in that run's own record.

A CONFLICT IS EVIDENCE, NOT A NUISANCE
--------------------------------------
`put` refuses to overwrite an entry whose response differs. Same prompt, same model, same
parameters, different answer means the runtime is not deterministic - which is exactly what the
determinism check in section 8 exists to detect. Overwriting would delete the finding. So the
conflict raises, and `compare()` exists for the check that wants to measure it instead.
"""

from __future__ import annotations

import json
import os
from dataclasses import dataclass
from pathlib import Path

from enrich import canon
from llm import paths
from llm.models import Params, cache_key

ENTRY_VERSION = "1"
KEY_LENGTH = 64
SHARD_LENGTH = 2

RESPONSE_SUFFIX = ".response"
META_SUFFIX = ".meta.json"


class CacheConflict(RuntimeError):
    """The same prompt, model and parameters produced a different response.

    Raised rather than resolved. At temperature zero this means the runtime is not
    deterministic, and that is a result about the runtime, not an inconvenience.
    """


class CacheCorrupt(RuntimeError):
    """An entry does not match its own metadata, or is filed under the wrong key."""


@dataclass(frozen=True)
class Entry:
    key: str
    response: bytes
    prompt_sha256: str
    model_id: str
    model_digest: str
    params_sha256: str

    @property
    def response_sha256(self) -> str:
        return canon.sha256_hex(self.response)

    @property
    def derived_key(self) -> str:
        """The key these inputs should be filed under. Compared against `key` by verify()."""
        return cache_key(self.prompt_sha256, self.model_id, self.model_digest,
                         self.params_sha256)


# --------------------------------------------------------------------------- #
# Layout
# --------------------------------------------------------------------------- #

def _check_key(key: str) -> str:
    if len(key) != KEY_LENGTH or any(c not in "0123456789abcdef" for c in key):
        raise ValueError(f"not a cache key: {key!r} (expected {KEY_LENGTH} lowercase hex)")
    return key


def shard(key: str) -> str:
    """First two characters. Keeps any one directory to a few hundred entries rather than
    tens of thousands, which matters on the filesystem this project runs on."""
    return _check_key(key)[:SHARD_LENGTH]


def response_path(key: str, root: Path | None = None) -> Path:
    root = paths.CACHE if root is None else root
    return root / shard(key) / f"{key}{RESPONSE_SUFFIX}"


def meta_path(key: str, root: Path | None = None) -> Path:
    root = paths.CACHE if root is None else root
    return root / shard(key) / f"{key}{META_SUFFIX}"


def _write_atomically(path: Path, data: bytes) -> None:
    """Write via a temporary name and rename, so a crash cannot leave a half-written entry
    that a later verify() would report as corrupt."""
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(path.name + ".tmp")
    temporary.write_bytes(data)
    os.replace(temporary, path)


# --------------------------------------------------------------------------- #
# Reading
# --------------------------------------------------------------------------- #

def has(key: str, root: Path | None = None) -> bool:
    return response_path(key, root).is_file() and meta_path(key, root).is_file()


def get(key: str, root: Path | None = None) -> Entry | None:
    """The entry, or None if it is not stored. Raises CacheCorrupt if it is half there."""
    response_file, meta_file = response_path(key, root), meta_path(key, root)
    if not response_file.is_file() and not meta_file.is_file():
        return None
    if not response_file.is_file() or not meta_file.is_file():
        missing = response_file if not response_file.is_file() else meta_file
        raise CacheCorrupt(f"{paths.relative(missing)} is missing; the entry is half written")
    meta = json.loads(meta_file.read_text(encoding="ascii"))
    return Entry(
        key=key,
        response=response_file.read_bytes(),
        prompt_sha256=meta["prompt_sha256"],
        model_id=meta["model_id"],
        model_digest=meta["model_digest"],
        params_sha256=meta["params_sha256"],
    )


def compare(key: str, response: bytes, root: Path | None = None) -> bool | None:
    """For the determinism check: None if not stored, else whether the bytes are identical.

    Separate from put() so that measuring non-determinism does not require provoking an
    exception, and so a check can count disagreements instead of stopping at the first.
    """
    entry = get(key, root)
    return None if entry is None else entry.response == response


# --------------------------------------------------------------------------- #
# Writing
# --------------------------------------------------------------------------- #

def put(*, response: bytes, prompt_sha256: str, model_id: str, model_digest: str,
        params_sha256: str, root: Path | None = None) -> tuple[Entry, bool]:
    """Store a response. Returns (entry, was_new).

    Keyword-only, and there is no parameter for an alert_id or a configuration: see the module
    docstring. Idempotent for an identical response; raises CacheConflict for a different one.
    """
    key = cache_key(prompt_sha256, model_id, model_digest, params_sha256)
    existing = get(key, root)
    if existing is not None:
        if existing.response == response:
            return existing, False
        raise CacheConflict(
            f"{key[:12]}: the same prompt, model and parameters previously returned "
            f"{existing.response_sha256[:12]} ({len(existing.response)} bytes) and now "
            f"returned {canon.sha256_hex(response)[:12]} ({len(response)} bytes). "
            f"At temperature zero this is runtime non-determinism, which is a finding: "
            f"record it rather than overwriting it.")

    entry = Entry(key=key, response=response, prompt_sha256=prompt_sha256,
                  model_id=model_id, model_digest=model_digest, params_sha256=params_sha256)
    meta = {
        "entry_version": ENTRY_VERSION,
        "cache_key": key,
        "prompt_sha256": prompt_sha256,
        "model_id": model_id,
        "model_digest": model_digest,
        "params_sha256": params_sha256,
        "response_sha256": entry.response_sha256,
        "response_bytes": len(response),
    }
    # Response first: an entry whose metadata exists without its response is the shape verify()
    # reports as corrupt, so the ordering makes a crash mid-write fail safe in the readable
    # direction rather than the confusing one.
    _write_atomically(response_path(key, root), response)
    _write_atomically(meta_path(key, root), canon.canonical_bytes(meta) + b"\n")
    return entry, True


def put_for(response: bytes, prompt_sha256: str, model_id: str, model_digest: str,
            params: Params, root: Path | None = None) -> tuple[Entry, bool]:
    """The form callers use when they hold a Params object rather than its digest."""
    return put(response=response, prompt_sha256=prompt_sha256, model_id=model_id,
               model_digest=model_digest, params_sha256=params.sha256, root=root)


# --------------------------------------------------------------------------- #
# Integrity
# --------------------------------------------------------------------------- #

def iter_keys(root: Path | None = None):
    """Every stored key, sorted, so a report over the cache is reproducible."""
    root = paths.CACHE if root is None else root
    if not root.is_dir():
        return
    for meta_file in sorted(root.glob(f"*/*{META_SUFFIX}")):
        yield meta_file.name[:-len(META_SUFFIX)]


def verify(key: str, root: Path | None = None) -> list[str]:
    """Everything that must be true of one entry. Empty list means sound."""
    problems: list[str] = []
    try:
        entry = get(key, root)
    except (CacheCorrupt, json.JSONDecodeError, KeyError) as exc:
        return [f"{key[:12]}: unreadable ({exc})"]
    if entry is None:
        return [f"{key[:12]}: not stored"]

    meta = json.loads(meta_path(key, root).read_text(encoding="ascii"))
    if meta.get("cache_key") != key:
        problems.append(f"{key[:12]}: metadata records cache_key {meta.get('cache_key')}")
    if meta.get("response_sha256") != entry.response_sha256:
        problems.append(f"{key[:12]}: the response does not hash to its recorded digest")
    if meta.get("response_bytes") != len(entry.response):
        problems.append(f"{key[:12]}: recorded length {meta.get('response_bytes')} but the "
                        f"file is {len(entry.response)} bytes")
    if entry.derived_key != key:
        # Filed under a key its own inputs do not produce: the entry would be returned for a
        # prompt that did not generate it, which is the one failure that silently swaps answers
        # between alerts.
        problems.append(f"{key[:12]}: filed under the wrong key; its inputs derive "
                        f"{entry.derived_key[:12]}")
    if meta.get("entry_version") != ENTRY_VERSION:
        problems.append(f"{key[:12]}: entry_version {meta.get('entry_version')!r}, "
                        f"expected {ENTRY_VERSION!r}")
    return problems


def stats(root: Path | None = None) -> dict:
    keys = list(iter_keys(root))
    total = sum(response_path(k, root).stat().st_size for k in keys
                if response_path(k, root).is_file())
    models: dict[str, int] = {}
    for key in keys:
        try:
            meta = json.loads(meta_path(key, root).read_text(encoding="ascii"))
        except (OSError, json.JSONDecodeError):
            continue
        label = f"{meta.get('model_id')}@{str(meta.get('model_digest'))[:19]}"
        models[label] = models.get(label, 0) + 1
    return {"entries": len(keys), "response_bytes": total,
            "by_model": dict(sorted(models.items()))}


# --------------------------------------------------------------------------- #
# CLI:  python -m llm cache [--verify]
# --------------------------------------------------------------------------- #

def run(check: bool = False) -> int:
    summary = stats()
    print(f"llm cache  ({paths.relative(paths.CACHE)})")
    print(f"  entries          {summary['entries']}")
    print(f"  response bytes   {summary['response_bytes']:,}")
    for label, count in summary["by_model"].items():
        print(f"  {label:<40} {count}")
    if not summary["entries"]:
        print("RESULT: empty - no model has been called yet (step 3.10)")
        return 0
    if not check:
        print("RESULT: pass --verify to re-hash every entry")
        return 0
    problems: list[str] = []
    for key in iter_keys():
        problems.extend(verify(key))
    for problem in problems[:20]:
        print(f"  [FAIL] {problem}")
    if problems:
        print(f"RESULT: {len(problems)} problem(s) across {summary['entries']} entries")
        return 1
    print(f"RESULT: all {summary['entries']} entries verify")
    return 0
