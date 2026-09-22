"""Canonical form, stable numbering, and hashing.

Module 2 promises that the same alert always produces the same evidence bundle,
byte for byte. That promise needs three things, and this file is all three.

CANONICAL FORM. One and only one way to write a bundle as bytes:

  - JSON, with object keys sorted (so dictionary insertion order cannot matter)
  - no whitespace between tokens: separators are ("," , ":")
  - ensure_ascii=True, so the output is pure ASCII: no encoding to disagree
    about, no byte-order mark, and a Windows path or a non-Latin filename in a
    command line is escaped rather than emitted raw
  - allow_nan=False, because NaN and Infinity are not JSON and any consumer
    would be guessing
  - no fallback serialiser: values arrive already reduced to JSON types by
    pydantic's model_dump(mode="json"), so anything else is a bug and raises
    here rather than being silently turned into a string

STABLE NUMBERING. E1..En are assigned from the content, never from the order
the enrichers happened to run in. The sort key is:

  1. the kind's position in the EvidenceKind declaration, which is a documented
     narrative order: what fired, then what ran, then how common it is
  2. the statement, case-folded
  3. the candidate's own canonical form, as a final tie-break so the order is
     total and cannot depend on Python's iteration order anywhere

HASHING. sha256 over the canonical bytes. The hash lives outside the bundle it
covers (see BundleRecord), so it never has to be computed over a partly-blanked
copy of itself.
"""

from __future__ import annotations

import hashlib
import json
from typing import Any

from enrich.models import (
    EvidenceBundle,
    EvidenceCandidate,
    EvidenceItem,
    EvidenceKind,
    SafeAlert,
)

HASH_ALGORITHM = "sha256"

# The declaration order of EvidenceKind is the reading order of a bundle.
KIND_ORDER: dict[str, int] = {kind.value: index for index, kind in enumerate(EvidenceKind)}


def canonical_json(value: Any) -> str:
    """The one permitted textual form. See the module docstring for the rules."""
    return json.dumps(
        value,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
        allow_nan=False,
    )


def canonical_bytes(value: Any) -> bytes:
    """Canonical form as bytes. ASCII by construction, so UTF-8 encoding is exact."""
    return canonical_json(value).encode("ascii")


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def digest(value: Any) -> str:
    """sha256 of any JSON-ready value in canonical form."""
    return sha256_hex(canonical_bytes(value))


# --------------------------------------------------------------------------- #
# Numbering
# --------------------------------------------------------------------------- #

def candidate_sort_key(candidate: EvidenceCandidate) -> tuple[int, str, str]:
    return (
        KIND_ORDER[candidate.kind.value],
        candidate.statement.casefold(),
        canonical_json(candidate.model_dump(mode="json")),
    )


def assign_ids(candidates: list[EvidenceCandidate] | tuple[EvidenceCandidate, ...],
               ) -> tuple[EvidenceItem, ...]:
    """Sort candidates into canonical order and number them E1..En.

    Pure: the same set of candidates in any input order gives the same result.
    Duplicate detection is not done here - EvidenceBundle rejects two ids
    sharing a statement, and step 2.11 decides what to merge before calling this.
    """
    ordered = sorted(candidates, key=candidate_sort_key)
    return tuple(candidate.with_id(f"E{number}")
                 for number, candidate in enumerate(ordered, start=1))


def build_bundle(alert: SafeAlert,
                 candidates: list[EvidenceCandidate] | tuple[EvidenceCandidate, ...],
                 ) -> EvidenceBundle:
    """A SafeAlert plus unnumbered candidates in; a numbered, validated bundle out."""
    return EvidenceBundle(alert=alert, items=assign_ids(candidates))


# --------------------------------------------------------------------------- #
# Hashing
# --------------------------------------------------------------------------- #

def bundle_hash(bundle: EvidenceBundle) -> str:
    """The identity of a bundle: change one character of one statement and this changes."""
    return digest(bundle.model_dump(mode="json"))


def make_record(bundle: EvidenceBundle):
    """Wrap a bundle with its hash, ready to be written as one line of JSONL."""
    from enrich.models import BundleRecord  # local import: keeps the module graph shallow

    return BundleRecord(
        alert_id=bundle.alert.alert_id,
        bundle_hash=bundle_hash(bundle),
        bundle=bundle,
    )


def record_line(bundle: EvidenceBundle) -> str:
    """One line of data/evidence/bundles.jsonl, canonical and newline-free."""
    return canonical_json(make_record(bundle).model_dump(mode="json"))
