"""Tests for canonical form, numbering and hashing (step 2.3).

The claim under test is the one Module 2 exists to make: the same alert produces
the same bundle, byte for byte, in any process. So the tests shuffle inputs,
vary PYTHONHASHSEED across real subprocesses, and pin the exact serialisation of
a timestamp so a library upgrade cannot quietly change the hashes.
"""

from __future__ import annotations

import json
import math
import os
import random
import subprocess
import sys
from datetime import datetime, timezone

import pytest

from corpus.models import Alert
from enrich import canon, paths
from enrich.models import (
    ALERT_INPUT,
    Assertion,
    EvidenceCandidate,
    EvidenceKind,
    EvidenceSource,
    Operator,
    SafeAlert,
)


def read_alerts(path):
    return [Alert.model_validate_json(line) for line in
            path.read_text(encoding="utf-8").splitlines() if line.strip()]


def a_candidate(kind: EvidenceKind, statement: str) -> EvidenceCandidate:
    return EvidenceCandidate(
        kind=kind,
        statement=statement,
        assertions=(Assertion(subject="alert.host", operator=Operator.PRESENT),),
        source=EvidenceSource(enricher="test_enricher", enricher_version=1,
                              inputs=(ALERT_INPUT,)),
    )


def a_safe_alert() -> SafeAlert:
    return SafeAlert(
        alert_id="A-000000000001",
        rule={"rule_id": "r1", "title": "Something Fired", "level": "medium", "tags": ()},
        timestamp=datetime(2020, 7, 22, 3, 27, 53, 548000, tzinfo=timezone.utc),
        host="WORKSTATION5.example.local",
        user=None,
        event={"Image": "C:\\Windows\\System32\\regsvr32.exe"},
    )


# --------------------------------------------------------------------------- #
# Canonical form
# --------------------------------------------------------------------------- #

def test_keys_are_sorted_and_there_is_no_whitespace():
    assert canon.canonical_json({"b": 1, "a": {"d": 2, "c": 3}}) == '{"a":{"c":3,"d":2},"b":1}'


def test_insertion_order_cannot_change_the_output():
    forward = canon.canonical_json({"a": 1, "b": 2, "c": 3})
    backward = canon.canonical_json({"c": 3, "b": 2, "a": 1})
    assert forward == backward


def test_output_is_pure_ascii():
    text = canon.canonical_json({"CommandLine": "echo \u00e9\u4f60\u597d"})
    assert text.isascii()
    assert canon.canonical_bytes({"x": "\u00e9"}).decode("ascii")


def test_non_finite_numbers_are_refused():
    for bad in (math.nan, math.inf, -math.inf):
        with pytest.raises(ValueError):
            canon.canonical_json({"x": bad})


def test_a_non_json_value_raises_rather_than_being_stringified():
    with pytest.raises(TypeError):
        canon.canonical_json({"when": datetime(2020, 1, 1, tzinfo=timezone.utc)})


def test_digest_is_sha256_of_the_canonical_bytes():
    value = {"b": 2, "a": 1}
    assert canon.digest(value) == canon.sha256_hex(b'{"a":1,"b":2}')
    assert len(canon.digest(value)) == 64


def test_timestamp_serialisation_is_pinned():
    """If a pydantic upgrade changes this string, every bundle hash changes.
    Better to fail here than to discover it as an unexplained hash drift."""
    dumped = a_safe_alert().model_dump(mode="json")
    assert dumped["timestamp"] == "2020-07-22T03:27:53.548000Z"


# --------------------------------------------------------------------------- #
# Numbering
# --------------------------------------------------------------------------- #

def test_ids_run_from_e1_with_no_gaps():
    items = canon.assign_ids([a_candidate(EvidenceKind.COMMAND_LINE, f"Statement number {n}.")
                              for n in range(1, 6)])
    assert [i.evidence_id for i in items] == ["E1", "E2", "E3", "E4", "E5"]


def test_kind_declaration_order_decides_the_reading_order():
    items = canon.assign_ids([
        a_candidate(EvidenceKind.PREVALENCE, "How common this is."),
        a_candidate(EvidenceKind.RULE_INTENT, "What the rule looks for."),
        a_candidate(EvidenceKind.PROCESS_LINEAGE, "Which process started which."),
    ])
    assert [i.kind for i in items] == [EvidenceKind.RULE_INTENT,
                                       EvidenceKind.PROCESS_LINEAGE,
                                       EvidenceKind.PREVALENCE]


def test_input_order_cannot_change_the_numbering():
    candidates = [a_candidate(kind, f"A statement about {kind.value}.")
                  for kind in EvidenceKind]
    reference = canon.assign_ids(candidates)
    rng = random.Random(1234)
    for _ in range(20):
        shuffled = candidates[:]
        rng.shuffle(shuffled)
        assert canon.assign_ids(shuffled) == reference


def test_two_candidates_differing_only_in_assertions_still_get_a_total_order():
    first = a_candidate(EvidenceKind.COMMAND_LINE, "The same statement text here.")
    second = first.model_copy(update={
        "assertions": (Assertion(subject="alert.user", operator=Operator.PRESENT),)})
    forward = canon.assign_ids([first, second])
    backward = canon.assign_ids([second, first])
    assert [i.assertions for i in forward] == [i.assertions for i in backward]


def test_with_id_and_without_id_round_trip():
    candidate = a_candidate(EvidenceKind.HOST_CONTEXT, "A fact about the host.")
    assert candidate.with_id("E7").without_id() == candidate


# --------------------------------------------------------------------------- #
# Hashing
# --------------------------------------------------------------------------- #

def test_identical_bundles_hash_identically():
    def build():
        return canon.build_bundle(a_safe_alert(), [
            a_candidate(EvidenceKind.RULE_INTENT, "What the rule looks for."),
            a_candidate(EvidenceKind.PREVALENCE, "How common this is."),
        ])

    assert canon.bundle_hash(build()) == canon.bundle_hash(build())


def test_one_changed_character_changes_the_hash():
    base = canon.build_bundle(a_safe_alert(),
                              [a_candidate(EvidenceKind.RULE_INTENT, "What the rule looks for.")])
    altered = canon.build_bundle(a_safe_alert(),
                                 [a_candidate(EvidenceKind.RULE_INTENT, "What the rule looks fot.")])
    assert canon.bundle_hash(base) != canon.bundle_hash(altered)


def test_record_line_is_one_parseable_line():
    bundle = canon.build_bundle(a_safe_alert(),
                                [a_candidate(EvidenceKind.RULE_INTENT, "What the rule looks for.")])
    line = canon.record_line(bundle)
    assert "\n" not in line and "\r" not in line
    parsed = json.loads(line)
    assert parsed["alert_id"] == bundle.alert.alert_id
    assert parsed["bundle_hash"] == canon.bundle_hash(bundle)
    assert parsed["bundle"]["items"][0]["evidence_id"] == "E1"


def test_the_hash_is_not_stored_inside_what_it_covers():
    bundle = canon.build_bundle(a_safe_alert(),
                                [a_candidate(EvidenceKind.RULE_INTENT, "What the rule looks for.")])
    assert "bundle_hash" not in canon.canonical_json(bundle.model_dump(mode="json"))


# --------------------------------------------------------------------------- #
# Across processes
# --------------------------------------------------------------------------- #

HASH_SCRIPT = """
import sys
from corpus.models import Alert
from enrich import canon
from enrich.models import (ALERT_INPUT, Assertion, EvidenceCandidate, EvidenceKind,
                           EvidenceSource, Operator, SafeAlert)
from enrich import paths

line = paths.ALERTS_REAL.read_text(encoding="utf-8").splitlines()[0]
alert = Alert.model_validate_json(line)
candidates = [
    EvidenceCandidate(
        kind=kind,
        statement="A statement about " + kind.value + ".",
        assertions=(Assertion(subject="alert.host", operator=Operator.PRESENT),),
        source=EvidenceSource(enricher="test_enricher", enricher_version=1,
                              inputs=(ALERT_INPUT,)),
    )
    for kind in EvidenceKind
]
bundle = canon.build_bundle(SafeAlert.from_alert(alert), candidates)
print(canon.bundle_hash(bundle))
"""


def test_hash_is_identical_across_processes_and_hash_seeds():
    """A dict iteration order that leaked into the output would show up here."""
    hashes = set()
    for seed in ("0", "1", "42", "random"):
        completed = subprocess.run(
            [sys.executable, "-c", HASH_SCRIPT],
            cwd=paths.PROJECT_ROOT,
            capture_output=True,
            text=True,
            # Inherit the real environment: on Windows a stripped one breaks
            # interpreter startup. Only the hash seed is varied.
            env={**os.environ, "PYTHONHASHSEED": seed},
            check=True,
        )
        hashes.add(completed.stdout.strip())
    assert len(hashes) == 1, f"bundle hash varied between processes: {hashes}"
    assert len(next(iter(hashes))) == 64


# --------------------------------------------------------------------------- #
# Against the real corpus
# --------------------------------------------------------------------------- #

def test_every_corpus_alert_hashes_stably_and_distinctly():
    alerts = read_alerts(paths.ALERTS_REAL) + read_alerts(paths.ALERTS_LOOKALIKE)
    hashes = {}
    for alert in alerts:
        safe = SafeAlert.from_alert(alert)
        candidates = [a_candidate(EvidenceKind.HOST_CONTEXT,
                                  f"The activity was seen on {safe.host}.")]
        first = canon.bundle_hash(canon.build_bundle(safe, candidates))
        second = canon.bundle_hash(canon.build_bundle(safe, candidates))
        assert first == second, f"{alert.alert_id} hashed differently twice in one process"
        hashes[alert.alert_id] = first
    assert len(hashes) == len(alerts)
    # Different alerts must not collide: the hash has to identify the bundle.
    assert len(set(hashes.values())) == len(alerts)
