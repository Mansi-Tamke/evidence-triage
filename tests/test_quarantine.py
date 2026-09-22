"""Tests for corpus.quarantine - the prompt-development set that is never scored.

The properties that matter here are not "does it pick good alerts" - that is a judgement,
made once, recorded in the criteria's own reasons. They are: is the pick DETERMINISTIC, is
it independent of anything it must not see, and is the frozen file actually frozen.
"""

from __future__ import annotations

import json
import random

import pytest

from corpus import quarantine


# --------------------------------------------------------------------------- #
# Fixtures: synthetic profiles, so the tests do not depend on the built corpus
# --------------------------------------------------------------------------- #

def profile(n: int, **over) -> quarantine.Profile:
    base = dict(
        alert_id=f"A-{n:012d}",
        rule_title=f"Rule {n % 7}",
        rule_level="medium",
        host="WORKSTATION5.theshire.local",
        has_actor_account=True,
        event_id="1",
        items=20 + (n % 11),
        event_derived_items=5 + (n % 6),
        assertions=40 + n,
        command_line_items=n % 4,
        network_indicator_items=n % 3,
        withheld=False,
        evidence_chars=3000 + n * 7,
        bare_chars=1200 + n * 3,
        longest_event_value=100 + n,
        has_discrete_network_fields=(n % 25 == 0),
        has_process_access=(n % 17 == 0),
        is_lookalike_parent=False,
    )
    base.update(over)
    return quarantine.Profile(**base)


@pytest.fixture
def profiles() -> tuple[quarantine.Profile, ...]:
    """60 synthetic alerts covering every criterion's eligibility predicate."""
    out = [profile(n) for n in range(60)]
    out[3] = profile(3, withheld=True)
    out[4] = profile(4, event_derived_items=1)
    out[5] = profile(5, event_derived_items=1)
    out[6] = profile(6, event_derived_items=1)
    out[7] = profile(7, has_actor_account=False)
    out[8] = profile(8, host="DC01.pandalab.com")
    out[9] = profile(9, host="WORKSTATION5.mordor.local")
    out[10] = profile(10, host="MORDORDC.theshire.local")
    out[11] = profile(11, rule_level="informational")
    out[12] = profile(12, event_id="4104")
    return tuple(out)


# --------------------------------------------------------------------------- #
# Determinism
# --------------------------------------------------------------------------- #

def test_selection_is_independent_of_input_order(profiles):
    """Every rank function ends in alert_id, so shuffling the corpus changes nothing."""
    expected = [p.alert_id for p, _ in quarantine.select(profiles)]
    for seed in range(5):
        shuffled = list(profiles)
        random.Random(seed).shuffle(shuffled)
        assert [p.alert_id for p, _ in quarantine.select(tuple(shuffled))] == expected


def test_selection_is_repeatable(profiles):
    first = quarantine.select(profiles)
    second = quarantine.select(profiles)
    assert [(p.alert_id, c.name) for p, c in first] == [(p.alert_id, c.name) for p, c in second]


def test_no_alert_is_selected_twice(profiles):
    ids = [p.alert_id for p, _ in quarantine.select(profiles)]
    assert len(ids) == len(set(ids))


# --------------------------------------------------------------------------- #
# The declared policy
# --------------------------------------------------------------------------- #

def test_max_per_rule_is_respected(profiles):
    import collections
    counts = collections.Counter(p.rule_title for p, _ in quarantine.select(profiles))
    assert counts and max(counts.values()) <= quarantine.MAX_PER_RULE


def test_every_criterion_name_is_declared(profiles):
    declared = {c.name for c in quarantine.CRITERIA}
    assert {c.name for _, c in quarantine.select(profiles)} <= declared


def test_criteria_names_are_unique():
    names = [c.name for c in quarantine.CRITERIA]
    assert len(names) == len(set(names))


def test_every_criterion_states_a_reason():
    for criterion in quarantine.CRITERIA:
        assert len(criterion.reason) >= 40, criterion.name
        assert criterion.count >= 1


def test_selection_never_exceeds_the_declared_total(profiles):
    budget = sum(c.count for c in quarantine.CRITERIA)
    assert len(quarantine.select(profiles)) <= budget


# --------------------------------------------------------------------------- #
# The freeze
# --------------------------------------------------------------------------- #

def test_freeze_hash_ignores_the_hash_field():
    body = {"alert_ids": ["A-1"], "counts": {"quarantined": 1}}
    first = quarantine.freeze_hash(body)
    assert quarantine.freeze_hash({**body, "sha256": "anything"}) == first


def test_freeze_hash_changes_when_the_set_changes():
    a = quarantine.freeze_hash({"alert_ids": ["A-1"]})
    b = quarantine.freeze_hash({"alert_ids": ["A-1", "A-2"]})
    assert a != b


def test_payload_hash_verifies(profiles):
    body = quarantine.payload(profiles, quarantine.select(profiles))
    assert body["sha256"] == quarantine.freeze_hash(body)


def test_payload_ids_match_the_alert_table(profiles):
    body = quarantine.payload(profiles, quarantine.select(profiles))
    assert body["alert_ids"] == sorted(e["alert_id"] for e in body["alerts"])
    assert body["counts"]["quarantined"] == len(body["alert_ids"])
    assert body["counts"]["remaining_for_split"] == len(profiles) - len(body["alert_ids"])


def test_write_then_read_round_trips(profiles, tmp_path):
    body = quarantine.payload(profiles, quarantine.select(profiles))
    path = tmp_path / "quarantine.json"
    size = quarantine.write(body, path)
    assert size == len(path.read_bytes())
    assert quarantine.read(path) == body
    assert quarantine.quarantined_ids(path) == frozenset(body["alert_ids"])


def test_quarantined_ids_is_empty_when_the_file_is_absent(tmp_path):
    assert quarantine.quarantined_ids(tmp_path / "nope.json") == frozenset()


# --------------------------------------------------------------------------- #
# What it must not see
# --------------------------------------------------------------------------- #

FORBIDDEN_SUBSTRINGS = (
    "labels.jsonl", "labels-", "label-proposals", "agreement.json", "metadata",
)


def test_module_source_names_no_forbidden_input():
    """The answer key and the dataset documentation, which is the oracle behind it.

    lookalike.jsonl is NOT on this list: the module reads `provenance.derived_from` out of
    it to keep a twin's parent out of the quarantine, which is partition bookkeeping rather
    than a fact about any alert's content. `origin` stays off limits, checked separately.
    """
    import inspect
    source = inspect.getsource(quarantine)
    code = "\n".join(line for line in source.splitlines()
                     if not line.lstrip().startswith("#"))
    body = code.split('"""', 2)[-1] if code.count('"""') >= 2 else code
    for needle in FORBIDDEN_SUBSTRINGS:
        assert needle not in body, f"quarantine.py must not reference {needle}"


def test_profile_has_no_label_or_origin_field():
    fields = set(quarantine.Profile.__dataclass_fields__)
    for banned in ("origin", "label", "provenance", "ground_truth", "template_id"):
        assert banned not in fields


def test_event_derived_kinds_match_the_health_report_definition():
    """One definition of coverage. If enrich.health changes, this fails rather than drifts."""
    from enrich import health
    assert quarantine.EVENT_DERIVED_KINDS == health.EVENT_DERIVED


# --------------------------------------------------------------------------- #
# The built set on the real corpus
# --------------------------------------------------------------------------- #

def test_frozen_file_matches_what_the_criteria_select():
    """The real gate: the committed quarantine.json is what this code produces today."""
    if not quarantine.QUARANTINE_PATH.is_file():
        pytest.skip("quarantine.json not built yet; run python -m corpus quarantine")
    frozen = quarantine.read()
    profiles = quarantine.build_profiles()
    fresh = quarantine.payload(profiles, quarantine.select(profiles))
    assert frozen["sha256"] == fresh["sha256"]
    assert frozen["alert_ids"] == fresh["alert_ids"]


def test_no_lookalike_is_quarantined():
    if not quarantine.QUARANTINE_PATH.is_file():
        pytest.skip("quarantine.json not built yet")
    lookalikes = {json.loads(line)["alert_id"]
                  for line in (quarantine.ALERTS_DIR / "lookalike.jsonl")
                  .read_text(encoding="utf-8").splitlines() if line.strip()}
    assert lookalikes
    assert not (quarantine.quarantined_ids() & lookalikes)


def test_abstention_cases_survive_the_quarantine():
    """The thin bundles are the abstention cases. Spending all of them on development
    would leave Module 5 with nothing to measure abstention on."""
    if not quarantine.QUARANTINE_PATH.is_file():
        pytest.skip("quarantine.json not built yet")
    counts = quarantine.read()["counts"]
    assert counts["thin_alerts_remaining"] >= 1


def test_the_quarantine_is_a_small_share_of_the_corpus():
    if not quarantine.QUARANTINE_PATH.is_file():
        pytest.skip("quarantine.json not built yet")
    counts = quarantine.read()["counts"]
    assert counts["quarantined"] / counts["real_alerts"] <= 0.15


# --------------------------------------------------------------------------- #
# Tamper detection: the two ways a frozen file can stop being frozen
# --------------------------------------------------------------------------- #

def _frozen_copy(tmp_path):
    if not quarantine.QUARANTINE_PATH.is_file():
        pytest.skip("quarantine.json not built yet")
    body = quarantine.read()
    path = tmp_path / "quarantine.json"
    return body, path


def test_editing_the_file_without_updating_its_hash_is_caught(tmp_path):
    """The important case. If verification compared only the hash the file STORES, an
    edit that left that field alone would pass - the file would vouch for itself."""
    body, path = _frozen_copy(tmp_path)
    body["alert_ids"] = body["alert_ids"][:-1]
    path.write_text(json.dumps(body, indent=2), encoding="utf-8")
    assert quarantine.run(path=path) == quarantine.EXIT_FROZEN_MISMATCH


def test_editing_the_file_and_recomputing_its_hash_is_also_caught(tmp_path):
    """A self-consistent file that is no longer what the criteria select."""
    body, path = _frozen_copy(tmp_path)
    body["alert_ids"] = body["alert_ids"][:-1]
    body["sha256"] = quarantine.freeze_hash(body)
    path.write_text(json.dumps(body, indent=2), encoding="utf-8")
    assert quarantine.run(path=path) == quarantine.EXIT_FROZEN_MISMATCH


def test_an_untouched_frozen_file_verifies(tmp_path):
    body, path = _frozen_copy(tmp_path)
    path.write_text(json.dumps(body, indent=2, sort_keys=True), encoding="utf-8")
    assert quarantine.run(path=path) == quarantine.EXIT_OK


def test_refreeze_writes_a_fresh_file(tmp_path):
    if not quarantine.QUARANTINE_PATH.is_file():
        pytest.skip("quarantine.json not built yet")
    path = tmp_path / "quarantine.json"
    assert quarantine.run(refreeze=True, path=path) == quarantine.EXIT_OK
    assert quarantine.read(path)["sha256"] == quarantine.read()["sha256"]


# --------------------------------------------------------------------------- #
# A look-alike's parent is never quarantined
# --------------------------------------------------------------------------- #

def test_lookalike_parents_are_ineligible():
    """A twin and its parent share one split group, so quarantining the parent would drag
    the twin in or orphan it. Every alert is made a parent here, so nothing may be picked."""
    everything_is_a_parent = tuple(
        profile(n, is_lookalike_parent=True) for n in range(60))
    assert quarantine.select(everything_is_a_parent) == []


def test_marking_any_selected_alert_as_a_parent_removes_it(profiles):
    """The property under test, for every alert the criteria picked in turn: flag it as a
    twin's parent and it is no longer selected. Written without assuming which criterion
    claimed it - the criteria run in declared order and an earlier one can take an alert a
    later one wanted, and some criteria (withheld_evidence) have only one eligible alert in
    the whole corpus, so they simply do not fire once it is gone."""
    for victim, _ in quarantine.select(profiles):
        amended = tuple(
            quarantine.Profile(**{**p.__dict__, "is_lookalike_parent": True})
            if p.alert_id == victim.alert_id else p
            for p in profiles)
        chosen = {p.alert_id for p, _ in quarantine.select(amended)}
        assert victim.alert_id not in chosen, victim.alert_id
        assert not any(p.is_lookalike_parent for p, _ in quarantine.select(amended))


def test_parent_ids_are_read_from_provenance_only(tmp_path):
    path = tmp_path / "lookalike.jsonl"
    path.write_text(
        json.dumps({"alert_id": "A-000000000001", "origin": "lookalike",
                    "provenance": {"derived_from": "A-000000000099"}}) + "\n"
        + json.dumps({"alert_id": "A-000000000002", "origin": "lookalike",
                      "provenance": {"derived_from": None}}) + "\n",
        encoding="utf-8")
    assert quarantine.lookalike_parent_ids(path) == frozenset({"A-000000000099"})


def test_parent_ids_is_empty_when_no_lookalikes_exist(tmp_path):
    assert quarantine.lookalike_parent_ids(tmp_path / "nope.jsonl") == frozenset()


def test_no_quarantined_alert_is_a_lookalike_parent():
    if not quarantine.QUARANTINE_PATH.is_file():
        pytest.skip("quarantine.json not built yet")
    assert not (quarantine.quarantined_ids() & quarantine.lookalike_parent_ids())
