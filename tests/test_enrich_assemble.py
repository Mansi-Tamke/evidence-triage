"""Tests for the bundle assembler (step 2.11).

Three groups.

Synthetic tests exercise the budget and the deduplicator with hand-built
candidates, so the rules are tested independently of whatever the corpus happens
to contain. They always run.

Corpus tests build the real 158 bundles and pin what came out: the one alert that
exceeds the item ceiling, what was dropped from it, and the fact that the K11
policy disclosure survived the drop. They need the reference data and skip
without it.

One invariant is tested on its own because getting it wrong would be invisible:
the character count the budget decides on must equal the length of the string the
renderer produces. A budget measured against a different string from the one that
reaches the model is not a budget.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
from datetime import datetime, timezone

import pytest

from enrich import assemble, canon, paths
from enrich.assemble import (
    DROP_ORDER,
    MAX_CHARS,
    MAX_ITEMS,
    BudgetExceeded,
    apply_budget,
    deduplicate,
    is_exempt,
    rendered_evidence,
)
from enrich.enrichers import all_enrichers
from enrich.enrichers.context import POLICY_SUBJECT_PREFIX
from enrich.models import (
    ALERT_INPUT,
    Assertion,
    EvidenceCandidate,
    EvidenceKind,
    EvidenceSource,
    Operator,
    SafeAlert,
    Withheld,
    WithheldKind,
)

needs_refs = pytest.mark.skipif(
    not (paths.REFERENCE / "baseline.json").is_file(),
    reason="reference data not built yet - run: python -m enrich refs")


# --------------------------------------------------------------------------- #
# Fixtures
# --------------------------------------------------------------------------- #

def a_candidate(kind: EvidenceKind, statement: str, subject: str = "alert.host",
                enricher: str = "test_enricher") -> EvidenceCandidate:
    return EvidenceCandidate(
        kind=kind,
        statement=statement,
        assertions=(Assertion(subject=subject, operator=Operator.PRESENT),),
        source=EvidenceSource(enricher=enricher, enricher_version=1, inputs=(ALERT_INPUT,)),
    )


def many(kind: EvidenceKind, count: int, tag: str = "") -> list[EvidenceCandidate]:
    return [a_candidate(kind, f"Statement {tag}{n} about the {kind.value} of this alert.")
            for n in range(count)]


def a_policy_candidate() -> EvidenceCandidate:
    return a_candidate(EvidenceKind.PREVALENCE,
                       "This project reports only what is widespread, never what is rare.",
                       subject=f"{POLICY_SUBJECT_PREFIX}widespread_min_recordings")


def a_safe_alert() -> SafeAlert:
    return SafeAlert(
        alert_id="A-000000000001",
        rule={"rule_id": "r1", "title": "Something Fired", "level": "medium", "tags": ()},
        timestamp=datetime(2020, 7, 22, 3, 27, 53, tzinfo=timezone.utc),
        host="WORKSTATION5.example.local",
        user=None,
        event={"Image": "C:\\Windows\\System32\\regsvr32.exe"},
    )


def ordered(candidates):
    """Canonical order, which is what apply_budget is documented to expect."""
    return sorted(candidates, key=canon.candidate_sort_key)


# --------------------------------------------------------------------------- #
# The drop-priority table
# --------------------------------------------------------------------------- #

def test_the_drop_table_covers_every_kind_exactly_once():
    listed = [kind for kind, _ in DROP_ORDER]
    assert sorted(k.value for k in listed) == sorted(k.value for k in EvidenceKind)
    assert len(set(listed)) == len(listed)


def test_every_position_in_the_drop_table_states_a_reason():
    for kind, reason in DROP_ORDER:
        assert len(reason) > 30, f"{kind.value} has no stated reason for its position"


def test_drop_priority_is_not_the_reading_order():
    """If it were, absence would be dropped first and rule_intent last - the
    opposite of what the taxonomy is worth. See the module docstring."""
    assert [kind for kind, _ in DROP_ORDER] != list(EvidenceKind)


def test_the_most_and_least_droppable_kinds_are_pinned():
    assert DROP_ORDER[0][0] is EvidenceKind.PREVALENCE
    assert DROP_ORDER[-1][0] is EvidenceKind.RULE_INTENT


# --------------------------------------------------------------------------- #
# Deduplication
# --------------------------------------------------------------------------- #

def test_identical_candidates_collapse_to_one():
    one = a_candidate(EvidenceKind.RULE_INTENT, "The rule looks for a renamed binary.")
    kept, problems = deduplicate([one, one, one])
    assert len(kept) == 1
    assert problems == ()


def test_two_facts_wearing_one_sentence_is_a_problem_not_a_merge():
    """A quiet merge here would hide a real bug: two enrichers claiming the same
    thing from different inputs. A citation to that id would be ambiguous."""
    first = a_candidate(EvidenceKind.RULE_INTENT, "The same sentence twice over.",
                        enricher="alpha")
    second = a_candidate(EvidenceKind.TECHNIQUE, "The same sentence twice over.",
                         enricher="beta")
    kept, problems = deduplicate([first, second])
    assert len(kept) == 1
    assert len(problems) == 1
    assert "alpha" in problems[0] and "beta" in problems[0]


def test_deduplication_ignores_the_order_it_was_given():
    candidates = many(EvidenceKind.COMMAND_LINE, 6)
    forward, _ = deduplicate(candidates)
    backward, _ = deduplicate(list(reversed(candidates)))
    assert [c.statement for c in forward] == [c.statement for c in backward]


def test_deduplication_returns_canonical_order():
    candidates = many(EvidenceKind.ABSENCE, 4) + many(EvidenceKind.RULE_INTENT, 4)
    kept, _ = deduplicate(list(reversed(candidates)))
    assert list(kept) == ordered(kept)


# --------------------------------------------------------------------------- #
# The budget: when it does nothing
# --------------------------------------------------------------------------- #

def test_a_bundle_inside_the_budget_is_untouched():
    candidates = ordered(many(EvidenceKind.RULE_INTENT, 10))
    kept, withheld = apply_budget(candidates)
    assert list(kept) == candidates
    assert withheld is None


def test_exactly_at_the_item_ceiling_nothing_is_dropped():
    candidates = ordered(many(EvidenceKind.PREVALENCE, MAX_ITEMS))
    kept, withheld = apply_budget(candidates)
    assert len(kept) == MAX_ITEMS
    assert withheld is None


def test_nothing_withheld_is_written_as_no_field_not_an_empty_one():
    """One way to say each state: `withheld` is absent, or it names a drop."""
    _, withheld = apply_budget(ordered(many(EvidenceKind.RULE_INTENT, 3)))
    assert withheld is None


# --------------------------------------------------------------------------- #
# The budget: when it fires
# --------------------------------------------------------------------------- #

def test_one_item_over_drops_exactly_one():
    candidates = ordered(many(EvidenceKind.PREVALENCE, MAX_ITEMS + 1))
    kept, withheld = apply_budget(candidates)
    assert len(kept) == MAX_ITEMS
    assert withheld.count == 1
    assert withheld.by_kind == (WithheldKind(kind=EvidenceKind.PREVALENCE, count=1),)


def test_the_lowest_priority_kind_goes_first():
    candidates = ordered(many(EvidenceKind.RULE_INTENT, MAX_ITEMS, "a")
                         + many(EvidenceKind.PREVALENCE, 1, "b"))
    kept, withheld = apply_budget(candidates)
    assert withheld.by_kind == (WithheldKind(kind=EvidenceKind.PREVALENCE, count=1),)
    assert all(item.kind is EvidenceKind.RULE_INTENT for item in kept)


def test_rule_intent_survives_while_anything_else_can_go():
    candidates = ordered(many(EvidenceKind.RULE_INTENT, 5, "a")
                         + many(EvidenceKind.ABSENCE, MAX_ITEMS, "b"))
    kept, withheld = apply_budget(candidates)
    assert withheld.count == 5
    assert withheld.by_kind == (WithheldKind(kind=EvidenceKind.ABSENCE, count=5),)
    assert sum(1 for item in kept if item.kind is EvidenceKind.RULE_INTENT) == 5


def test_a_kind_is_emptied_before_the_next_one_is_touched():
    candidates = ordered(many(EvidenceKind.PREVALENCE, 3, "a")
                         + many(EvidenceKind.ABSENCE, 3, "b")
                         + many(EvidenceKind.RULE_INTENT, MAX_ITEMS, "c"))
    kept, withheld = apply_budget(candidates)
    assert withheld.count == 6
    # Dropped prevalence first, then absence; reported in reading order, in which
    # prevalence comes before absence. The two orders are independent on purpose.
    assert withheld.by_kind == (
        WithheldKind(kind=EvidenceKind.PREVALENCE, count=3),
        WithheldKind(kind=EvidenceKind.ABSENCE, count=3),
    )
    assert all(item.kind is EvidenceKind.RULE_INTENT for item in kept)


def test_within_a_kind_the_tail_goes_first():
    candidates = ordered(many(EvidenceKind.PREVALENCE, MAX_ITEMS + 2))
    last_two = [c.statement for c in candidates[-2:]]
    kept, _ = apply_budget(candidates)
    survived = [c.statement for c in kept]
    assert not any(statement in survived for statement in last_two)


def test_items_are_dropped_whole_never_shortened():
    candidates = ordered(many(EvidenceKind.PREVALENCE, MAX_ITEMS + 3))
    kept, _ = apply_budget(candidates)
    originals = {c.statement for c in candidates}
    assert all(item.statement in originals for item in kept)


def test_the_character_ceiling_can_fire_on_its_own():
    long_statement = "The command line quoted in full: " + "A" * 250
    candidates = ordered([a_candidate(EvidenceKind.PREVALENCE, f"{long_statement} {n}")
                          for n in range(30)])
    kept, withheld = apply_budget(candidates, max_chars=2_000)
    assert len(kept) < 30
    assert withheld is not None
    assert len(rendered_evidence(_numbered(kept), withheld)) <= 2_000


def test_the_disclosure_itself_counts_against_the_character_ceiling():
    """Dropping adds a sentence. If that sentence were free, a bundle could sit
    one line over the ceiling for ever."""
    candidates = ordered(many(EvidenceKind.PREVALENCE, 12))
    numbered_all = _numbered(candidates)
    ceiling = len(rendered_evidence(numbered_all)) - 5
    kept, withheld = apply_budget(candidates, max_chars=ceiling)
    assert len(rendered_evidence(_numbered(kept), withheld)) <= ceiling


# --------------------------------------------------------------------------- #
# The exemption (spec rule B4)
# --------------------------------------------------------------------------- #

def test_the_policy_disclosure_is_recognised_by_what_it_asserts_on():
    assert is_exempt(a_policy_candidate())
    assert not is_exempt(a_candidate(EvidenceKind.PREVALENCE, "Something is widespread here."))


def test_rewording_the_policy_statement_does_not_lose_its_exemption():
    reworded = a_candidate(EvidenceKind.PREVALENCE,
                           "Rarity is never claimed by this system, by policy.",
                           subject=f"{POLICY_SUBJECT_PREFIX}statement")
    assert is_exempt(reworded)


def test_the_policy_disclosure_survives_heavy_budget_pressure():
    candidates = ordered([a_policy_candidate()] + many(EvidenceKind.PREVALENCE, MAX_ITEMS + 10))
    kept, withheld = apply_budget(candidates)
    assert any(is_exempt(item) for item in kept)
    assert withheld.count == 11


def test_over_budget_with_nothing_droppable_is_a_build_failure():
    candidates = ordered([a_candidate(EvidenceKind.PREVALENCE, f"Policy sentence number {n}.",
                                      subject=f"{POLICY_SUBJECT_PREFIX}statement")
                          for n in range(MAX_ITEMS + 1)])
    with pytest.raises(BudgetExceeded):
        apply_budget(candidates)


# --------------------------------------------------------------------------- #
# The disclosure sentence
# --------------------------------------------------------------------------- #

def test_the_disclosure_names_the_count_and_the_kind():
    withheld = Withheld(count=3, by_kind=(WithheldKind(kind=EvidenceKind.PREVALENCE, count=3),))
    assert "3 prevalence items" in withheld.sentence()


def test_the_disclosure_is_singular_for_one_item():
    withheld = Withheld(count=1, by_kind=(WithheldKind(kind=EvidenceKind.ABSENCE, count=1),))
    assert "1 absence item." in withheld.sentence()
    assert "items" not in withheld.sentence().split(":")[1].split(".")[0]


def test_the_disclosure_lists_several_kinds_readably():
    withheld = Withheld(count=6, by_kind=(
        WithheldKind(kind=EvidenceKind.HOST_CONTEXT, count=2),
        WithheldKind(kind=EvidenceKind.PREVALENCE, count=3),
        WithheldKind(kind=EvidenceKind.ABSENCE, count=1),
    ))
    sentence = withheld.sentence()
    assert "2 host context items, 3 prevalence items, and 1 absence item" in sentence


def test_the_disclosure_says_that_nothing_was_shortened():
    withheld = Withheld(count=1, by_kind=(WithheldKind(kind=EvidenceKind.PREVALENCE, count=1),))
    assert "nothing was shortened" in withheld.sentence()


def test_a_withheld_summary_must_add_up():
    with pytest.raises(ValueError, match="does not match"):
        Withheld(count=5, by_kind=(WithheldKind(kind=EvidenceKind.PREVALENCE, count=1),))


def test_a_withheld_summary_names_each_kind_once():
    with pytest.raises(ValueError, match="twice"):
        Withheld(count=2, by_kind=(WithheldKind(kind=EvidenceKind.PREVALENCE, count=1),
                                   WithheldKind(kind=EvidenceKind.PREVALENCE, count=1)))


def test_a_withheld_summary_is_in_reading_order():
    with pytest.raises(ValueError, match="declaration order"):
        Withheld(count=2, by_kind=(WithheldKind(kind=EvidenceKind.ABSENCE, count=1),
                                   WithheldKind(kind=EvidenceKind.RULE_INTENT, count=1)))


# --------------------------------------------------------------------------- #
# The invariant that would be invisible if it broke
# --------------------------------------------------------------------------- #

def _numbered(candidates):
    return canon.assign_ids(list(candidates))


@pytest.mark.parametrize("count", [1, 8, 9, 10, 11, 39, 40])
def test_the_budget_counts_exactly_what_the_renderer_produces(count):
    """E1..E9 are two characters wide and E10.. are three. The budget is decided
    before numbering, so it has to predict that width exactly."""
    candidates = ordered(many(EvidenceKind.RULE_INTENT, count))
    projected = assemble._projected_chars(candidates, None)
    assert projected == len(rendered_evidence(_numbered(candidates)))


def test_the_prediction_holds_with_a_disclosure_too():
    candidates = ordered(many(EvidenceKind.RULE_INTENT, 12))
    withheld = Withheld(count=1, by_kind=(WithheldKind(kind=EvidenceKind.PREVALENCE, count=1),))
    assert (assemble._projected_chars(candidates, withheld)
            == len(rendered_evidence(_numbered(candidates), withheld)))


def test_the_rendered_view_shows_statements_and_nothing_machine_readable():
    """Assertions and sources are the verifier's material, not the model's."""
    candidates = ordered(many(EvidenceKind.RULE_INTENT, 3))
    view = rendered_evidence(_numbered(candidates))
    assert "alert.host" not in view
    assert "test_enricher" not in view
    assert "present" not in view
    assert view.count("\n") == 2


# --------------------------------------------------------------------------- #
# Reading the corpus
# --------------------------------------------------------------------------- #

def test_alerts_are_ordered_by_id_not_by_file():
    alerts = assemble.load_alerts()
    ids = [alert.alert_id for alert in alerts]
    assert ids == sorted(ids)
    assert len(set(ids)) == len(ids)


def test_the_output_order_does_not_reveal_which_file_an_alert_came_from():
    """Concatenating real.jsonl then lookalike.jsonl would put every look-alike
    at the end of bundles.jsonl, so a line's position would leak the origin that
    rule L2 exists to hide."""
    alerts = assemble.load_alerts()
    positions = [index for index, alert in enumerate(alerts) if alert.origin != "real"]
    assert positions, "the corpus has no look-alikes to check"
    assert max(positions) - min(positions) > len(positions), \
        "look-alike alerts are contiguous in the output order"


def test_a_missing_alert_file_says_which_one(tmp_path):
    with pytest.raises(FileNotFoundError, match="missing.jsonl"):
        assemble.load_alerts([tmp_path / "missing.jsonl"])


def test_a_malformed_line_names_the_file_and_the_line(tmp_path):
    bad = tmp_path / "broken.jsonl"
    bad.write_text('{"alert_id": "nope"}\n', encoding="utf-8")
    with pytest.raises(ValueError, match="line 1"):
        assemble.load_alerts([bad])


# --------------------------------------------------------------------------- #
# Building against the real corpus
# --------------------------------------------------------------------------- #

@pytest.fixture(scope="module")
def corpus_report():
    from enrich.refs import Store
    return assemble.build_corpus(assemble.load_alerts(), Store())


@needs_refs
def test_the_whole_corpus_builds_with_no_problems(corpus_report):
    assert corpus_report.problems == ()
    assert corpus_report.ok


@needs_refs
def test_every_alert_gets_a_bundle(corpus_report):
    assert len(corpus_report.records()) == 158


@needs_refs
def test_measured_bundle_sizes(corpus_report):
    """Pinned so a change in any enricher shows up as a number, not a feeling."""
    items = corpus_report.statistics()["items"]
    assert items["total"] == 3890
    assert items["min"] == 16
    assert items["median"] == 24.0
    assert items["max"] == MAX_ITEMS


@needs_refs
def test_exactly_one_bundle_hits_the_ceiling(corpus_report):
    withheld = corpus_report.statistics()["withheld"]
    assert withheld["bundles"] == 1
    assert withheld["items"] == 1
    assert withheld["by_kind"] == {"prevalence": 1}


@needs_refs
def test_the_bundle_that_was_trimmed_kept_its_policy_disclosure(corpus_report):
    """The regression this table exists for: an earlier ordering bug dropped a
    rule_intent item here - the highest-priority kind - instead of a prevalence
    one."""
    trimmed = [record for record in corpus_report.records()
               if record.bundle.withheld is not None]
    assert len(trimmed) == 1
    bundle = trimmed[0].bundle
    assert bundle.alert.alert_id == "A-5a3930fedb9f"
    assert bundle.withheld.by_kind[0].kind is EvidenceKind.PREVALENCE
    assert sum(1 for item in bundle.items if is_exempt(item)) == 1
    assert sum(1 for item in bundle.items if item.kind is EvidenceKind.RULE_INTENT) == 2


@needs_refs
def test_no_rendered_view_comes_near_the_character_ceiling(corpus_report):
    chars = corpus_report.statistics()["rendered_chars"]
    assert chars["max"] < MAX_CHARS
    assert chars["max"] == 5228


@needs_refs
def test_every_bundle_is_numbered_from_one_with_no_gaps(corpus_report):
    for record in corpus_report.records():
        ids = [item.evidence_id for item in record.bundle.items]
        assert ids == [f"E{n}" for n in range(1, len(ids) + 1)]


@needs_refs
def test_every_recorded_hash_recomputes(corpus_report):
    for record in corpus_report.records():
        assert canon.bundle_hash(record.bundle) == record.bundle_hash


@needs_refs
def test_every_bundle_hash_is_distinct(corpus_report):
    hashes = [record.bundle_hash for record in corpus_report.records()]
    assert len(set(hashes)) == len(hashes)


@needs_refs
def test_no_bundle_names_an_alert_file_as_an_input(corpus_report):
    for record in corpus_report.records():
        for item in record.bundle.items:
            for name in item.source.inputs:
                assert not name.startswith("data/alerts/")
                assert not name.startswith("data/metadata/")


@needs_refs
def test_no_bundle_mentions_origin_or_provenance_anywhere(corpus_report):
    """EvidenceBundle enforces this on the keys; this checks the serialised text
    for the values, which is the form that would actually reach a model."""
    for record in corpus_report.records()[:40]:
        text = canon.canonical_json(record.model_dump(mode="json"))
        assert "lookalike" not in text.casefold()
        assert "provenance" not in text.casefold()


# --------------------------------------------------------------------------- #
# Writing and reading back
# --------------------------------------------------------------------------- #

@needs_refs
def test_bundles_round_trip_through_the_file(corpus_report, tmp_path):
    path = tmp_path / "bundles.jsonl"
    assemble.write_bundles(corpus_report.records(), path)
    back = assemble.read_bundles(path)
    assert len(back) == len(corpus_report.records())
    assert [record.bundle_hash for record in back] == \
           [record.bundle_hash for record in corpus_report.records()]


@needs_refs
def test_the_written_file_is_ascii_with_unix_line_endings(corpus_report, tmp_path):
    """The file is hashed into the manifest, so a build on Windows and a build on
    Linux have to produce the same bytes."""
    path = tmp_path / "bundles.jsonl"
    assemble.write_bundles(corpus_report.records()[:5], path)
    data = path.read_bytes()
    assert b"\r" not in data
    assert data.endswith(b"\n")
    data.decode("ascii")


@needs_refs
def test_the_file_is_ordered_by_alert_id(corpus_report, tmp_path):
    path = tmp_path / "bundles.jsonl"
    assemble.write_bundles(corpus_report.records(), path)
    ids = [json.loads(line)["alert_id"] for line in path.read_text().splitlines()]
    assert ids == sorted(ids)


@needs_refs
def test_the_manifest_pins_its_inputs_and_its_outputs(corpus_report, tmp_path):
    from enrich import views

    path = tmp_path / "bundles.jsonl"
    views_path = tmp_path / "views.jsonl"
    assemble.write_bundles(corpus_report.records(), path)
    views.write_views(corpus_report.records(), views_path)
    payload = assemble.manifest(corpus_report, all_enrichers(), path, views_path)
    assert payload["builder_version"] == assemble.BUILDER_VERSION
    assert payload["budget"] == {"max_items": MAX_ITEMS, "max_chars": MAX_CHARS}
    assert len(payload["enrichers"]) == 12
    assert {entry["path"] for entry in payload["built_from"]} == {
        "data/alerts/real.jsonl", "data/alerts/lookalike.jsonl", "data/manifest-enrich.json"}
    assert payload["outputs"]["bundles"]["records"] == 158
    assert payload["outputs"]["bundles"]["sha256"] == canon.sha256_hex(path.read_bytes())
    assert payload["outputs"]["views"]["sha256"] == canon.sha256_hex(views_path.read_bytes())


@needs_refs
def test_the_manifest_is_json_serialisable_as_written(corpus_report, tmp_path):
    path = tmp_path / "bundles.jsonl"
    assemble.write_bundles(corpus_report.records()[:3], path)
    payload = assemble.manifest(corpus_report, all_enrichers(), path)
    json.dumps(payload, indent=2, sort_keys=True)


# --------------------------------------------------------------------------- #
# Reproducibility across processes
# --------------------------------------------------------------------------- #

@needs_refs
def test_the_same_corpus_builds_to_the_same_bytes_in_a_fresh_process(tmp_path):
    """The claim Module 2 exists to make, tested the only way it can be: two
    separate interpreters, with hash randomisation deliberately different."""
    script = (
        "import sys, hashlib;"
        "sys.path.insert(0, %r);"
        "from enrich import assemble;"
        "from enrich.refs import Store;"
        "report = assemble.build_corpus(assemble.load_alerts(), Store());"
        "data = ''.join(h.bundle_hash for h in report.records());"
        "print(hashlib.sha256(data.encode()).hexdigest())"
    ) % str(paths.PROJECT_ROOT)
    digests = []
    for seed in ("0", "12345"):
        # The parent environment is kept and only the seed overridden: on Windows
        # a stripped environment loses SYSTEMROOT and the interpreter will not start.
        env = {**os.environ, "PYTHONHASHSEED": seed}
        result = subprocess.run([sys.executable, "-c", script],
                                capture_output=True, text=True, env=env,
                                cwd=str(paths.PROJECT_ROOT))
        assert result.returncode == 0, result.stderr[-2000:]
        digests.append(result.stdout.strip())
    assert digests[0] == digests[1]
