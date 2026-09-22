"""Tests for the determinism gate (step 2.14).

A gate that passes whatever it is given is decoration. So each check is shown
failing on the thing it exists to catch - a hash that no longer covers its
bundle, an assertion that has stopped holding, an input nobody pinned, a bundle
that dropped evidence it had room for, a view that has drifted from the bundle it
claims to render - and then shown passing on the real 158.

The fresh-process rebuild is tested twice over: once for what it reports on the
real corpus, and once against a planted mismatch, because a check that spawns a
subprocess is exactly the kind that can silently degrade into always saying yes.
"""

from __future__ import annotations

import json
from datetime import datetime, timezone

import pytest

from enrich import canon, paths, validate, views
from enrich.assemble import MAX_ITEMS, read_bundles
from enrich.models import (
    ALERT_INPUT,
    Assertion,
    BundleRecord,
    EvidenceBundle,
    EvidenceCandidate,
    EvidenceKind,
    EvidenceSource,
    Operator,
    SafeAlert,
    Withheld,
    WithheldKind,
)
from enrich.refs import Store

needs_bundles = pytest.mark.skipif(
    not paths.BUNDLES.is_file(),
    reason="bundles not built yet - run: python -m enrich build")


# --------------------------------------------------------------------------- #
# Fixtures
# --------------------------------------------------------------------------- #

def a_record(alert_id: str = "A-000000000001",
             statements=("The rule looks for something in particular.",),
             subject: str = "alert.host",
             operator: Operator = Operator.PRESENT,
             value=None,
             inputs=(ALERT_INPUT,),
             withheld: Withheld | None = None) -> BundleRecord:
    alert = SafeAlert(
        alert_id=alert_id,
        rule={"rule_id": "r1", "title": "Something Fired", "level": "high", "tags": ()},
        timestamp=datetime(2020, 7, 22, 3, 27, 53, tzinfo=timezone.utc),
        host="WORKSTATION5.example.local",
        user=None,
        event={"Image": "C:\\Windows\\System32\\regsvr32.exe"},
    )
    candidates = [
        EvidenceCandidate(
            kind=EvidenceKind.RULE_INTENT,
            statement=statement,
            assertions=(Assertion(subject=subject, operator=operator, value=value),),
            source=EvidenceSource(enricher="test_enricher", enricher_version=1,
                                  inputs=tuple(inputs)),
        )
        for statement in statements
    ]
    bundle = EvidenceBundle(alert=alert, items=canon.assign_ids(candidates),
                            withheld=withheld)
    return canon.make_record(bundle)


def a_store():
    return Store()


# --------------------------------------------------------------------------- #
# Hashes
# --------------------------------------------------------------------------- #

def test_a_correct_hash_recomputes():
    ok, detail = validate.hashes_recompute([a_record()])
    assert ok, detail


def test_a_hash_that_no_longer_covers_its_bundle_is_caught():
    record = a_record()
    tampered = BundleRecord(alert_id=record.alert_id,
                            bundle_hash="0" * 64,
                            bundle=record.bundle)
    ok, detail = validate.hashes_recompute([tampered])
    assert not ok
    assert record.alert_id in detail


def test_editing_a_statement_changes_the_hash():
    """The property the whole gate rests on: the hash is of the content."""
    first = a_record(statements=("One sentence about this alert.",))
    second = a_record(statements=("One sentence about this alert!",))
    assert first.bundle_hash != second.bundle_hash


# --------------------------------------------------------------------------- #
# Assertions
# --------------------------------------------------------------------------- #

def test_an_assertion_that_holds_passes():
    ok, detail = validate.assertions_hold([a_record()], a_store())
    assert ok, detail


def test_an_assertion_that_has_stopped_holding_is_caught():
    """Built by hand rather than by an enricher, because enrich.base would have
    refused to emit it. This is the state the gate exists to detect later."""
    record = a_record()
    broken = Assertion(subject="alert.event.Image", operator=Operator.EQUALS,
                       value="C:\\Windows\\System32\\cmd.exe")
    item = record.bundle.items[0]
    patched = EvidenceBundle(
        alert=record.bundle.alert,
        items=(item.model_copy(update={"assertions": (broken,)}),))
    ok, detail = validate.assertions_hold(
        [BundleRecord(alert_id=record.alert_id,
                      bundle_hash=canon.bundle_hash(patched), bundle=patched)],
        a_store())
    assert not ok
    assert "alert.event.Image" in detail


def test_an_assertion_on_a_field_the_alert_does_not_have_is_caught():
    record = a_record(subject="alert.event.CommandLine", operator=Operator.PRESENT)
    ok, detail = validate.assertions_hold([record], a_store())
    assert not ok
    assert "does not resolve" in detail


def test_the_count_of_re_evaluated_assertions_is_reported():
    ok, detail = validate.assertions_hold([a_record()], a_store())
    assert ok
    assert detail.startswith("1 assertion(s)")


# --------------------------------------------------------------------------- #
# Pinned inputs
# --------------------------------------------------------------------------- #

def test_the_alert_sentinel_needs_no_manifest_entry():
    ok, detail = validate.inputs_are_pinned([a_record()])
    assert ok, detail
    assert detail.startswith("0 distinct input(s) cited")


@needs_bundles
def test_a_real_reference_file_is_pinned():
    ok, detail = validate.inputs_are_pinned(
        [a_record(inputs=(ALERT_INPUT, "data/reference/rules.json"))])
    assert ok, detail


def test_an_input_nobody_pinned_is_caught():
    ok, detail = validate.inputs_are_pinned(
        [a_record(inputs=(ALERT_INPUT, "data/reference/invented.json"))])
    assert not ok
    assert "pinned in no manifest" in detail


def test_the_manifest_index_covers_every_manifest():
    index = validate._pinned_index()
    assert len(index) > 20
    assert all(len(digest) == 64 for digest in index.values())


# --------------------------------------------------------------------------- #
# Budget
# --------------------------------------------------------------------------- #

def test_a_bundle_inside_the_budget_passes():
    ok, detail = validate.budget_holds([a_record()])
    assert ok, detail


def test_a_bundle_that_withheld_evidence_it_had_room_for_is_caught():
    """B3 drops only while a bundle does not fit. A bundle that dropped something
    and then sits well under both ceilings had room, so something is wrong with
    the assembler rather than with the bundle."""
    withheld = Withheld(count=1, by_kind=(WithheldKind(kind=EvidenceKind.PREVALENCE, count=1),))
    ok, detail = validate.budget_holds([a_record(withheld=withheld)])
    assert not ok
    assert "not at either ceiling" in detail


def test_a_bundle_at_the_item_ceiling_may_withhold():
    withheld = Withheld(count=1, by_kind=(WithheldKind(kind=EvidenceKind.PREVALENCE, count=1),))
    record = a_record(statements=tuple(f"Statement number {n} about this alert."
                                       for n in range(MAX_ITEMS)),
                      withheld=withheld)
    ok, detail = validate.budget_holds([record])
    assert ok, detail


def test_the_longest_permitted_statement_is_read_from_the_model():
    assert validate.MAX_STATEMENT == 300


# --------------------------------------------------------------------------- #
# Views and manifest
# --------------------------------------------------------------------------- #

@needs_bundles
def test_the_recorded_views_match_the_bundles():
    ok, detail = validate.views_match(read_bundles())
    assert ok, detail


@needs_bundles
def test_a_view_that_has_drifted_from_its_bundle_is_caught(monkeypatch):
    records = read_bundles()
    written = views.read_views()
    first = records[0].alert_id
    drifted = {**written}
    drifted[first] = {**written[first],
                      "sha256": {**written[first]["sha256"], "bare": "0" * 64}}
    monkeypatch.setattr(views, "read_views", lambda *a, **k: drifted)
    ok, detail = validate.views_match(records)
    assert not ok
    assert first in detail


@needs_bundles
def test_the_manifest_matches_what_is_on_disk():
    ok, detail = validate.manifest_matches(read_bundles())
    assert ok, detail


@needs_bundles
def test_a_manifest_that_counts_the_wrong_number_of_bundles_is_caught():
    ok, detail = validate.manifest_matches(read_bundles()[:-1])
    assert not ok
    assert "157" in detail


# --------------------------------------------------------------------------- #
# Well-formedness
# --------------------------------------------------------------------------- #

def test_records_out_of_alert_id_order_are_caught():
    ok, detail = validate.bundles_are_well_formed(
        [a_record("A-00000000000f"), a_record("A-000000000001")])
    assert not ok
    assert "order" in detail


def test_two_records_sharing_an_alert_id_are_caught():
    ok, detail = validate.bundles_are_well_formed([a_record(), a_record()])
    assert not ok
    assert "share an alert_id" in detail


# --------------------------------------------------------------------------- #
# The fresh-process rebuild
# --------------------------------------------------------------------------- #

@needs_bundles
def test_every_bundle_rebuilds_to_the_same_hash_in_a_fresh_process():
    ok, detail = validate.rebuild_matches(read_bundles())
    assert ok, detail
    assert "158 bundle(s) rebuilt" in detail


@needs_bundles
def test_the_rebuild_check_notices_a_hash_that_does_not_match():
    """Guards against the check degrading into one that always says yes."""
    records = list(read_bundles())
    records[0] = BundleRecord(alert_id=records[0].alert_id,
                              bundle_hash="1" * 64,
                              bundle=records[0].bundle)
    ok, detail = validate.rebuild_matches(records)
    assert not ok
    assert records[0].alert_id in detail


@needs_bundles
def test_the_rebuild_uses_a_different_hash_seed_from_this_process():
    """Otherwise the two processes would share whatever ordering luck this one had."""
    import os

    assert validate.rebuild_matches.__defaults__[0] != os.environ.get("PYTHONHASHSEED")


# --------------------------------------------------------------------------- #
# The gate as a whole
# --------------------------------------------------------------------------- #

@pytest.fixture(scope="module")
def corpus():
    return read_bundles()


@needs_bundles
def test_the_real_corpus_passes_every_check(corpus):
    checks = validate.validate(corpus)
    failed = [check.name for check in checks if not check.ok]
    assert failed == []
    assert len(checks) == 19


@needs_bundles
def test_quick_mode_skips_exactly_the_slow_checks(corpus):
    full = {check.name for check in validate.validate(corpus, quick=True)}
    assert len(full) == 16
    assert not any("fresh process" in name for name in full)
    assert not any("a real build opens" in name for name in full)


@needs_bundles
def test_the_gate_reruns_the_leakage_rules_rather_than_restating_them(corpus):
    """One definition of each rule. A second copy here would drift from 2.13."""
    from enrich import leakage

    names = {check.name for check in validate.validate(corpus, quick=True)}
    for finding in leakage.source_checks() + leakage.bundle_checks(corpus):
        assert f"leakage: {finding.check}" in names


@needs_bundles
def test_the_cli_succeeds_and_says_how_many_checks_ran(capsys):
    assert validate.run() == 0
    printed = capsys.readouterr().out
    assert "all 19 checks passed on 158 bundle(s)" in printed


@needs_bundles
def test_the_cli_says_what_quick_mode_left_out(capsys):
    assert validate.run(quick=True) == 0
    printed = capsys.readouterr().out
    assert "--quick mode" in printed
    assert "all 16 checks passed" in printed


# --------------------------------------------------------------------------- #
# The standalone script
# --------------------------------------------------------------------------- #

def test_the_verify_script_exists_and_declares_its_steps():
    script = paths.PROJECT_ROOT / "verify_evidence.py"
    assert script.is_file()
    source = script.read_text(encoding="utf-8")
    for command in ("check", "refs", "build", "validate", "leakage"):
        assert f'"{command}"' in source, f"verify_evidence.py never runs `enrich {command}`"


def test_the_verify_script_reports_the_headline_numbers():
    import importlib.util

    spec = importlib.util.spec_from_file_location(
        "verify_evidence", paths.PROJECT_ROOT / "verify_evidence.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    if not (paths.EVIDENCE / "manifest.json").is_file():
        pytest.skip("nothing built yet")
    lines = module.headline_numbers()
    assert any("bundles:" in line for line in lines)
    assert any("leakage:" in line for line in lines)
    assert any("perfect separator" in line for line in lines)
