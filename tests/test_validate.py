"""Tests for corpus.validate - each check must fail when the property it guards is broken."""

from __future__ import annotations

import json

import pytest

from corpus import validate
from corpus.models import compute_alert_id
from datetime import datetime, timezone

TS = datetime(2020, 10, 18, 19, 50, 9, tzinfo=timezone.utc)


def alert(n: int = 1, origin: str = "real", parent: str | None = None, command: str | None = None) -> dict:
    event = {"CommandLine": command or f"tool.exe --run {n}"}
    record = {
        "alert_id": compute_alert_id("r1", TS, "WKST-01", event),
        "origin": origin,
        "rule": {"rule_id": "r1", "title": "Rule", "level": "high", "tags": []},
        "timestamp": "2020-10-18T19:50:09Z", "host": "WKST-01", "user": "frodo", "event": event,
        "provenance": {"dataset": "SDWIN-201018195009", "source_file": "events.json",
                       "record_index": n, "template_id": None, "derived_from": None},
    }
    if origin == "lookalike":
        record["provenance"] = {"dataset": None, "source_file": None, "record_index": None,
                                "template_id": "LT-01", "derived_from": parent}
    return record


def label(alert_id: str, value: str = "malicious", split: str = "dev",
          rationale: str = "Protocol R3: decided from the command line and its parent process") -> dict:
    return {"alert_id": alert_id, "label": value, "label_source": "manual_review",
            "rationale": rationale, "attack_techniques": [], "pair_id": None, "split": split,
            "labelled_by": "mansi", "labelled_at": "2026-09-19T00:00:00Z"}


# ---- schema and identity -----------------------------------------------------

def test_valid_alerts_pass_the_schema_check():
    assert validate.check_schema([alert(1), alert(2)]).status == validate.PASS


def test_an_id_that_does_not_match_its_content_fails():
    tampered = alert(1)
    tampered["event"]["CommandLine"] = "something else entirely"
    assert validate.check_schema([tampered]).status == validate.FAIL


def test_an_empty_corpus_fails_rather_than_passing_vacuously():
    assert validate.check_schema([]).status == validate.FAIL


def test_duplicate_ids_fail():
    duplicate = alert(1)
    assert validate.check_unique_ids([duplicate, dict(duplicate)]).status == validate.FAIL


# ---- answer-key separation ---------------------------------------------------

def test_an_alert_carrying_a_label_field_fails():
    leaked = {**alert(1), "label": "malicious"}
    result = validate.check_no_answer_key_in_alerts([leaked])
    assert result.status == validate.FAIL and "label" in result.detail


def test_a_label_hidden_inside_the_event_also_fails():
    leaked = alert(1)
    leaked["event"]["label"] = "benign"
    assert validate.check_no_answer_key_in_alerts([leaked]).status == validate.FAIL


def test_clean_alerts_pass():
    assert validate.check_no_answer_key_in_alerts([alert(1), alert(2)]).status == validate.PASS


# ---- labels ------------------------------------------------------------------

def test_missing_labels_are_pending_not_failure():
    alerts = [alert(1), alert(2)]
    results = validate.check_labels(alerts, [label(alerts[0]["alert_id"])])
    assert results[1].status == validate.PENDING


def test_a_label_for_an_unknown_alert_fails():
    results = validate.check_labels([alert(1)], [label("A-999999999999")])
    assert results[1].status == validate.FAIL


def test_full_coverage_passes():
    alerts = [alert(1), alert(2)]
    results = validate.check_labels(alerts, [label(a["alert_id"]) for a in alerts])
    assert results[0].status == results[1].status == validate.PASS


# ---- pairs -------------------------------------------------------------------

def test_a_twin_sharing_its_parents_label_fails():
    parent = alert(1)
    twin = alert(2, origin="lookalike", parent=parent["alert_id"], command="tool.exe --other")
    labels = {parent["alert_id"]: label(parent["alert_id"], "malicious"),
              twin["alert_id"]: label(twin["alert_id"], "malicious")}
    assert validate.check_pairs([parent, twin], labels).status == validate.FAIL


def test_a_proper_pair_passes():
    parent = alert(1)
    twin = alert(2, origin="lookalike", parent=parent["alert_id"], command="tool.exe --other")
    labels = {parent["alert_id"]: label(parent["alert_id"], "malicious"),
              twin["alert_id"]: label(twin["alert_id"], "benign")}
    assert validate.check_pairs([parent, twin], labels).status == validate.PASS


def test_a_twin_with_no_parent_in_the_corpus_fails():
    twin = alert(2, origin="lookalike", parent="A-999999999999")
    assert validate.check_pairs([twin], {}).status == validate.FAIL


# ---- balance and rationales --------------------------------------------------

def test_a_single_class_corpus_fails_the_balance_check():
    labels = [label(f"A-{n:012d}") for n in range(10)]
    assert validate.check_balance(labels).status == validate.FAIL


def test_a_thin_minority_class_warns():
    labels = [label(f"A-{n:012d}", "malicious") for n in range(19)] + [label("A-999999999999", "benign")]
    assert validate.check_balance(labels).status == validate.WARN


def test_a_balanced_corpus_passes():
    labels = ([label(f"A-{n:012d}", "malicious") for n in range(5)]
              + [label(f"B-{n:012d}", "benign") for n in range(5)])
    assert validate.check_balance(labels).status == validate.PASS


def test_a_contradictory_rationale_warns():
    labels = [label("A-000000000001", "benign", rationale="Protocol R3: obfuscated powershell")]
    assert validate.check_rationales(labels).status == validate.WARN


# ---- provenance --------------------------------------------------------------

def test_an_alert_outside_the_manifest_fails(tmp_path, monkeypatch):
    manifest = {"datasets": {"SDWIN-201018195009": {"members": [{"name": "other.json"}]}}}
    path = tmp_path / "manifest-raw.json"
    path.write_text(json.dumps(manifest), encoding="utf-8")
    monkeypatch.setattr(validate, "MANIFEST_PATH", path)
    assert validate.check_provenance([alert(1)]).status == validate.FAIL


def test_an_alert_inside_the_manifest_passes(tmp_path, monkeypatch):
    manifest = {"datasets": {"SDWIN-201018195009": {"members": [{"name": "events.json"}]}}}
    path = tmp_path / "manifest-raw.json"
    path.write_text(json.dumps(manifest), encoding="utf-8")
    monkeypatch.setattr(validate, "MANIFEST_PATH", path)
    assert validate.check_provenance([alert(1)]).status == validate.PASS


def test_no_manifest_is_pending(tmp_path, monkeypatch):
    monkeypatch.setattr(validate, "MANIFEST_PATH", tmp_path / "missing.json")
    assert validate.check_provenance([alert(1)]).status == validate.PENDING