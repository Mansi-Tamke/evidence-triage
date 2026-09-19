"""Tests for corpus.split - grouping, stratification, template hold-out and the freeze."""

from __future__ import annotations

import json

import pytest

from corpus import split


def real_alert(n: int) -> dict:
    return {"alert_id": f"A-{n:012d}", "origin": "real",
            "rule": {"rule_id": "r1", "title": "Rule", "level": "high", "tags": []},
            "timestamp": "2020-10-18T19:50:09Z", "host": "WKST-01", "user": "frodo",
            "event": {"CommandLine": f"tool.exe --run {n}"},
            "provenance": {"dataset": "SDWIN-201018195009", "source_file": "events.json",
                           "record_index": n, "template_id": None, "derived_from": None}}


def twin(n: int, parent: int, template: str = "LT-01") -> dict:
    alert = real_alert(n)
    alert["origin"] = "lookalike"
    alert["provenance"] = {"dataset": None, "source_file": None, "record_index": None,
                           "template_id": template, "derived_from": f"A-{parent:012d}"}
    return alert


def label(alert_id: str, value: str) -> dict:
    return {"alert_id": alert_id, "label": value, "label_source": "manual_review",
            "rationale": "Protocol R3: decided from the command line and the parent process",
            "attack_techniques": [], "pair_id": None, "split": "unassigned",
            "labelled_by": "mansi", "labelled_at": "2026-09-19T00:00:00Z"}


def corpus(size: int = 60, templates: tuple[str, ...] = ("LT-01", "LT-02", "LT-03", "LT-04")):
    alerts = [real_alert(n) for n in range(1, size + 1)]
    twins = [twin(1000 + n, n, templates[n % len(templates)]) for n in range(1, size // 2 + 1)]
    alerts += twins
    labels = {}
    for index, alert in enumerate(alerts):
        value = "malicious" if index % 2 == 0 else "benign"
        labels[alert["alert_id"]] = label(alert["alert_id"], value)
    return alerts, labels


# ---- readiness ---------------------------------------------------------------

def test_unlabelled_alerts_block_the_split():
    alerts, labels = corpus()
    labels.pop(alerts[0]["alert_id"])
    problems = split.readiness(alerts, labels)
    assert any("unlabelled" in p for p in problems)


def test_a_corpus_without_twins_is_not_ready():
    alerts = [real_alert(n) for n in range(1, 5)]
    labels = {a["alert_id"]: label(a["alert_id"], "benign") for a in alerts}
    assert any("look-alike" in p for p in split.readiness(alerts, labels))


def test_a_ready_corpus_reports_no_problems():
    alerts, labels = corpus()
    assert split.readiness(alerts, labels) == []


# ---- grouping ----------------------------------------------------------------

def test_a_twin_shares_its_parents_group():
    assert split.group_key(twin(1001, 1)) == split.group_key(real_alert(1)) == "A-000000000001"


def test_no_pair_ever_crosses_the_split():
    alerts, labels = corpus()
    assignment = split.assign(alerts, labels)
    for alert in alerts:
        if alert["origin"] == "lookalike":
            parent = alert["provenance"]["derived_from"]
            assert assignment[alert["alert_id"]] == assignment[parent]


def test_report_counts_groups_crossing_the_split_as_zero():
    alerts, labels = corpus()
    report = split.describe(alerts, labels, split.assign(alerts, labels))
    assert report["groups_crossing_the_split"] == 0


# ---- proportions and balance -------------------------------------------------

def test_roughly_two_thirds_of_alerts_land_in_test():
    alerts, labels = corpus()
    assignment = split.assign(alerts, labels)
    share = sum(1 for side in assignment.values() if side == "test") / len(assignment)
    assert 0.55 <= share <= 0.80


def test_both_sides_keep_a_similar_class_balance():
    alerts, labels = corpus()
    report = split.describe(alerts, labels, split.assign(alerts, labels))
    dev, test = report["malicious_share"]["dev"], report["malicious_share"]["test"]
    assert abs(dev - test) <= 0.20


def test_both_sides_contain_real_and_lookalike_alerts():
    alerts, labels = corpus()
    report = split.describe(alerts, labels, split.assign(alerts, labels))
    for side in ("dev", "test"):
        assert report["counts"][side]["origin:real"] > 0
        assert report["counts"][side]["origin:lookalike"] > 0


# ---- template hold-out -------------------------------------------------------

def test_some_templates_are_held_out_for_test_only():
    alerts, _ = corpus()
    held = split.held_out_templates(alerts)
    assert held and len(held) == 1      # 4 templates, 25% held out


def test_held_out_template_twins_never_appear_in_dev():
    alerts, labels = corpus()
    assignment = split.assign(alerts, labels)
    held = set(split.held_out_templates(alerts))
    for alert in alerts:
        if alert["origin"] == "lookalike" and alert["provenance"]["template_id"] in held:
            assert assignment[alert["alert_id"]] == "test"


# ---- reproducibility ---------------------------------------------------------

def test_the_split_is_the_same_on_every_run_and_every_machine():
    alerts, labels = corpus()
    first = split.assign(alerts, labels)
    second = split.assign(list(reversed(alerts)), labels)
    assert first == second


def test_the_test_set_fingerprint_changes_only_when_the_test_set_changes():
    alerts, labels = corpus()
    assignment = split.assign(alerts, labels)
    fingerprint = split.test_fingerprint(assignment)
    assert fingerprint == split.test_fingerprint(dict(reversed(list(assignment.items()))))

    moved = dict(assignment)
    victim = next(k for k, v in moved.items() if v == "dev")
    moved[victim] = "test"
    assert split.test_fingerprint(moved) != fingerprint


def test_labels_are_written_back_with_their_split(tmp_path, monkeypatch):
    monkeypatch.setattr(split, "LABELS_PATH", tmp_path / "labels.jsonl")
    alerts, labels = corpus()
    assignment = split.assign(alerts, labels)
    split.write_labels_with_split(labels, assignment)
    written = [json.loads(line) for line in (tmp_path / "labels.jsonl").read_text(encoding="utf-8").splitlines()]
    assert {record["split"] for record in written} == {"dev", "test"}
    assert [r["alert_id"] for r in written] == sorted(r["alert_id"] for r in written)