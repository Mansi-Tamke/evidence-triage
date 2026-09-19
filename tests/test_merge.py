"""Tests for corpus.merge - agreement, kappa, disagreement handling and rationale checks."""

from __future__ import annotations

import json

import pytest

from corpus import merge


def label(alert_id="A-000000000001", value="malicious", labeller="mansi",
          rationale="Protocol R3: rundll32 dumped lsass memory into the user temp folder",
          source="manual_review") -> dict:
    return {"alert_id": alert_id, "label": value, "label_source": source, "rationale": rationale,
            "attack_techniques": [], "pair_id": None, "split": "unassigned",
            "labelled_by": labeller, "labelled_at": "2026-09-19T00:00:00Z"}


# ---- kappa -------------------------------------------------------------------

def test_kappa_matches_a_hand_computed_value():
    pairs = ([("malicious", "malicious")] * 8 + [("benign", "benign")] * 8
             + [("malicious", "benign")] * 2 + [("benign", "malicious")] * 2)
    # observed 0.80, expected 0.50 -> (0.80 - 0.50) / 0.50 = 0.60
    assert merge.cohens_kappa(pairs) == pytest.approx(0.6)


def test_perfect_agreement_on_one_class_has_no_kappa():
    # Everything malicious: chance agreement is already 1.0, so kappa is undefined, not 1.0.
    assert merge.cohens_kappa([("malicious", "malicious")] * 10) is None


def test_total_disagreement_gives_negative_kappa():
    pairs = [("malicious", "benign")] * 5 + [("benign", "malicious")] * 5
    assert merge.cohens_kappa(pairs) == pytest.approx(-1.0)


def test_no_shared_alerts_gives_no_kappa():
    assert merge.cohens_kappa([]) is None


# ---- merging -----------------------------------------------------------------

def test_agreed_alerts_are_settled_and_counted():
    settled, summary = merge.merge({
        "mansi": [label(), label("A-000000000002", "benign", rationale="Protocol R4: signed defender binary from program files")],
        "pratiksha": [label(labeller="pratiksha"),
                      label("A-000000000002", "benign", "pratiksha", "Protocol R4: defender scanning from its install path")],
    })
    assert len(settled) == 2
    assert summary["agreement"]["agreed"] == 2
    assert summary["agreement"]["disagreed"] == 0
    assert summary["settled"]["by_label"] == {"benign": 1, "malicious": 1}


def test_a_disagreement_is_withheld_not_silently_resolved():
    settled, summary = merge.merge({
        "mansi": [label()],
        "pratiksha": [label(value="benign", labeller="pratiksha",
                            rationale="Protocol R4: signed tool from system32 during patching")],
    })
    assert settled == []
    assert summary["agreement"]["disagreed"] == 1
    item = summary["disagreements"][0]
    assert item["labels"] == {"mansi": "malicious", "pratiksha": "benign"}
    assert set(item["rationales"]) == {"mansi", "pratiksha"}


def test_single_labeller_alerts_still_settle():
    settled, summary = merge.merge({"mansi": [label()]})
    assert len(settled) == 1 and summary["agreement"]["alerts_judged_by_two_labellers"] == 0


def test_template_labels_are_kept_but_not_scored_for_agreement():
    settled, summary = merge.merge({
        "mansi": [label()],
        "lookalike_template": [label("A-000000000009", "benign", merge.TEMPLATE_LABELLER,
                                     "Template LT-01: changed CommandLine; local dll instead of remote scriptlet",
                                     source="lookalike_template")],
    })
    assert len(settled) == 2
    assert summary["agreement"]["alerts_judged_by_two_labellers"] == 0
    assert summary["settled"]["by_source"]["lookalike_template"] == 1


# ---- rationale checks --------------------------------------------------------

def test_a_rule_that_contradicts_its_label_is_flagged():
    problem = merge.suspect_rationale(label(value="benign", rationale="Protocol R3: obfuscated powershell command"))
    assert problem and "implies malicious" in problem


def test_menu_text_as_a_rationale_is_flagged():
    problem = merge.suspect_rationale(
        label(rationale="Protocol R3: deciding facts make it malicious - suspicious path, parent, obfuscation"))
    assert problem and "menu text" in problem


def test_a_two_word_rationale_is_flagged():
    assert merge.suspect_rationale(label(rationale="Protocol R3: looks bad")) is not None


def test_a_real_rationale_passes():
    assert merge.suspect_rationale(label()) is None


def test_suspects_are_reported_with_the_alert_they_belong_to():
    _, summary = merge.merge({"mansi": [label(value="benign", rationale="Protocol R3: encoded powershell payload")]})
    assert summary["suspect_rationales"][0]["alert_id"] == "A-000000000001"
    assert "implies malicious" in summary["suspect_rationales"][0]["problem"]


# ---- output ------------------------------------------------------------------

def test_merged_file_is_sorted_and_deterministic(tmp_path, monkeypatch):
    monkeypatch.setattr(merge, "MERGED_PATH", tmp_path / "labels.jsonl")
    records = [label("A-000000000003"), label("A-000000000001"), label("A-000000000002")]
    merge.write_merged(records)
    first = (tmp_path / "labels.jsonl").read_bytes()
    merge.write_merged(list(reversed(records)))
    assert (tmp_path / "labels.jsonl").read_bytes() == first
    ids = [json.loads(line)["alert_id"] for line in first.decode().splitlines()]
    assert ids == sorted(ids)