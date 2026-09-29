"""Tests for corpus.review - the decision loop, driven by a scripted reviewer."""

from __future__ import annotations

import json
from datetime import datetime, timezone

import pytest

from corpus import review

NOW = datetime(2026, 9, 19, 12, 0, tzinfo=timezone.utc)


def proposal(alert_id="A-000000000001", status="needs_review") -> dict:
    base = {
        "alert_id": alert_id, "dataset": "SDWIN-201018195009", "dataset_title": "Lsass Memory Dump",
        "documented_technique": ["T1003", "T1003.001"], "documented_command": "rundll32.exe comsvcs.dll MiniDump",
        "rule_title": "Lsass Memory Dump via Comsvcs DLL", "rule_level": "high",
        "host": "WKST-01", "user": "SHIRE\\frodo", "timestamp": "2020-10-18T19:50:09Z",
        "evidence_fields": {"CommandLine": "rundll32.exe comsvcs.dll MiniDump 756 lsass.dmp"},
        "signals": {"technique_match": [], "technique_near_match": [], "command_executables": [],
                    "command_arguments": []},
        "status": status, "proposed_label": None, "proposed_label_source": None,
        "proposed_rationale": None, "proposed_attack_techniques": [],
    }
    if status == "proposed":
        base.update({
            "proposed_label": "malicious", "proposed_label_source": "dataset_metadata",
            "proposed_rationale": "Protocol R1: dataset SDWIN-201018195009 documents the LSASS dump step.",
            "proposed_attack_techniques": ["T1003.001"],
            "signals": {**base["signals"], "technique_match": ["T1003.001"]},
        })
    return base


@pytest.fixture
def workspace(tmp_path, monkeypatch):
    monkeypatch.setattr(review, "ALERTS_DIR", tmp_path)
    return tmp_path


def scripted(answers: list[str]):
    """A stand-in reviewer that types the given answers in order."""
    queue = list(answers)

    def ask(_prompt: str) -> str:
        assert queue, "the loop asked more questions than the test scripted"
        return queue.pop(0)
    return ask


def labels_of(workspace, labeller="mansi") -> list[dict]:
    path = workspace / f"labels-{labeller}.jsonl"
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()] if path.is_file() else []


# ---- queue -------------------------------------------------------------------

def test_pending_filters_by_status_and_skips_finished_work():
    items = [proposal("A-000000000001", "proposed"), proposal("A-000000000002"), proposal("A-000000000003")]
    assert [p["alert_id"] for p in review.pending(items, set(), "needs-review")] == ["A-000000000002", "A-000000000003"]
    assert [p["alert_id"] for p in review.pending(items, set(), "proposed")] == ["A-000000000001"]
    assert [p["alert_id"] for p in review.pending(items, {"A-000000000002"}, "all")] == \
           ["A-000000000001", "A-000000000003"]


# ---- decisions ---------------------------------------------------------------

def test_enter_accepts_an_r1_proposal_as_a_dataset_metadata_label(workspace):
    counts = review.review([proposal(status="proposed")], "mansi", "all", None,
                           ask=scripted([""]), say=lambda *_: None, now=NOW)
    label = labels_of(workspace)[0]
    assert counts["accepted_proposals"] == 1 and counts["malicious"] == 1
    assert label["label"] == "malicious" and label["label_source"] == "dataset_metadata"
    assert label["attack_techniques"] == ["T1003.001"]
    assert label["labelled_by"] == "mansi" and label["split"] == "unassigned"


def test_manual_benign_decision_records_rule_and_rationale(workspace):
    answers = ["b", "R4", "signed SCCM agent running from its install path during a patch window"]
    counts = review.review([proposal()], "mansi", "all", None,
                           ask=scripted(answers), say=lambda *_: None, now=NOW)
    label = labels_of(workspace)[0]
    assert counts["benign"] == 1
    assert label["label"] == "benign" and label["label_source"] == "manual_review"
    assert label["rationale"].startswith("Protocol R4:")


def test_manual_malicious_decision_can_carry_techniques(workspace):
    answers = ["m", "lsass memory written to a dmp file in the user temp folder", "T1003.001, T1059"]
    review.review([proposal()], "mansi", "all", None, ask=scripted(answers), say=lambda *_: None, now=NOW)
    assert labels_of(workspace)[0]["attack_techniques"] == ["T1003.001", "T1059"]


def test_a_proposal_can_be_overridden_by_the_human(workspace):
    answers = ["b", "R4", "this is the lab's own detection test, documented in the dataset notes"]
    review.review([proposal(status="proposed")], "mansi", "all", None,
                  ask=scripted(answers), say=lambda *_: None, now=NOW)
    label = labels_of(workspace)[0]
    assert label["label"] == "benign" and label["label_source"] == "manual_review"


# ---- guards ------------------------------------------------------------------

def test_unknown_rule_and_short_rationale_are_refused_until_corrected(workspace):
    said: list[str] = []
    # "R9" is not a benign rule; "short" is not a rationale. Each refusal re-asks that question.
    answers = ["b", "R9", "R4", "short", "signed backup agent writing to its own log folder"]
    review.review([proposal()], "mansi", "all", None,
                  ask=scripted(answers), say=said.append, now=NOW)
    assert any("not one of" in line for line in said)
    assert any("too short" in line for line in said)
    assert len(labels_of(workspace)) == 1


def test_a_malicious_decision_never_offers_a_benign_rule(workspace):
    # Pressing m applies R3 directly: "benign because R3" must be unrepresentable.
    said: list[str] = []
    answers = ["m", "lsass memory written to a dmp file in the user temp folder", "T1003.001"]
    review.review([proposal()], "mansi", "all", None, ask=scripted(answers), say=said.append, now=NOW)
    label = labels_of(workspace)[0]
    assert label["label"] == "malicious" and label["rationale"].startswith("Protocol R3:")
    assert not any("R4" in line for line in said)


def test_a_benign_decision_is_only_offered_benign_rules(workspace):
    said: list[str] = []
    answers = ["b", "R4", "signed Defender binary from Program Files, no attack command present"]
    review.review([proposal()], "mansi", "all", None, ask=scripted(answers), say=said.append, now=NOW)
    assert labels_of(workspace)[0]["rationale"].startswith("Protocol R4:")
    assert not any("R3  " in line for line in said)


def test_a_bad_technique_id_is_re_asked_without_losing_the_rationale(workspace):
    said: list[str] = []
    answers = ["m", "lsass memory written to a dmp file in the user temp folder",
               "ScriptBlockLogging", "T1003.001"]
    review.review([proposal()], "mansi", "all", None,
                  ask=scripted(answers), say=said.append, now=NOW)
    assert any("not ATT&CK ids" in line for line in said)
    label = labels_of(workspace)[0]
    assert label["attack_techniques"] == ["T1003.001"]
    assert label["rationale"].startswith("Protocol R3:")


def test_enter_at_the_rule_prompt_goes_back_to_the_keys(workspace):
    # Pressing Enter to back out, then choosing benign properly.
    answers = ["b", "", "b", "R4", "signed backup agent writing to its own log folder"]
    review.review([proposal()], "mansi", "all", None, ask=scripted(answers),
                  say=lambda *_: None, now=NOW)
    assert labels_of(workspace)[0]["label"] == "benign"


def test_typing_the_rule_code_as_the_reason_is_refused(workspace):
    said: list[str] = []
    answers = ["b", "R4", "R4", "signed backup agent writing to its own log folder"]
    review.review([proposal()], "mansi", "all", None, ask=scripted(answers), say=said.append, now=NOW)
    assert any("rule code again" in line for line in said)
    assert labels_of(workspace)[0]["rationale"].startswith("Protocol R4:")


def test_ctrl_c_saves_finished_work_instead_of_crashing(workspace):
    def ask(_prompt: str) -> str:
        raise KeyboardInterrupt
    items = [proposal("A-000000000001", "proposed"), proposal("A-000000000002")]
    counts = review.review(items, "mansi", "all", None, ask=ask, say=lambda *_: None, now=NOW)
    assert counts["skipped"] == 2 and labels_of(workspace) == []


def test_exclusion_is_recorded_with_its_reason_and_is_not_a_label(workspace):
    answers = ["x", "R5", "both a suspicious path and a signed installer explanation apply here"]
    counts = review.review([proposal()], "mansi", "all", None,
                           ask=scripted(answers), say=lambda *_: None, now=NOW)
    excluded = [json.loads(line) for line in
                (workspace / "exclusions-mansi.jsonl").read_text(encoding="utf-8").splitlines()]
    assert counts["excluded"] == 1 and labels_of(workspace) == []
    assert excluded[0]["rule"] == "R5" and excluded[0]["alert_id"] == "A-000000000001"


# ---- session handling --------------------------------------------------------

def test_quitting_keeps_finished_decisions_and_counts_the_rest_as_skipped(workspace):
    items = [proposal("A-000000000001", "proposed"), proposal("A-000000000002"), proposal("A-000000000003")]
    counts = review.review(items, "mansi", "all", None, ask=scripted(["", "q"]),
                           say=lambda *_: None, now=NOW)
    assert counts["malicious"] == 1 and counts["skipped"] == 2
    assert [label["alert_id"] for label in labels_of(workspace)] == ["A-000000000001"]


def test_a_second_run_continues_where_the_first_stopped(workspace):
    items = [proposal("A-000000000001", "proposed"), proposal("A-000000000002", "proposed")]
    review.review(items, "mansi", "all", 1, ask=scripted([""]), say=lambda *_: None, now=NOW)
    counts = review.review(items, "mansi", "all", None, ask=scripted([""]), say=lambda *_: None, now=NOW)
    assert counts["already_done"] == 1
    assert [label["alert_id"] for label in labels_of(workspace)] == ["A-000000000001", "A-000000000002"]


def test_labellers_do_not_see_each_others_work(workspace):
    items = [proposal("A-000000000001", "proposed")]
    review.review(items, "mansi", "all", None, ask=scripted([""]), say=lambda *_: None, now=NOW)
    counts = review.review(items, "pratiksha", "all", None, ask=scripted([""]), say=lambda *_: None, now=NOW)
    assert counts["already_done"] == 0          # the second labeller starts from nothing
    assert len(labels_of(workspace, "pratiksha")) == 1

def test_run_never_shows_a_quarantined_alert(workspace, monkeypatch):
    """Protocol 8a: a quarantined alert needs no label and must never be offered for one."""
    path = workspace / "label-proposals.jsonl"
    path.write_text("".join(json.dumps(proposal(i)) + "\n"
                            for i in ("A-000000000001", "A-000000000002", "A-000000000003")),
                    encoding="utf-8")
    monkeypatch.setattr(review, "PROPOSALS_PATH", path)
    monkeypatch.setattr(review, "PROJECT_ROOT", workspace)
    monkeypatch.setattr("corpus.quarantine.quarantined_ids",
                        lambda *a, **k: frozenset({"A-000000000002"}))
    shown = []

    def fake_review(proposals, labeller, only, limit, **_):
        shown.extend(p["alert_id"] for p in proposals)
        return {"malicious": 0, "benign": 0, "excluded": 0, "skipped": 0,
                "accepted_proposals": 0, "already_done": 0}

    monkeypatch.setattr(review, "review", fake_review)
    assert review.run("mansi") == 0
    assert shown == ["A-000000000001", "A-000000000003"]
