"""Unit tests for corpus.models - run with:  python -m pytest -q"""

from __future__ import annotations

from datetime import datetime, timezone

import pytest
from pydantic import ValidationError

from corpus.models import (
    Alert,
    GroundTruth,
    Label,
    LabelSource,
    Origin,
    Split,
    compute_alert_id,
)

TS = datetime(2026, 1, 15, 10, 30, tzinfo=timezone.utc)
EVENT = {"EventID": 1, "Image": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
         "CommandLine": "powershell -enc SQBFAFgA"}
RULE = {"rule_id": "rule-0001", "title": "Encoded PowerShell", "level": "high",
        "tags": ["attack.execution", "attack.t1059.001"]}


def real_alert(**overrides) -> dict:
    data = {
        "origin": "real",
        "rule": RULE,
        "timestamp": TS,
        "host": "WKST-01",
        "user": "alice",
        "event": EVENT,
        "provenance": {"dataset": "otrf-demo", "source_file": "demo.json", "record_index": 7},
    }
    data.update(overrides)
    data.setdefault("alert_id", compute_alert_id(data["rule"]["rule_id"], data["timestamp"],
                                                 data["host"], data["event"]))
    return data


def good_label(**overrides) -> dict:
    data = {
        "alert_id": compute_alert_id("rule-0001", TS, "WKST-01", EVENT),
        "label": "malicious",
        "label_source": "dataset_metadata",
        "rationale": "Dataset documents this encoded PowerShell as the attack step.",
        "attack_techniques": ["T1059.001"],
        "labelled_by": "mansi",
        "labelled_at": TS,
    }
    data.update(overrides)
    return data


# ---- alert id ---------------------------------------------------------------

def test_alert_id_is_stable_and_ignores_key_order():
    reordered = dict(reversed(list(EVENT.items())))
    assert compute_alert_id("rule-0001", TS, "WKST-01", EVENT) == compute_alert_id("rule-0001", TS, "WKST-01", reordered)


def test_alert_id_changes_when_content_changes():
    changed = {**EVENT, "CommandLine": "powershell -File backup.ps1"}
    assert compute_alert_id("rule-0001", TS, "WKST-01", EVENT) != compute_alert_id("rule-0001", TS, "WKST-01", changed)


# ---- alert ------------------------------------------------------------------

def test_valid_real_alert_loads():
    alert = Alert.model_validate(real_alert())
    assert alert.origin is Origin.REAL
    assert alert.alert_id.startswith("A-")


def test_alert_id_must_match_content():
    with pytest.raises(ValidationError, match="does not match"):
        Alert.model_validate(real_alert(alert_id="A-000000000000"))


def test_timestamp_without_timezone_rejected():
    naive = datetime(2026, 1, 15, 10, 30)
    with pytest.raises(ValidationError, match="timezone"):
        Alert.model_validate(real_alert(timestamp=naive, alert_id="A-000000000000"))


def test_misspelt_field_rejected():
    with pytest.raises(ValidationError, match="Extra inputs"):
        Alert.model_validate(real_alert(hostname="typo"))


def test_real_alert_needs_dataset_provenance():
    with pytest.raises(ValidationError, match="real alert needs"):
        Alert.model_validate(real_alert(provenance={"source_file": "demo.json"}))


def test_lookalike_needs_template_and_parent():
    parent_id = compute_alert_id("rule-0001", TS, "WKST-01", EVENT)
    benign_event = {**EVENT, "ParentImage": "C:\\Program Files\\SCCM\\CcmExec.exe"}
    data = real_alert(origin="lookalike", event=benign_event,
                      provenance={"template_id": "LT-01", "derived_from": parent_id})
    assert Alert.model_validate(data).origin is Origin.LOOKALIKE

    missing = real_alert(origin="lookalike", event=benign_event, provenance={"template_id": "LT-01"})
    with pytest.raises(ValidationError, match="lookalike alert needs"):
        Alert.model_validate(missing)


def test_alert_carries_no_label_field():
    # The answer key must never be reachable from the record the model sees.
    assert "label" not in Alert.model_fields
    with pytest.raises(ValidationError):
        Alert.model_validate(real_alert(label="malicious"))


def test_alert_is_immutable():
    alert = Alert.model_validate(real_alert())
    with pytest.raises(ValidationError):
        alert.host = "OTHER"


# ---- label ------------------------------------------------------------------

def test_valid_label_loads_with_unassigned_split():
    label = Label.model_validate(good_label())
    assert label.label is GroundTruth.MALICIOUS
    assert label.label_source is LabelSource.DATASET_METADATA
    assert label.split is Split.UNASSIGNED


def test_label_is_binary_abstain_is_not_a_label():
    with pytest.raises(ValidationError):
        Label.model_validate(good_label(label="abstain"))


def test_rationale_must_be_meaningful():
    with pytest.raises(ValidationError):
        Label.model_validate(good_label(rationale="bad"))


@pytest.mark.parametrize("technique", ["T1059.001", "T1003"])
def test_valid_technique_ids(technique):
    assert Label.model_validate(good_label(attack_techniques=[technique]))


@pytest.mark.parametrize("technique", ["t1059", "T59", "attack.t1059.001", "T1059.1"])
def test_invalid_technique_ids(technique):
    with pytest.raises(ValidationError, match="ATT&CK"):
        Label.model_validate(good_label(attack_techniques=[technique]))


def test_pair_id_format():
    assert Label.model_validate(good_label(pair_id="P-001")).pair_id == "P-001"
    with pytest.raises(ValidationError):
        Label.model_validate(good_label(pair_id="pair1"))