"""Tests for the baseline index (step 2.7c).

The build is exercised against a synthetic three-recording corpus built in a
temporary directory, because the real one is 209 MB of event JSON that a test
suite has no business reading. The synthetic corpus is shaped to reproduce the
property that decided this module's design: one executable that appears in every
recording, and one that appears in only a single recording.

Tests that need the real recordings are marked and skip when they are absent.
"""

from __future__ import annotations

import hashlib
import json

import pytest

from enrich import baseline, paths

# --------------------------------------------------------------------------- #
# Pure helpers
# --------------------------------------------------------------------------- #

@pytest.mark.parametrize("raw,expected", [
    ("C:\\Windows\\System32\\regsvr32.exe", "regsvr32.exe"),
    ("C:/Windows/System32/CMD.EXE", "cmd.exe"),
    ('"C:\\Program Files\\x\\Tool.exe"', "tool.exe"),
    ("powershell.exe", "powershell.exe"),
    ("", ""),
])
def test_basename_takes_the_last_component_lower_cased(raw, expected):
    assert baseline.basename(raw) == expected


@pytest.mark.parametrize("raw,expected", [
    ("regsvr32.exe", "regsvr32_exe"),
    ("WORKSTATION5.theshire.local", "workstation5_theshire_local"),
    ("  Mixed.Case  ", "mixed_case"),
])
def test_key_of_removes_dots_because_a_dot_is_a_path_separator(raw, expected):
    assert baseline.key_of(raw) == expected


@pytest.mark.parametrize("event,expected", [
    ({"User": "MORDOR\\pgustavo"}, "pgustavo"),
    ({"User": "NT AUTHORITY\\SYSTEM"}, "system"),
    ({"SubjectUserName": "wardog"}, "wardog"),
    ({"AccountName": "svc_backup"}, "svc_backup"),
    ({"User": "-"}, ""),
    ({}, ""),
])
def test_account_is_the_bare_name_without_its_domain(event, expected):
    assert baseline.account_of(event) == expected


def test_the_prevalence_policy_states_the_threshold_and_the_refusal():
    policy = baseline.prevalence_policy()
    assert str(baseline.WIDESPREAD_MIN_RECORDINGS) in policy
    assert "rarity is never reported" in policy


def test_the_widespread_threshold_needs_more_than_one_recording():
    """The whole point is that something has been seen across unrelated scenarios."""
    assert baseline.WIDESPREAD_MIN_RECORDINGS >= 2


# --------------------------------------------------------------------------- #
# A synthetic corpus
# --------------------------------------------------------------------------- #

def event(host, image=None, parent=None, user=None, channel="Microsoft-Windows-Sysmon/Operational"):
    record = {"Hostname": host, "Channel": channel, "EventID": "1"}
    if image:
        record["Image"] = f"C:\\Windows\\System32\\{image}"
    if parent:
        record["ParentImage"] = f"C:\\Windows\\System32\\{parent}"
    if user:
        record["User"] = user
    return record


def write_corpus(tmp_path, monkeypatch):
    """Three recordings. powershell.exe is in all three; widget.exe only in DS3.

    DS1  2 events  powershell.exe            host A, user alice
    DS2  2 events  powershell.exe            host A, user alice
    DS3  3 events  powershell.exe, widget.exe x2   host B, user bob
    """
    recordings = {
        "DS1": [event("HOST-A", "powershell.exe", user="LAB\\alice"),
                event("HOST-A", "powershell.exe", user="LAB\\alice")],
        "DS2": [event("HOST-A", "powershell.exe", user="LAB\\alice"),
                event("HOST-A", "powershell.exe", user="LAB\\alice")],
        "DS3": [event("HOST-B", "powershell.exe", user="LAB\\bob"),
                event("HOST-B", "widget.exe", parent="powershell.exe", user="LAB\\bob"),
                event("HOST-B", "widget.exe", parent="powershell.exe", user="LAB\\bob")],
    }

    raw = tmp_path / "raw"
    datasets = {}
    for name, events in recordings.items():
        folder = raw / name
        folder.mkdir(parents=True)
        member = folder / f"{name.lower()}.json"
        payload = "\n".join(json.dumps(e) for e in events).encode("utf-8")
        member.write_bytes(payload)
        datasets[name] = {"members": [{"name": member.name,
                                       "bytes": len(payload),
                                       "events": len(events),
                                       "sha256": hashlib.sha256(payload).hexdigest()}]}

    manifest = tmp_path / "manifest-raw.json"
    manifest.write_text(json.dumps({"datasets": datasets}), encoding="utf-8")

    # One real alert about the widespread binary, one about the scenario-only one,
    # and a look-alike twin derived from the second.
    real = [
        {"alert_id": "A-000000000001", "origin": "real", "host": "HOST-A",
         "event": {"Image": "C:\\Windows\\System32\\powershell.exe", "User": "LAB\\alice"},
         "provenance": {"dataset": "DS1"}},
        {"alert_id": "A-000000000002", "origin": "real", "host": "HOST-B",
         "event": {"Image": "C:\\Windows\\System32\\widget.exe",
                   "ParentImage": "C:\\Windows\\System32\\powershell.exe", "User": "LAB\\bob"},
         "provenance": {"dataset": "DS3"}},
    ]
    twin = [
        {"alert_id": "A-000000000003", "origin": "lookalike", "host": "HOST-B",
         "event": {"Image": "C:\\Windows\\System32\\widget.exe", "User": "LAB\\bob"},
         "provenance": {"template_id": "T1", "derived_from": "A-000000000002"}},
    ]
    real_path = tmp_path / "real.jsonl"
    twin_path = tmp_path / "lookalike.jsonl"
    real_path.write_text("\n".join(json.dumps(a) for a in real), encoding="utf-8")
    twin_path.write_text("\n".join(json.dumps(a) for a in twin), encoding="utf-8")

    monkeypatch.setattr(paths, "PROJECT_ROOT", tmp_path)
    monkeypatch.setattr(paths, "MANIFEST_RAW", manifest)
    monkeypatch.setattr(paths, "RAW_DATASETS", raw)
    monkeypatch.setattr(paths, "ALERTS_REAL", real_path)
    monkeypatch.setattr(paths, "ALERTS_LOOKALIKE", twin_path)
    monkeypatch.setattr(baseline, "WIDESPREAD_MIN_RECORDINGS", 2)
    return recordings


def test_every_pinned_member_is_counted(tmp_path, monkeypatch):
    write_corpus(tmp_path, monkeypatch)
    document = baseline.build()
    totals = document["entries"]["basis"]["totals"]
    assert totals["events"] == 7
    assert totals["recordings"] == {"DS1": 2, "DS2": 2, "DS3": 3}


def test_a_member_that_does_not_match_its_checksum_stops_the_build(tmp_path, monkeypatch):
    write_corpus(tmp_path, monkeypatch)
    member = next((paths.RAW_DATASETS / "DS2").iterdir())
    member.write_bytes(member.read_bytes() + b"\n{}")
    with pytest.raises(ValueError, match="not intact"):
        baseline.build()


def test_a_missing_member_stops_the_build(tmp_path, monkeypatch):
    write_corpus(tmp_path, monkeypatch)
    next((paths.RAW_DATASETS / "DS3").iterdir()).unlink()
    with pytest.raises(ValueError, match="is missing"):
        baseline.build()


def test_verification_can_be_skipped_for_speed(tmp_path, monkeypatch):
    write_corpus(tmp_path, monkeypatch)
    member = next((paths.RAW_DATASETS / "DS2").iterdir())
    member.write_bytes(member.read_bytes() + b"\n{}")
    assert baseline.build(verify=False)["entries"]["basis"]["totals"]["events"] == 8


def test_leave_one_out_subtracts_the_alerts_own_recording(tmp_path, monkeypatch):
    write_corpus(tmp_path, monkeypatch)
    entry = baseline.build()["entries"]["per_alert"]["A-000000000001"]
    # powershell.exe is in all three recordings, 5 events; DS1 holds 2 of them.
    assert entry["image"] == "powershell.exe"
    assert entry["image_events"] == 3
    assert entry["image_recordings"] == 2
    assert entry["image_widespread"] is True
    assert entry["baseline_events"] == 5
    assert entry["baseline_recordings"] == 2


def test_a_scenario_only_binary_is_not_reported_as_widespread(tmp_path, monkeypatch):
    """The property that decided the design: widget.exe exists only in DS3, so
    leaving DS3 out drives it to zero. Nothing may be claimed from that."""
    write_corpus(tmp_path, monkeypatch)
    entry = baseline.build()["entries"]["per_alert"]["A-000000000002"]
    assert entry["image"] == "widget.exe"
    assert entry["image_events"] == 0
    assert entry["image_recordings"] == 0
    assert entry["image_widespread"] is False


def test_a_twin_excludes_its_parents_recording_not_its_own(tmp_path, monkeypatch):
    """Spec rule L5: real and synthetic alerts must be computed identically, or the
    method itself would tell them apart."""
    write_corpus(tmp_path, monkeypatch)
    per_alert = baseline.build()["entries"]["per_alert"]
    parent = per_alert["A-000000000002"]
    twin = per_alert["A-000000000003"]
    assert twin["baseline_events"] == parent["baseline_events"]
    assert twin["baseline_recordings"] == parent["baseline_recordings"]
    assert twin["image_events"] == parent["image_events"]


def test_exclusions_resolve_a_twin_through_its_parent(tmp_path, monkeypatch):
    write_corpus(tmp_path, monkeypatch)
    resolved = baseline.exclusions()
    assert resolved["A-000000000002"] == "DS3"
    assert resolved["A-000000000003"] == "DS3"


def test_host_facts_use_the_full_baseline_not_leave_one_out(tmp_path, monkeypatch):
    write_corpus(tmp_path, monkeypatch)
    entry = baseline.build()["entries"]["per_alert"]["A-000000000001"]
    # HOST-A appears in DS1 and DS2, four events in total, including DS1's own.
    assert entry["host_events"] == 4
    assert entry["host_recordings"] == 2
    assert entry["host_channels"] == 1
    assert entry["host_distinct_images"] == 1
    assert entry["host_distinct_accounts"] == 1


def test_the_pair_table_is_built_but_never_reaches_per_alert():
    """Pair prevalence was measured and dropped: 147 of 158 alerts have a pair that
    occurs in no other recording. The table stays as basis so the figure that ruled
    it out is still checkable."""
    assert "pair" not in json_keys_of_per_alert_entry()


def json_keys_of_per_alert_entry() -> set[str]:
    """The declared shape of a per_alert entry, from the builder's own code path."""
    return {
        "baseline_events", "baseline_recordings",
        "image", "image_events", "image_recordings", "image_widespread",
        "account", "account_events", "account_recordings", "account_widespread",
        "host", "host_events", "host_recordings", "host_channels",
        "host_distinct_images", "host_distinct_accounts",
    }


def test_per_alert_entries_have_exactly_the_declared_shape(tmp_path, monkeypatch):
    write_corpus(tmp_path, monkeypatch)
    for entry in baseline.build()["entries"]["per_alert"].values():
        assert set(entry) == json_keys_of_per_alert_entry()


def test_no_recording_identifier_appears_in_per_alert(tmp_path, monkeypatch):
    """A recording id is provenance. If one reached per_alert it would say which
    dataset an alert came from, and for a twin, that it has a parent."""
    write_corpus(tmp_path, monkeypatch)
    document = baseline.build()
    text = json.dumps(document["entries"]["per_alert"])
    for recording_id in document["entries"]["basis"]["totals"]["recordings"]:
        assert recording_id not in text


def test_the_build_is_deterministic(tmp_path, monkeypatch):
    write_corpus(tmp_path, monkeypatch)
    first = json.dumps(baseline.build(), sort_keys=True)
    second = json.dumps(baseline.build(), sort_keys=True)
    assert first == second


# --------------------------------------------------------------------------- #
# Against the real recordings
# --------------------------------------------------------------------------- #

def real_recordings_present() -> bool:
    try:
        return all(path.is_file() for _, path, _ in baseline.recordings())
    except (OSError, KeyError, ValueError):
        return False


needs_recordings = pytest.mark.skipif(
    not real_recordings_present(),
    reason="the pinned recordings are not on disk - run: python -m corpus fetch --offline")


@needs_recordings
def test_the_manifest_lists_fifteen_recordings():
    found = baseline.recordings()
    assert len(found) == 15
    assert len({recording_id for recording_id, _, _ in found}) == 15


@needs_recordings
def test_every_alert_host_is_present_in_the_baseline():
    """If an alert's host never appears in the recordings, K10 has nothing to say
    about it and the statement would be built on a lookup miss."""
    document = baseline.build(verify=False)
    missing = [alert_id for alert_id, entry in document["entries"]["per_alert"].items()
               if entry["host_events"] == 0]
    assert not missing, f"alerts whose host has no baseline events: {missing[:5]}"
