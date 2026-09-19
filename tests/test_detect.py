"""Tests for corpus.detect - Sigma matching semantics on small synthetic event sets."""

from __future__ import annotations

import io
import json
import zipfile

import pytest

from corpus import detect, rules

CONFIG = rules.SigmaConfig(
    tag="r2026-07-01", asset="a.zip", url="https://x/r2026-07-01/a.zip", license="DRL 1.1",
    path_prefix="rules/windows/", statuses=("stable", "test"), min_level="medium",
)


def select(detection_yaml: str, condition: str = "selection") -> list[rules.SelectedRule]:
    """Build one real Sigma rule from a detection body and run it through the real selection path."""
    text = f"""
title: Test Rule
id: 00000000-0000-0000-0000-000000000001
status: test
logsource:
    product: windows
    category: process_creation
detection:
{detection_yaml}
    condition: {condition}
level: high
"""
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        archive.writestr("rules/windows/process_creation/test.yml", text)
    selected, _ = rules.select_rules(buffer.getvalue(), CONFIG)
    assert selected, "the test rule itself was excluded by the selection policy"
    return selected


def store_for(events: list[dict], tmp_path, monkeypatch) -> detect.EventStore:
    dataset = tmp_path / "SDWIN-000000000001"
    dataset.mkdir(parents=True)
    (dataset / "events.json").write_text(
        "\n".join(json.dumps(e) for e in events) + "\n", encoding="utf-8")
    monkeypatch.setattr(detect, "RAW_DIR", tmp_path)
    return detect.load_events()


def sysmon(**fields) -> dict:
    base = {"Channel": "Microsoft-Windows-Sysmon/Operational", "EventID": "1",
            "Hostname": "WKST-01", "@timestamp": "2020-10-18T19:50:09.000Z"}
    base.update(fields)
    return base


def fire(detection_yaml: str, events: list[dict], tmp_path, monkeypatch, condition: str = "selection") -> int:
    store = store_for(events, tmp_path, monkeypatch)
    found, _, not_run = detect.run_rules(store, select(detection_yaml, condition))
    assert not not_run, f"rule could not run: {not_run}"
    return len(found)


# ---- Sigma matching semantics ------------------------------------------------

def test_matching_is_case_insensitive(tmp_path, monkeypatch):
    # Sigma string matching ignores case; SQLite '=' would not, without COLLATE NOCASE.
    events = [sysmon(Image="C:\\Windows\\System32\\CMD.EXE"), sysmon(Image="C:\\Windows\\notepad.exe")]
    assert fire("    selection:\n        Image|endswith: '\\cmd.exe'", events, tmp_path, monkeypatch) == 1


def test_filter_on_a_missing_field_does_not_suppress_the_match(tmp_path, monkeypatch):
    # Regression test for the SQL NULL trap: the first event has no ParentImage at all, and must
    # still be detected, because a filter that cannot match must not exclude the event.
    # The second event carries ParentImage and is correctly filtered out.
    events = [sysmon(Image="C:\\Temp\\evil.exe"),
              sysmon(Image="C:\\Temp\\evil.exe", ParentImage="C:\\Windows\\explorer.exe")]
    body = ("    selection:\n        Image|endswith: '\\evil.exe'\n"
            "    filter:\n        ParentImage|endswith: '\\explorer.exe'")
    assert fire(body, events, tmp_path, monkeypatch, condition="selection and not filter") == 1


def test_null_test_matches_an_event_without_that_field(tmp_path, monkeypatch):
    events = [sysmon(Image="C:\\Temp\\evil.exe"), sysmon(Image="C:\\Temp\\evil.exe", Signed="true")]
    body = "    selection:\n        Image|endswith: '\\evil.exe'\n        Signed: null"
    assert fire(body, events, tmp_path, monkeypatch) == 1


def test_regex_modifier_is_supported(tmp_path, monkeypatch):
    events = [sysmon(CommandLine="dump 12345678.tmp"), sysmon(CommandLine="dump report.txt")]
    assert fire("    selection:\n        CommandLine|re: '[0-9]{8}\\.tmp'", events, tmp_path, monkeypatch) == 1


def test_wrong_log_source_does_not_match(tmp_path, monkeypatch):
    events = [sysmon(Image="C:\\Temp\\evil.exe", Channel="Security", EventID="4688")]
    assert fire("    selection:\n        Image|endswith: '\\evil.exe'", events, tmp_path, monkeypatch) == 0


# ---- loading and normalisation ----------------------------------------------

def test_case_variant_field_names_are_merged_and_reported(tmp_path, monkeypatch):
    events = [sysmon(ProcessId="100"), sysmon(ProcessID="200"), sysmon(ProcessId="300")]
    store = store_for(events, tmp_path, monkeypatch)
    assert store.merged_fields == {"ProcessId": ["ProcessID", "ProcessId"]}
    assert sorted(r[0] for r in store.connection.execute('SELECT "ProcessId" FROM logs')) == ["100", "200", "300"]


def test_empty_raw_folder_is_an_error(tmp_path, monkeypatch):
    monkeypatch.setattr(detect, "RAW_DIR", tmp_path)
    with pytest.raises(rules.ConfigError, match="no events found"):
        detect.load_events()


def test_rule_naming_a_field_no_event_carries_still_runs(tmp_path, monkeypatch):
    # "Signed" appears in no event here. The rule must run and simply not match,
    # rather than being dropped from the study without trace.
    events = [sysmon(Image="C:\\Temp\\evil.exe")]
    body = "    selection:\n        Image|endswith: '\\evil.exe'\n        Signed: 'true'"
    store = store_for(events, tmp_path, monkeypatch)
    found, stats, not_run = detect.run_rules(store, select(body))
    assert not not_run and stats["rules_run"] == 1 and found == []
    assert store.phantom_fields == {"Signed"}


def test_prepare_query_rewrites_null_tests_and_targets_our_table():
    prepared = detect.prepare_query("SELECT * FROM <TABLE_NAME> WHERE A IS NULL AND B IS NOT NULL")
    assert prepared == "SELECT _row FROM logs WHERE A = '' AND B <> ''"


# ---- output ------------------------------------------------------------------

def test_detections_carry_full_provenance_and_are_deterministic(tmp_path, monkeypatch):
    events = [sysmon(Image="C:\\Temp\\evil.exe"), sysmon(Image="C:\\ok.exe"),
              sysmon(Image="C:\\Temp\\evil.exe", Hostname="WKST-02")]
    store = store_for(events, tmp_path, monkeypatch)
    selected = select("    selection:\n        Image|endswith: '\\evil.exe'")
    first, stats, _ = detect.run_rules(store, selected)
    second, _, _ = detect.run_rules(store, selected)

    assert first == second                      # same input, same output, same order
    assert stats["rules_run"] == stats["rules_fired"] == 1
    assert [d["record_index"] for d in first] == [0, 2]
    assert first[0]["dataset"] == "SDWIN-000000000001"
    assert first[0]["rule_title"] == "Test Rule"
    assert first[0]["host"] == "WKST-01" and first[1]["host"] == "WKST-02"
    assert first[0]["event_id"] == "1"