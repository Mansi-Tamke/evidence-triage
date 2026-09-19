"""Tests for corpus.normalise - timestamps, the event view, deduplication and the volume cap."""

from __future__ import annotations

import json
from datetime import datetime, timezone

import pytest

from corpus import normalise
from corpus.models import Alert

TS = datetime(2020, 10, 18, 19, 50, 9, tzinfo=timezone.utc)


def raw_event(**fields) -> dict:
    base = {
        "@timestamp": "2020-10-18T19:50:09.000Z",
        "Channel": "Microsoft-Windows-Sysmon/Operational",
        "EventID": "1",
        "Hostname": "WKST-01",
        "Image": "C:\\Temp\\evil.exe",
        "CommandLine": "C:\\Temp\\evil.exe -run",
        "User": "SHIRE\\frodo",
        "Message": "A process has been created ...",
        "SourceModuleName": "eventlog",
        "RuleName": "-",
    }
    base.update(fields)
    return base


def detection(**fields) -> dict:
    base = {"dataset": "SDWIN-000000000001", "source_file": "events.json", "record_index": 0,
            "rule_id": "00000000-0000-0000-0000-000000000001", "rule_title": "Test Rule",
            "rule_level": "high", "rule_status": "test", "rule_path": "rules/windows/x/a.yml",
            "channel": "Microsoft-Windows-Sysmon/Operational", "event_id": "1",
            "host": "WKST-01", "timestamp": "2020-10-18T19:50:09.000Z"}
    base.update(fields)
    return base


# ---- timestamps --------------------------------------------------------------

def test_iso_timestamp_with_zulu_is_read_as_utc():
    parsed, field = normalise.parse_timestamp(raw_event())
    assert parsed == TS and field == "@timestamp"


def test_naive_timestamp_is_read_as_utc_not_local_time():
    event = {"UtcTime": "2020-10-18 19:50:09.000"}
    parsed, field = normalise.parse_timestamp(event)
    assert parsed == TS and field == "UtcTime"
    assert parsed.tzinfo is not None


def test_timestamp_fields_are_tried_in_declared_order():
    event = {"UtcTime": "2019-01-01 00:00:00", "@timestamp": "2020-10-18T19:50:09.000Z"}
    assert normalise.parse_timestamp(event)[1] == "@timestamp"


def test_event_without_a_timestamp_is_rejected():
    with pytest.raises(ValueError, match="no readable timestamp"):
        normalise.parse_timestamp({"Image": "C:\\x.exe"})


# ---- event view --------------------------------------------------------------

def test_collector_fields_and_message_are_removed():
    view = normalise.event_view(raw_event())
    assert "SourceModuleName" not in view and "Message" not in view
    assert view["Image"] == "C:\\Temp\\evil.exe"


def test_message_is_kept_when_the_event_has_no_other_content():
    # PowerShell and some Security events put everything in the rendered Message. Dropping it
    # there would leave the alert with nothing a human or a model could judge.
    powershell = {"@timestamp": "2020-10-18T19:50:09.000Z", "Channel": "Microsoft-Windows-PowerShell/Operational",
                  "EventID": "4103", "Hostname": "WKST-01", "AccountName": "frodo",
                  "Message": "CommandInvocation(Where-Object): \"Where-Object\"..."}
    view = normalise.event_view(powershell)
    assert view["Message"].startswith("CommandInvocation")


def test_placeholder_and_empty_values_are_dropped():
    view = normalise.event_view(raw_event(CommandLine="", ParentImage=None))
    assert "RuleName" not in view      # the literal "-" Sysmon writes for "not set"
    assert "CommandLine" not in view and "ParentImage" not in view


def test_long_values_are_truncated_visibly():
    view = normalise.event_view(raw_event(CommandLine="A" * (normalise.MAX_VALUE_CHARS + 50)))
    assert view["CommandLine"].endswith("...(truncated)")
    assert len(view["CommandLine"]) == normalise.MAX_VALUE_CHARS + len("...(truncated)")


def test_view_keys_are_sorted_so_output_is_stable():
    assert list(normalise.event_view(raw_event())) == sorted(normalise.event_view(raw_event()))


# ---- one alert ---------------------------------------------------------------

def test_alert_is_valid_carries_provenance_and_no_label():
    alert, field = normalise.build_alert(detection(), raw_event(), ("attack.t1059.001",))
    assert isinstance(alert, Alert) and field == "@timestamp"
    assert alert.origin.value == "real"
    assert alert.user == "SHIRE\\frodo"
    assert alert.provenance.dataset == "SDWIN-000000000001"
    assert alert.provenance.record_index == 0
    assert alert.rule.tags == ("attack.t1059.001",)
    assert "label" not in json.loads(alert.model_dump_json())


def test_identical_content_gives_the_identical_alert_id():
    first, _ = normalise.build_alert(detection(), raw_event(), ())
    second, _ = normalise.build_alert(detection(record_index=7), raw_event(), ())
    assert first.alert_id == second.alert_id      # same activity, same id: this is what dedup uses


def test_different_command_line_gives_a_different_id():
    first, _ = normalise.build_alert(detection(), raw_event(), ())
    second, _ = normalise.build_alert(detection(), raw_event(CommandLine="whoami"), ())
    assert first.alert_id != second.alert_id


# ---- the whole pass ----------------------------------------------------------

@pytest.fixture
def pipeline(tmp_path, monkeypatch):
    def build(detections: list[dict], events: list[dict]):
        detections_path = tmp_path / "detections.jsonl"
        detections_path.write_text("\n".join(json.dumps(d) for d in detections) + "\n", encoding="utf-8")
        dataset = tmp_path / "raw" / "SDWIN-000000000001"
        dataset.mkdir(parents=True, exist_ok=True)
        (dataset / "events.json").write_text("\n".join(json.dumps(e) for e in events) + "\n", encoding="utf-8")
        monkeypatch.setattr(normalise, "DETECTIONS_PATH", detections_path)
        monkeypatch.setattr(normalise, "RAW_DIR", tmp_path / "raw")
        monkeypatch.setattr(normalise, "rule_tags", lambda: {})
        return normalise.normalise()
    return build


def test_cap_keeps_the_earliest_alerts_per_rule_and_dataset(pipeline):
    events = [raw_event(CommandLine=f"run {n}") for n in range(8)]
    detections = [detection(record_index=n) for n in range(8)]
    alerts, summary = pipeline(detections, events)

    assert len(alerts) == normalise.ALERTS_PER_RULE_PER_DATASET
    assert summary["counts"]["dropped_over_cap"] == 8 - normalise.ALERTS_PER_RULE_PER_DATASET
    assert sorted(a.provenance.record_index for a in alerts) == [0, 1, 2, 3, 4]


def test_two_rules_on_the_same_event_stay_two_alerts(pipeline):
    events = [raw_event()]
    detections = [detection(), detection(rule_id="00000000-0000-0000-0000-000000000002",
                                         rule_title="Other Rule")]
    alerts, summary = pipeline(detections, events)
    assert len(alerts) == 2 and summary["counts"]["duplicates_merged"] == 0


def test_repeated_identical_activity_is_merged_once(pipeline):
    events = [raw_event(), raw_event(), raw_event()]
    detections = [detection(record_index=n) for n in range(3)]
    alerts, summary = pipeline(detections, events)
    assert len(alerts) == 1 and summary["counts"]["duplicates_merged"] == 2


def test_pass_is_deterministic(pipeline):
    events = [raw_event(CommandLine=f"run {n}") for n in range(4)]
    detections = [detection(record_index=n) for n in range(4)]
    first, _ = pipeline(detections, events)
    second, _ = pipeline(detections, events)
    assert [a.model_dump_json() for a in first] == [a.model_dump_json() for a in second]