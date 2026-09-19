"""Turn raw detections into normalised Alert records.

Run with:
  python -m corpus normalise

What it does:
  1. reads data/detections/detections.jsonl and the raw events they point at;
  2. builds one Alert (corpus/models.py) per detection: rule, timestamp, host, user, event view;
  3. removes duplicates: two detections with identical content get the same content-derived id;
  4. applies a declared volume cap, because one noisy rule firing 476 times would otherwise
     dominate the corpus and every later accuracy figure with it.

Declared policy (set before the corpus was built, not tuned to results):
  - ALERTS_PER_RULE_PER_DATASET alerts are kept for each (rule, dataset) pair, the earliest by
    position in the log, which is what a SOC's alert throttling would surface first;
  - every dropped detection is counted in the summary, so the sampling is auditable;
  - transport and collector fields (NOISE_FIELDS) are removed from the event view: they describe
    the log pipeline, not the activity, and would only distract a human or a model;
  - Message is dropped where the event has structured content fields (Sysmon), and KEPT where it
    does not (PowerShell and some Security events), because there it is the only content;
  - long values are truncated at MAX_VALUE_CHARS with a visible marker.

Output: data/alerts/real.jsonl plus data/alerts/normalisation-summary.json

Exit codes: 0 ok, 2 input missing, 5 no alerts produced.
"""

from __future__ import annotations

import json
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path

from corpus.fetch import EXIT_CONFIG, EXIT_OK, write_manifest
from corpus.models import Alert, Provenance, RuleRef, compute_alert_id
from corpus.rules import load_config, obtain_asset, select_rules

PROJECT_ROOT = Path(__file__).resolve().parent.parent
RAW_DIR = PROJECT_ROOT / "data" / "raw"
DETECTIONS_PATH = PROJECT_ROOT / "data" / "detections" / "detections.jsonl"
OUT_DIR = PROJECT_ROOT / "data" / "alerts"
ALERTS_PATH = OUT_DIR / "real.jsonl"
SUMMARY_PATH = OUT_DIR / "normalisation-summary.json"

EXIT_NO_ALERTS = 5
ALERTS_PER_RULE_PER_DATASET = 5
MAX_VALUE_CHARS = 2000

NOISE_FIELDS = frozenset({
    "@version", "EventReceivedTime", "ExecutionProcessID", "Keywords", "Message", "Opcode",
    "OpcodeValue", "RecordNumber", "Severity", "SeverityValue", "SourceModuleName",
    "SourceModuleType", "ThreadID", "Version", "host", "port", "tags",
})
# Fields that carry what actually happened. Sysmon events have them; PowerShell and some Security
# events do not, and keep their content in the rendered Message instead - so for those, and only
# those, Message is kept. Dropping it there would leave an alert with nothing to judge.
CONTENT_FIELDS = ("CommandLine", "ScriptBlockText", "Payload", "ContextInfo", "TargetObject",
                  "TargetFilename", "ImageLoaded", "SourceImage", "TargetImage", "CallTrace",
                  "ObjectName", "Details", "ServiceFileName", "IpAddress")
TIMESTAMP_FIELDS = ("@timestamp", "UtcTime", "TimeCreated", "EventTime")
HOST_FIELDS = ("Hostname", "ComputerName")
USER_FIELDS = ("User", "SubjectUserName", "AccountName", "TargetUserName")


def parse_timestamp(event: dict) -> tuple[datetime, str]:
    """Return (UTC timestamp, the field it came from). Naive values are read as UTC."""
    for field in TIMESTAMP_FIELDS:
        value = str(event.get(field, "")).strip()
        if not value:
            continue
        text = value.replace("Z", "+00:00").replace(" ", "T", 1)
        try:
            parsed = datetime.fromisoformat(text)
        except ValueError:
            continue
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=timezone.utc)
        return parsed.astimezone(timezone.utc), field
    raise ValueError("event carries no readable timestamp")


def event_view(event: dict) -> dict[str, str]:
    """The analyst-visible fields: activity only, no collector plumbing."""
    view: dict[str, str] = {}
    keeps_message = not any(str(event.get(field, "")).strip() for field in CONTENT_FIELDS)
    for key in sorted(event):
        if key in NOISE_FIELDS and not (key == "Message" and keeps_message):
            continue
        value = event[key]
        if value in (None, "", "-"):
            continue
        text = str(value)
        if len(text) > MAX_VALUE_CHARS:
            text = text[:MAX_VALUE_CHARS] + "...(truncated)"
        view[key] = text
    return view


def pick(event: dict, fields: tuple[str, ...]) -> str | None:
    for field in fields:
        value = str(event.get(field, "")).strip()
        if value and value != "-":
            return value
    return None


def load_raw_events() -> dict[tuple[str, str], list[dict]]:
    events: dict[tuple[str, str], list[dict]] = {}
    for path in sorted(RAW_DIR.glob("*/*.json")):
        with path.open("r", encoding="utf-8") as handle:
            events[(path.parent.name, path.name)] = [json.loads(line) for line in handle if line.strip()]
    return events


def rule_tags() -> dict[str, tuple[str, ...]]:
    config = load_config()
    asset, _ = obtain_asset(config, offline=True)
    selected, _ = select_rules(asset, config)
    return {str(item.rule.id): tuple(str(tag) for tag in (item.rule.tags or ())) for item in selected}


def build_alert(detection: dict, event: dict, tags: tuple[str, ...]) -> tuple[Alert, str]:
    timestamp, source_field = parse_timestamp(event)
    view = event_view(event)
    host = pick(event, HOST_FIELDS) or detection["host"] or "unknown"
    alert = Alert(
        alert_id=compute_alert_id(detection["rule_id"], timestamp, host, view),
        origin="real",
        rule=RuleRef(rule_id=detection["rule_id"], title=detection["rule_title"],
                     level=detection["rule_level"], tags=tags),
        timestamp=timestamp,
        host=host,
        user=pick(event, USER_FIELDS),
        event=view,
        provenance=Provenance(dataset=detection["dataset"], source_file=detection["source_file"],
                              record_index=detection["record_index"]),
    )
    return alert, source_field


def normalise() -> tuple[list[Alert], dict]:
    detections = [json.loads(line) for line in DETECTIONS_PATH.read_text(encoding="utf-8").splitlines() if line.strip()]
    raw = load_raw_events()
    tags = rule_tags()

    alerts: dict[str, Alert] = {}
    kept_per_group: Counter = Counter()
    stats: Counter = Counter()
    timestamp_sources: Counter = Counter()
    dropped_by_rule: Counter = Counter()
    failures: list[dict] = []

    for detection in sorted(detections, key=lambda d: (d["dataset"], d["record_index"], d["rule_id"])):
        group = (detection["rule_id"], detection["dataset"])
        if kept_per_group[group] >= ALERTS_PER_RULE_PER_DATASET:
            stats["dropped_over_cap"] += 1
            dropped_by_rule[detection["rule_title"]] += 1
            continue
        event = raw[(detection["dataset"], detection["source_file"])][detection["record_index"]]
        try:
            alert, source_field = build_alert(detection, event, tags.get(detection["rule_id"], ()))
        except ValueError as exc:
            failures.append({"dataset": detection["dataset"], "record_index": detection["record_index"],
                             "rule_id": detection["rule_id"], "reason": str(exc)})
            stats["dropped_unreadable"] += 1
            continue
        if alert.alert_id in alerts:
            stats["duplicates_merged"] += 1
            continue
        alerts[alert.alert_id] = alert
        kept_per_group[group] += 1
        timestamp_sources[source_field] += 1
        stats["kept"] += 1

    ordered = sorted(alerts.values(), key=lambda a: (a.timestamp, a.alert_id))
    summary = {
        "policy": {"alerts_per_rule_per_dataset": ALERTS_PER_RULE_PER_DATASET,
                   "max_value_chars": MAX_VALUE_CHARS, "noise_fields_removed": sorted(NOISE_FIELDS)},
        "counts": {"detections_in": len(detections), "alerts_out": len(ordered),
                   "dropped_over_cap": stats["dropped_over_cap"],
                   "duplicates_merged": stats["duplicates_merged"],
                   "dropped_unreadable": stats["dropped_unreadable"]},
        "alerts_by_dataset": dict(sorted(Counter(a.provenance.dataset for a in ordered).items())),
        "alerts_by_level": dict(sorted(Counter(a.rule.level.value for a in ordered).items())),
        "alerts_by_rule": [{"rule_id": rid, "count": count} for rid, count in
                           sorted(Counter(a.rule.rule_id for a in ordered).items(),
                                  key=lambda kv: (-kv[1], kv[0]))],
        "timestamp_field_used": dict(sorted(timestamp_sources.items())),
        "most_capped_rules": [{"title": title, "detections_dropped": count} for title, count in
                              dropped_by_rule.most_common(10)],
        "unreadable": failures,
    }
    return ordered, summary


def write_alerts(alerts: list[Alert]) -> None:
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    with ALERTS_PATH.open("w", encoding="utf-8", newline="\n") as handle:
        for alert in alerts:
            handle.write(alert.model_dump_json() + "\n")


def run() -> int:
    if not DETECTIONS_PATH.is_file():
        print(f"[FAIL] {DETECTIONS_PATH} not found - run `python -m corpus detect` first")
        return EXIT_CONFIG

    print("corpus normalise")
    alerts, summary = normalise()
    write_alerts(alerts)
    write_manifest(summary, SUMMARY_PATH)

    counts = summary["counts"]
    print(f"  detections in                   {counts['detections_in']:>6}")
    print(f"    dropped over the cap ({ALERTS_PER_RULE_PER_DATASET} per rule per dataset)  "
          f"{counts['dropped_over_cap']:>6}")
    print(f"    duplicates merged             {counts['duplicates_merged']:>6}")
    print(f"    unreadable timestamps         {counts['dropped_unreadable']:>6}")
    print(f"  alerts out                      {counts['alerts_out']:>6}   "
          + "  ".join(f"{lv} {n}" for lv, n in summary["alerts_by_level"].items()))
    print(f"  datasets represented            {len(summary['alerts_by_dataset']):>6}")
    print(f"  distinct rules                  {len(summary['alerts_by_rule']):>6}")
    print("  timestamp field used: " + ", ".join(f"{k} {v}" for k, v in summary["timestamp_field_used"].items()))
    if not alerts:
        print("RESULT: no alerts produced")
        return EXIT_NO_ALERTS
    print(f"RESULT: {len(alerts)} real alerts  ->  {ALERTS_PATH.relative_to(PROJECT_ROOT).as_posix()}")
    return EXIT_OK