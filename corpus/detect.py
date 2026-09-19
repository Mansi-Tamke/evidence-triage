"""Run the selected Sigma rules over the downloaded event logs.

Run with:
  python -m corpus detect

How it works:
  1. every event from data/raw/<dataset>/*.json is loaded into an in-memory SQLite table;
  2. each selected rule (Step 1.6a) is converted by pySigma into one SQL query;
  3. every row a query returns is one raw detection: "this rule fired on this event".

Matching decisions, all forced by Sigma semantics rather than by SQL defaults:
  - every column is TEXT COLLATE NOCASE, because Sigma string matching is case-insensitive;
  - a field absent from an event is stored as '' and `IS NULL` tests are rewritten to `= ''`,
    so a filter on a missing field behaves as Sigma intends instead of collapsing to SQL NULL
    (measured on this corpus: leaving them NULL silently lost 43 detections across 4 rules);
  - a field no event carries at all is added as an empty column on demand, so a rule naming it
    still runs, and simply does not match, instead of being silently dropped;
  - field names differing only in case (ProcessId / ProcessID) are merged, because SQLite column
    names are case-insensitive; the merge is reported;
  - REGEXP is provided by Python's re module.

Outputs:
  data/detections/detections.jsonl  one line per detection, sorted, deterministic
  data/detections/summary.json      engine versions, per-rule and per-dataset counts, rules that
                                    could not run and why

Exit codes: 0 ok, 2 configuration error, 4 no detections produced.
"""

from __future__ import annotations

import json
import re
import sqlite3
from collections import Counter, defaultdict
from dataclasses import dataclass
from importlib.metadata import PackageNotFoundError, version
from pathlib import Path

from corpus.fetch import EXIT_CONFIG, EXIT_OK, ConfigError, write_manifest
from corpus.rules import SelectedRule, load_config, obtain_asset, select_rules

PROJECT_ROOT = Path(__file__).resolve().parent.parent
RAW_DIR = PROJECT_ROOT / "data" / "raw"
OUT_DIR = PROJECT_ROOT / "data" / "detections"
DETECTIONS_PATH = OUT_DIR / "detections.jsonl"
SUMMARY_PATH = OUT_DIR / "summary.json"

EXIT_NO_DETECTIONS = 4
MAX_PHANTOM_COLUMNS = 32   # retries per rule when it names fields absent from the corpus
ENGINE_PACKAGES = ("pysigma", "pysigma-backend-sqlite", "pysigma-pipeline-sysmon", "pysigma-pipeline-windows")
TIMESTAMP_FIELDS = ("@timestamp", "UtcTime", "TimeCreated", "EventTime")
HOST_FIELDS = ("Hostname", "ComputerName", "host")


@dataclass
class EventStore:
    connection: sqlite3.Connection
    events: list[dict]
    sources: list[tuple[str, str, int]]     # (dataset id, source file name, record index)
    columns: list[str]
    merged_fields: dict[str, list[str]]
    phantom_fields: set[str]

    def add_phantom_column(self, name: str) -> None:
        """Add a field no event carries, as an empty column, so rules naming it can still run."""
        quoted = '"' + name.replace('"', '""') + '"'
        self.connection.execute(f"ALTER TABLE logs ADD COLUMN {quoted} TEXT COLLATE NOCASE DEFAULT ''")
        self.phantom_fields.add(name)


def canonical_field_names(events: list[dict]) -> tuple[dict[str, str], dict[str, list[str]]]:
    """Map every field name to one canonical spelling (the most common one)."""
    counts: Counter = Counter()
    for event in events:
        counts.update(event.keys())
    canonical: dict[str, str] = {}
    for name, _ in counts.most_common():
        canonical.setdefault(name.lower(), name)
    variants = defaultdict(list)
    for name in counts:
        variants[name.lower()].append(name)
    merged = {canonical[key]: sorted(names) for key, names in variants.items() if len(names) > 1}
    return {name: canonical[name.lower()] for name in counts}, merged


def load_events() -> EventStore:
    events: list[dict] = []
    sources: list[tuple[str, str, int]] = []
    for path in sorted(RAW_DIR.glob("*/*.json")):
        dataset_id = path.parent.name
        with path.open("r", encoding="utf-8") as handle:
            for index, line in enumerate(handle):
                line = line.strip()
                if not line:
                    continue
                events.append(json.loads(line))
                sources.append((dataset_id, path.name, index))
    if not events:
        raise ConfigError("no events found under data/raw - run `python -m corpus fetch` first")

    mapping, merged = canonical_field_names(events)
    columns = sorted(set(mapping.values()))

    connection = sqlite3.connect(":memory:")
    connection.create_function(
        "regexp", 2, lambda pattern, value: value is not None and re.search(pattern, value) is not None,
        deterministic=True,
    )
    quoted = ", ".join('"' + column.replace('"', '""') + '" TEXT COLLATE NOCASE' for column in columns)
    connection.execute(f"CREATE TABLE logs (_row INTEGER PRIMARY KEY, {quoted})")

    rows = []
    for row_id, event in enumerate(events):
        flat: dict[str, str] = {}
        for key, value in event.items():
            column = mapping[key]
            if value in (None, "") or flat.get(column):
                continue
            flat[column] = str(value)
        rows.append((row_id, *[flat.get(column, "") for column in columns]))
    placeholders = ",".join("?" * (len(columns) + 1))
    connection.executemany(f"INSERT INTO logs VALUES ({placeholders})", rows)
    connection.execute('CREATE INDEX ix_logs_eventid ON logs("EventID")')
    connection.execute('CREATE INDEX ix_logs_channel ON logs("Channel", "EventID")')
    return EventStore(connection, events, sources, columns, merged, set())


def prepare_query(query: str) -> str:
    """Point the query at our table and make NULL tests agree with Sigma semantics."""
    prepared = query.replace("<TABLE_NAME>", "logs")
    prepared = prepared.replace("SELECT *", "SELECT _row", 1)
    prepared = prepared.replace(" IS NOT NULL", " <> ''").replace(" IS NULL", " = ''")
    return prepared


def run_rules(store: EventStore, selected: list[SelectedRule]) -> tuple[list[dict], Counter, dict[str, list[str]]]:
    detections: list[dict] = []
    stats: Counter = Counter()
    not_run: dict[str, list[str]] = defaultdict(list)

    for item in selected:
        query = prepare_query(item.query)
        rows = None
        for _ in range(MAX_PHANTOM_COLUMNS):
            try:
                rows = store.connection.execute(query).fetchall()
                break
            except sqlite3.OperationalError as exc:
                missing = re.fullmatch(r"no such column: ([\w.]+)", str(exc))
                if not missing:
                    not_run[f"engine error: {exc}"].append(str(item.rule.id))
                    break
                # The rule names a field no event in this corpus carries. Adding it as an empty
                # column keeps Sigma semantics (the field is simply absent) instead of dropping
                # the rule, which would hide the rules a filter could still let through.
                store.add_phantom_column(missing.group(1))
        if rows is None:
            continue
        stats["rules_run"] += 1
        if not rows:
            continue
        stats["rules_fired"] += 1
        for (row_id,) in rows:
            dataset_id, source_file, record_index = store.sources[row_id]
            event = store.events[row_id]
            detections.append({
                "dataset": dataset_id,
                "source_file": source_file,
                "record_index": record_index,
                "rule_id": str(item.rule.id),
                "rule_title": item.rule.title,
                "rule_level": item.rule.level.name.lower() if item.rule.level else "none",
                "rule_status": item.rule.status.name.lower() if item.rule.status else "none",
                "rule_path": item.path,
                "channel": str(event.get("Channel", "")),
                "event_id": str(event.get("EventID", "")),
                "host": next((str(event[f]) for f in HOST_FIELDS if event.get(f)), ""),
                "timestamp": next((str(event[f]) for f in TIMESTAMP_FIELDS if event.get(f)), ""),
            })

    detections.sort(key=lambda d: (d["dataset"], d["record_index"], d["rule_id"]))
    return detections, stats, dict(not_run)


def write_detections(detections: list[dict]) -> None:
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    with DETECTIONS_PATH.open("w", encoding="utf-8", newline="\n") as handle:
        for detection in detections:
            handle.write(json.dumps(detection, sort_keys=True, ensure_ascii=True) + "\n")


def engine_versions() -> dict[str, str]:
    versions = {}
    for package in ENGINE_PACKAGES:
        try:
            versions[package] = version(package)
        except PackageNotFoundError:
            versions[package] = "not installed"
    return versions


def run() -> int:
    try:
        config = load_config()
        asset, _ = obtain_asset(config, offline=True)
    except Exception as exc:  # reported, never swallowed
        print(f"[FAIL] rules: {exc}")
        print("       Run `python -m corpus rules` first.")
        return EXIT_CONFIG

    print("corpus detect")
    selected, _ = select_rules(asset, config)
    print(f"  rules selected                  {len(selected):>6}")

    try:
        store = load_events()
    except ConfigError as exc:
        print(f"[FAIL] {exc}")
        return EXIT_CONFIG
    print(f"  events loaded                   {len(store.events):>6}   fields: {len(store.columns)}")
    for canonical, variants in sorted(store.merged_fields.items()):
        print(f"    merged case variants: {canonical:<20} <- {', '.join(variants)}")

    detections, stats, not_run = run_rules(store, selected)
    write_detections(detections)

    per_rule = Counter(d["rule_id"] for d in detections)
    titles = {d["rule_id"]: d["rule_title"] for d in detections}
    per_dataset = Counter(d["dataset"] for d in detections)
    per_level = Counter(d["rule_level"] for d in detections)

    summary = {
        "engine": engine_versions(),
        "rules": {
            "selected": len(selected),
            "run": stats["rules_run"],
            "fired": stats["rules_fired"],
            "not_run": {reason: sorted(ids) for reason, ids in sorted(not_run.items())},
        },
        "events": {"loaded": len(store.events), "fields": len(store.columns),
                   "merged_case_variant_fields": store.merged_fields,
                   "fields_named_by_rules_but_absent_from_the_corpus": sorted(store.phantom_fields)},
        "detections": {
            "total": len(detections),
            "by_level": dict(sorted(per_level.items())),
            "by_dataset": dict(sorted(per_dataset.items())),
            "by_rule": [{"rule_id": rid, "title": titles[rid], "count": count}
                        for rid, count in sorted(per_rule.items(), key=lambda kv: (-kv[1], kv[0]))],
        },
    }
    write_manifest(summary, SUMMARY_PATH)

    print(f"  rules run                       {stats['rules_run']:>6}   "
          f"fields named by rules but absent from the data: {len(store.phantom_fields)}")
    for reason, ids in sorted(not_run.items()):
        print(f"    could not run: {reason:<30} {len(ids):>4}")
    print(f"  rules that fired                {stats['rules_fired']:>6}")
    print(f"  detections                      {len(detections):>6}   "
          + "  ".join(f"{level} {count}" for level, count in sorted(per_level.items())))
    print("  top rules by detections:")
    for entry in summary["detections"]["by_rule"][:8]:
        print(f"    {entry['count']:>5}  {entry['title'][:60]}")
    if not detections:
        print("RESULT: no detections produced - something is wrong with the engine or the data")
        return EXIT_NO_DETECTIONS
    print(f"RESULT: {len(detections)} detections from {stats['rules_fired']} rules across "
          f"{len(per_dataset)} datasets  ->  {DETECTIONS_PATH.relative_to(PROJECT_ROOT).as_posix()}")
    return EXIT_OK