"""Split the corpus into a development set and a frozen test set.

Run with:
  python -m corpus split            build the split, or verify the frozen one still holds
  python -m corpus split --refreeze deliberately replace a frozen split (say so in the write-up)

Why it works this way (docs/labelling-protocol.md, section 8):
  - prompts, thresholds and enrichment rules are tuned on DEV only; TEST is read at the end, once;
  - a look-alike and its parent share a GROUP and always land on the same side, otherwise the
    test set would contain the near-twin of something already tuned against;
  - the split is stratified by label and origin, so both sides keep the same class balance;
  - at least HELD_OUT_TEMPLATE_SHARE of look-alike templates appear only in TEST, giving a slice
    that measures whether tuning generalises past the templates it was tuned on;
  - assignment is driven by SHA-256 of the group key, so it is random-looking but reproducible
    on any machine, and the frozen test set is recorded by hash.

Output: data/alerts/split.json, and the split field filled in data/alerts/labels.jsonl

Exit codes: 0 ok, 2 input missing, 8 corpus not ready, 9 frozen split no longer matches.
"""

from __future__ import annotations

import hashlib
import json
from collections import Counter, defaultdict
from pathlib import Path

from corpus.fetch import EXIT_CONFIG, EXIT_OK, write_manifest

PROJECT_ROOT = Path(__file__).resolve().parent.parent
ALERTS_DIR = PROJECT_ROOT / "data" / "alerts"
REAL_PATH = ALERTS_DIR / "real.jsonl"
LOOKALIKE_PATH = ALERTS_DIR / "lookalike.jsonl"
LABELS_PATH = ALERTS_DIR / "labels.jsonl"
SPLIT_PATH = ALERTS_DIR / "split.json"

EXIT_NOT_READY = 8
EXIT_FROZEN_MISMATCH = 9
TEST_SHARE = 2 / 3
HELD_OUT_TEMPLATE_SHARE = 0.25


def load_jsonl(path: Path) -> list[dict]:
    if not path.is_file():
        return []
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]


def readiness(alerts: list[dict], labels: dict[str, dict]) -> list[str]:
    """Everything that must be true before a split may be built."""
    problems = []
    unlabelled = [a["alert_id"] for a in alerts if a["alert_id"] not in labels]
    if unlabelled:
        problems.append(f"{len(unlabelled)} of {len(alerts)} alerts are still unlabelled")
    orphans = [a["alert_id"] for a in alerts
               if a["origin"] == "lookalike" and a["provenance"]["derived_from"] not in labels]
    if orphans:
        problems.append(f"{len(orphans)} look-alike twins have an unlabelled parent")
    if not any(a["origin"] == "lookalike" for a in alerts):
        problems.append("no look-alike twins exist - run `python -m corpus lookalike` first")
    return problems


def group_key(alert: dict) -> str:
    """A twin and its parent share one key, so they can never land on opposite sides."""
    if alert["origin"] == "lookalike":
        return alert["provenance"]["derived_from"]
    return alert["alert_id"]


def group_rank(key: str) -> str:
    """Stable, machine-independent shuffling order."""
    return hashlib.sha256(key.encode("utf-8")).hexdigest()


def held_out_templates(alerts: list[dict]) -> list[str]:
    templates = sorted({a["provenance"]["template_id"] for a in alerts
                        if a["origin"] == "lookalike" and a["provenance"]["template_id"]})
    if not templates:
        return []
    count = max(1, round(len(templates) * HELD_OUT_TEMPLATE_SHARE))
    return sorted(templates, key=group_rank)[:count]


def assign(alerts: list[dict], labels: dict[str, dict]) -> dict[str, str]:
    """Return alert_id -> 'dev' or 'test', decided per group and stratified by label and origin."""
    groups: dict[str, list[dict]] = defaultdict(list)
    for alert in alerts:
        groups[group_key(alert)].append(alert)

    forced_test = set(held_out_templates(alerts))
    strata: dict[tuple[str, str], list[str]] = defaultdict(list)
    for key, members in groups.items():
        anchor = min(members, key=lambda a: a["alert_id"])
        stratum = (labels[anchor["alert_id"]]["label"], anchor["origin"])
        strata[stratum].append(key)

    assignment: dict[str, str] = {}
    for stratum in sorted(strata):
        keys = sorted(strata[stratum], key=group_rank)
        quota = round(len(keys) * TEST_SHARE)
        for position, key in enumerate(keys):
            uses_held_out = any(a["origin"] == "lookalike"
                                and a["provenance"]["template_id"] in forced_test
                                for a in groups[key])
            side = "test" if uses_held_out or position < quota else "dev"
            for alert in groups[key]:
                assignment[alert["alert_id"]] = side
    return assignment


def test_fingerprint(assignment: dict[str, str]) -> str:
    ids = sorted(alert_id for alert_id, side in assignment.items() if side == "test")
    return hashlib.sha256("\n".join(ids).encode("utf-8")).hexdigest()


def describe(alerts: list[dict], labels: dict[str, dict], assignment: dict[str, str]) -> dict:
    by_id = {a["alert_id"]: a for a in alerts}
    counts: dict[str, Counter] = {"dev": Counter(), "test": Counter()}
    for alert_id, side in assignment.items():
        alert, label = by_id[alert_id], labels[alert_id]
        counts[side][label["label"]] += 1
        counts[side][f"origin:{alert['origin']}"] += 1
        counts[side]["total"] += 1

    pairs_split = sum(1 for key, members in _groups(alerts).items()
                      if len({assignment[a["alert_id"]] for a in members}) > 1)
    return {
        "policy": {"test_share": round(TEST_SHARE, 3),
                   "held_out_template_share": HELD_OUT_TEMPLATE_SHARE,
                   "grouping": "a look-alike and its parent share one group"},
        "held_out_templates": held_out_templates(alerts),
        "counts": {side: dict(sorted(counter.items())) for side, counter in counts.items()},
        "malicious_share": {
            side: round(counts[side]["malicious"] / counts[side]["total"], 3) if counts[side]["total"] else None
            for side in ("dev", "test")},
        "groups_crossing_the_split": pairs_split,
        "test_set_sha256": test_fingerprint(assignment),
        "assignment": dict(sorted(assignment.items())),
    }


def _groups(alerts: list[dict]) -> dict[str, list[dict]]:
    groups: dict[str, list[dict]] = defaultdict(list)
    for alert in alerts:
        groups[group_key(alert)].append(alert)
    return groups


def write_labels_with_split(labels: dict[str, dict], assignment: dict[str, str]) -> None:
    with LABELS_PATH.open("w", encoding="utf-8", newline="\n") as handle:
        for alert_id in sorted(labels):
            record = {**labels[alert_id], "split": assignment.get(alert_id, "unassigned")}
            handle.write(json.dumps(record, sort_keys=True, ensure_ascii=True) + "\n")


def run(refreeze: bool = False) -> int:
    alerts = load_jsonl(REAL_PATH) + load_jsonl(LOOKALIKE_PATH)
    label_records = load_jsonl(LABELS_PATH)
    if not alerts or not label_records:
        print("[FAIL] need data/alerts/real.jsonl and data/alerts/labels.jsonl "
              "- run `python -m corpus merge` first")
        return EXIT_CONFIG
    labels = {record["alert_id"]: record for record in label_records}

    problems = readiness(alerts, labels)
    if problems:
        print("corpus split - the corpus is not ready to be split:")
        for problem in problems:
            print(f"  - {problem}")
        print("RESULT: finish labelling, re-run `merge` and `lookalike`, then split")
        return EXIT_NOT_READY

    assignment = assign(alerts, labels)
    report = describe(alerts, labels, assignment)

    frozen = json.loads(SPLIT_PATH.read_text(encoding="utf-8")) if SPLIT_PATH.is_file() else None
    if frozen and not refreeze and frozen.get("test_set_sha256") != report["test_set_sha256"]:
        print("[FAIL] the frozen test set no longer matches what this corpus would produce.")
        print(f"       frozen: {frozen.get('test_set_sha256')[:16]}   now: {report['test_set_sha256'][:16]}")
        print("       The corpus changed after freezing. Either restore it, or re-freeze with")
        print("       --refreeze and disclose the change in the datasheet.")
        return EXIT_FROZEN_MISMATCH

    write_labels_with_split(labels, assignment)
    write_manifest(report, SPLIT_PATH)

    print("corpus split")
    for side in ("dev", "test"):
        counts = report["counts"][side]
        print(f"  {side:<5} {counts['total']:>4} alerts   malicious {counts.get('malicious', 0)}, "
              f"benign {counts.get('benign', 0)}   real {counts.get('origin:real', 0)}, "
              f"lookalike {counts.get('origin:lookalike', 0)}   "
              f"malicious share {report['malicious_share'][side]}")
    print(f"  groups crossing the split       {report['groups_crossing_the_split']:>6}   (must be 0)")
    print(f"  templates held out for test     {', '.join(report['held_out_templates']) or 'none'}")
    print(f"  test set SHA-256                {report['test_set_sha256'][:32]}")
    print(f"RESULT: split written  ->  {SPLIT_PATH.relative_to(PROJECT_ROOT).as_posix()}")
    return EXIT_OK