"""Split the corpus into a development set and a frozen test set.

Run with:
  python -m corpus split            build the split, or verify the frozen one still holds
  python -m corpus split --refreeze deliberately replace a frozen split (say so in the write-up)

Why it works this way (docs/labelling-protocol.md, section 8):
  - prompts, thresholds and enrichment rules are tuned on DEV only; TEST is read at the end, once;
  - alerts in data/alerts/quarantine.json are held out of BOTH sides. They are spent on
    Module 3 prompt development, where model output is seen and the prompt changed in
    response, so they can never support a measurement. See corpus/quarantine.py for why
    that is the contaminating act rather than reading a label;
  - a look-alike and its parent share a GROUP and always land on the same side, otherwise the
    test set would contain the near-twin of something already tuned against;
  - the split is stratified by label and origin, so both sides keep the same class balance;
  - at least HELD_OUT_TEMPLATE_SHARE of look-alike templates appear only in TEST, giving a slice
    that measures whether tuning generalises past the templates it was tuned on;
  - assignment is driven by SHA-256 of the group key, so it is random-looking but reproducible
    on any machine, and the frozen test set is recorded by hash.

Output: data/alerts/split.json, and the split field filled in data/alerts/labels.jsonl
        (dev, test, or quarantine)

Exit codes: 0 ok, 2 input missing, 8 corpus not ready, 9 frozen split no longer matches.
"""

from __future__ import annotations

import hashlib
import json
from collections import Counter, defaultdict
from pathlib import Path

from corpus.fetch import EXIT_CONFIG, EXIT_OK, write_manifest
from corpus.quarantine import quarantined_ids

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


def readiness(alerts: list[dict], labels: dict[str, dict],
              quarantined: frozenset[str] = frozenset()) -> list[str]:
    """Everything that must be true before a split may be built.

    A QUARANTINED alert does not need a label. Its label could never be used: no metric is
    computed over it, so labelling it would be effort spent on an alert no result depends on.
    It also removes a temptation - with no label there is nothing to check a model's verdict
    against during prompt development, which is the dev-only loop this whole arrangement
    exists to protect. Module 3's own gate is label-free by construction.
    """
    problems = []
    unlabelled = [a["alert_id"] for a in alerts
                  if a["alert_id"] not in labels and a["alert_id"] not in quarantined]
    if unlabelled:
        scoreable = len(alerts) - len(quarantined)
        problems.append(f"{len(unlabelled)} of {scoreable} scoreable alerts are still "
                        f"unlabelled ({len(quarantined)} quarantined alert(s) need no label)")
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


def partition(alerts: list[dict],
              quarantined: frozenset[str]) -> tuple[list[dict], list[dict]]:
    """Split the corpus into (scoreable, quarantined), whole GROUPS at a time.

    Group-wise, not alert-wise: if a quarantined alert ever had a look-alike twin, the twin
    has to go with it or the pair would be broken across the boundary. corpus.quarantine
    makes a twin's parent ineligible precisely so this never has to happen, and doing it by
    group here means that guard failing would be caught rather than silently producing an
    orphan.
    """
    if not quarantined:
        return list(alerts), []
    held_keys = {group_key(a) for a in alerts if a["alert_id"] in quarantined}
    scoreable = [a for a in alerts if group_key(a) not in held_keys]
    held = [a for a in alerts if group_key(a) in held_keys]
    return scoreable, held


def assign(alerts: list[dict], labels: dict[str, dict],
           quarantined: frozenset[str] = frozenset()) -> dict[str, str]:
    """Return alert_id -> 'dev', 'test' or 'quarantine'.

    dev/test are decided per group and stratified by label and origin, over the scoreable
    alerts only. Quarantined groups are assigned before any stratification, so they cannot
    affect the class balance of either side.
    """
    scoreable, held = partition(alerts, quarantined)
    assignment: dict[str, str] = {a["alert_id"]: "quarantine" for a in held}
    alerts = scoreable

    groups: dict[str, list[dict]] = defaultdict(list)
    for alert in alerts:
        groups[group_key(alert)].append(alert)

    forced_test = set(held_out_templates(alerts))
    strata: dict[tuple[str, str], list[str]] = defaultdict(list)
    for key, members in groups.items():
        anchor = min(members, key=lambda a: a["alert_id"])
        stratum = (labels[anchor["alert_id"]]["label"], anchor["origin"])
        strata[stratum].append(key)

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


def describe(alerts: list[dict], labels: dict[str, dict], assignment: dict[str, str],
             quarantined: frozenset[str] = frozenset()) -> dict:
    by_id = {a["alert_id"]: a for a in alerts}
    counts: dict[str, Counter] = {"dev": Counter(), "test": Counter(), "quarantine": Counter()}
    for alert_id, side in assignment.items():
        alert = by_id[alert_id]
        label = labels.get(alert_id)          # a quarantined alert may carry no label at all
        if label:
            counts[side][label["label"]] += 1
        else:
            counts[side]["unlabelled"] += 1
        counts[side][f"origin:{alert['origin']}"] += 1
        counts[side]["total"] += 1

    pairs_split = sum(1 for key, members in _groups(alerts).items()
                      if len({assignment[a["alert_id"]] for a in members}) > 1)
    return {
        "policy": {"test_share": round(TEST_SHARE, 3),
                   "held_out_template_share": HELD_OUT_TEMPLATE_SHARE,
                   "grouping": "a look-alike and its parent share one group",
                   "quarantine": "held out of both sides; see data/alerts/quarantine.json"},
        "quarantine": {
            "alerts": len(quarantined),
            "sha256": _quarantine_hash(),
            "note": "spent on Module 3 prompt development; no metric is computed over these",
        },
        "held_out_templates": held_out_templates(alerts),
        "counts": {side: dict(sorted(counter.items())) for side, counter in counts.items()},
        "malicious_share": {
            side: round(counts[side]["malicious"] / counts[side]["total"], 3) if counts[side]["total"] else None
            for side in ("dev", "test")},
        "groups_crossing_the_split": pairs_split,
        "test_set_sha256": test_fingerprint(assignment),
        "assignment": dict(sorted(assignment.items())),
    }


def _quarantine_hash() -> str | None:
    """The identity of the quarantine set this split was built against.

    Recorded in split.json so that refreezing the quarantine and leaving the split alone is
    visible in a diff, rather than something you have to notice.
    """
    from corpus import quarantine
    try:
        return quarantine.read()["sha256"]
    except (FileNotFoundError, KeyError):
        return None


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

    quarantined = quarantined_ids()
    if quarantined:
        print(f"corpus split - holding out {len(quarantined)} quarantined alert(s) "
              f"(data/alerts/quarantine.json)")

    problems = readiness(alerts, labels, quarantined)
    if problems:
        print("corpus split - the corpus is not ready to be split:")
        for problem in problems:
            print(f"  - {problem}")
        print("RESULT: finish labelling, re-run `merge` and `lookalike`, then split")
        return EXIT_NOT_READY

    assignment = assign(alerts, labels, quarantined)
    report = describe(alerts, labels, assignment, quarantined)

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
    for side in ("dev", "test", "quarantine"):
        if not report["counts"][side]["total"]:
            continue
        counts = report["counts"][side]
        share = report["malicious_share"].get(side)
        print(f"  {side:<10} {counts['total']:>4} alerts   malicious {counts.get('malicious', 0)}, "
              f"benign {counts.get('benign', 0)}, unlabelled {counts.get('unlabelled', 0)}   "
              f"real {counts.get('origin:real', 0)}, "
              f"lookalike {counts.get('origin:lookalike', 0)}"
              + (f"   malicious share {share}" if share is not None else ""))
    print(f"  groups crossing the split       {report['groups_crossing_the_split']:>6}   (must be 0)")
    print(f"  quarantine set                  {str(report['quarantine']['sha256'])[:32]}")
    print(f"  templates held out for test     {', '.join(report['held_out_templates']) or 'none'}")
    print(f"  test set SHA-256                {report['test_set_sha256'][:32]}")
    print(f"RESULT: split written  ->  {SPLIT_PATH.relative_to(PROJECT_ROOT).as_posix()}")
    return EXIT_OK