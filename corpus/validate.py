"""Re-check every promise the corpus makes, in one command.

Run with:
  python -m corpus validate

Each check reports one of:
  PASS     the property holds
  FAIL     the property is broken - the corpus must not be used until it is fixed
  WARN     worth fixing, but not a correctness break
  PENDING  the corpus is not far enough along for this check yet (labelling unfinished, no split)

The point is that nothing about the corpus is taken on trust: identifiers, labels, pairing, the
split, provenance and the answer-key separation are all re-derived from the files themselves.

Output: data/alerts/validation.json

Exit codes: 0 all checks pass, 1 at least one FAIL.
"""

from __future__ import annotations

import json
from collections import Counter
from dataclasses import dataclass
from pathlib import Path

from corpus.fetch import EXIT_OK, write_manifest
from corpus.merge import suspect_rationale
from corpus.models import Alert, Label
from corpus.split import group_key, test_fingerprint

PROJECT_ROOT = Path(__file__).resolve().parent.parent
ALERTS_DIR = PROJECT_ROOT / "data" / "alerts"
REAL_PATH = ALERTS_DIR / "real.jsonl"
LOOKALIKE_PATH = ALERTS_DIR / "lookalike.jsonl"
LABELS_PATH = ALERTS_DIR / "labels.jsonl"
SPLIT_PATH = ALERTS_DIR / "split.json"
MANIFEST_PATH = PROJECT_ROOT / "data" / "manifest-raw.json"
REPORT_PATH = ALERTS_DIR / "validation.json"

PASS, FAIL, WARN, PENDING = "PASS", "FAIL", "WARN", "PENDING"


@dataclass
class Result:
    name: str
    status: str
    detail: str


def load_jsonl(path: Path) -> list[dict]:
    if not path.is_file():
        return []
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]


def check_schema(alerts: list[dict]) -> Result:
    """Every alert must still satisfy the model, including its content-derived id."""
    if not alerts:
        return Result("alert schema", FAIL, "no alerts found - run `python -m corpus normalise`")
    broken = []
    for record in alerts:
        try:
            Alert.model_validate(record)
        except Exception as exc:
            broken.append(f"{record.get('alert_id', '?')}: {str(exc).splitlines()[0]}")
    if broken:
        return Result("alert schema", FAIL, f"{len(broken)} invalid: {broken[0]}")
    return Result("alert schema", PASS, f"{len(alerts)} alerts valid, ids match their content")


def check_unique_ids(alerts: list[dict]) -> Result:
    ids = [a["alert_id"] for a in alerts]
    duplicates = [aid for aid, count in Counter(ids).items() if count > 1]
    if duplicates:
        return Result("unique alert ids", FAIL, f"{len(duplicates)} duplicated, e.g. {duplicates[0]}")
    return Result("unique alert ids", PASS, f"{len(ids)} distinct ids")


ANSWER_KEY_FIELDS = ("label", "label_source", "rationale", "split", "pair_id")


def check_no_answer_key_in_alerts(alerts: list[dict]) -> Result:
    """The label must never be reachable from the record a model is shown."""
    leaked = [f"{a['alert_id']}.{field}" for a in alerts for field in ANSWER_KEY_FIELDS
              if field in a or field in a.get("event", {})]
    if leaked:
        return Result("answer key separated", FAIL,
                      f"{len(leaked)} alerts carry ground-truth fields, e.g. {leaked[0]}")
    return Result("answer key separated", PASS,
                  f"no alert carries any of: {', '.join(ANSWER_KEY_FIELDS)}")


def check_labels(alerts: list[dict], labels: list[dict]) -> list[Result]:
    results = []
    if not labels:
        return [Result("label schema", PENDING, "no labels yet - run `python -m corpus merge`"),
                Result("label coverage", PENDING, "no labels yet")]

    broken = []
    for record in labels:
        try:
            Label.model_validate(record)
        except Exception as exc:
            broken.append(f"{record.get('alert_id', '?')}: {str(exc).splitlines()[0]}")
    results.append(Result("label schema", FAIL if broken else PASS,
                          f"{len(broken)} invalid: {broken[0]}" if broken
                          else f"{len(labels)} labels valid"))

    alert_ids = {a["alert_id"] for a in alerts}
    labelled = {r["alert_id"] for r in labels}
    # Quarantined alerts are scored nowhere, so they are not required to be labelled
    # (corpus/split.py:readiness says why). Counting them here would disagree with what
    # `corpus split` reports, and the two numbers have to mean the same thing.
    from corpus.quarantine import quarantined_ids
    quarantined = quarantined_ids()
    scoreable = alert_ids - quarantined
    orphans = labelled - alert_ids
    missing = scoreable - labelled
    held = len(quarantined & (alert_ids - labelled))
    suffix = f" ({held} quarantined alert(s) unlabelled and not required)" if held else ""
    if orphans:
        results.append(Result("label coverage", FAIL,
                              f"{len(orphans)} labels point at alerts that do not exist"))
    elif missing:
        results.append(Result("label coverage", PENDING,
                              f"{len(missing)} of {len(scoreable)} scoreable alerts are still "
                              f"unlabelled{suffix}"))
    else:
        results.append(Result("label coverage", PASS,
                              f"all {len(scoreable)} scoreable alerts are labelled{suffix}"))
    return results


def check_pairs(alerts: list[dict], labels: dict[str, dict]) -> Result:
    twins = [a for a in alerts if a["origin"] == "lookalike"]
    if not twins:
        return Result("pairs", PENDING, "no look-alike twins yet")
    by_id = {a["alert_id"]: a for a in alerts}
    problems = []
    for twin in twins:
        parent_id = twin["provenance"]["derived_from"]
        if parent_id not in by_id:
            problems.append(f"{twin['alert_id']}: parent missing")
            continue
        twin_label, parent_label = labels.get(twin["alert_id"]), labels.get(parent_id)
        if not twin_label or not parent_label:
            continue                       # covered by label coverage
        if twin_label["label"] == parent_label["label"]:
            problems.append(f"{twin['alert_id']}: twin and parent share the label "
                            f"{twin_label['label']}")
        if twin["event"] == by_id[parent_id]["event"]:
            problems.append(f"{twin['alert_id']}: twin is identical to its parent")
    if problems:
        return Result("pairs", FAIL, f"{len(problems)} broken: {problems[0]}")
    return Result("pairs", PASS, f"{len(twins)} twins, each opposite to an existing parent")


def check_split(alerts: list[dict], labels: dict[str, dict]) -> list[Result]:
    if not SPLIT_PATH.is_file():
        return [Result("split integrity", PENDING, "no split yet - run `python -m corpus split`"),
                Result("split leakage", PENDING, "no split yet")]
    frozen = json.loads(SPLIT_PATH.read_text(encoding="utf-8"))
    assignment = frozen["assignment"]

    results = []
    recomputed = test_fingerprint(assignment)
    results.append(Result("split integrity",
                          PASS if recomputed == frozen["test_set_sha256"] else FAIL,
                          f"test set hash {recomputed[:16]}"
                          + ("" if recomputed == frozen["test_set_sha256"] else " does NOT match the frozen value")))

    crossing = []
    groups: dict[str, set[str]] = {}
    for alert in alerts:
        side = assignment.get(alert["alert_id"])
        if side:
            groups.setdefault(group_key(alert), set()).add(side)
    crossing = [key for key, sides in groups.items() if len(sides) > 1]

    held_out = set(frozen.get("held_out_templates", []))
    in_dev = [a["alert_id"] for a in alerts
              if a["origin"] == "lookalike"
              and a["provenance"]["template_id"] in held_out
              and assignment.get(a["alert_id"]) == "dev"]
    # "quarantine" is a real assignment (see corpus/quarantine.py), so it does not count as
    # a label without a split. Only "unassigned" or a missing value does.
    unassigned = [r for r in labels.values()
                  if r.get("split") not in ("dev", "test", "quarantine")]

    problems = []
    if crossing:
        problems.append(f"{len(crossing)} pairs cross the split")
    if in_dev:
        problems.append(f"{len(in_dev)} held-out-template twins leaked into dev")
    if unassigned:
        problems.append(f"{len(unassigned)} labels have no split")
    results.append(Result("split leakage", FAIL if problems else PASS,
                          "; ".join(problems) if problems
                          else "no pair crosses the split, held-out templates are test-only"))
    return results


def check_balance(labels: list[dict]) -> Result:
    if not labels:
        return Result("class balance", PENDING, "no labels yet")
    counts = Counter(record["label"] for record in labels)
    total = sum(counts.values())
    minority = min(counts.values()) / total if counts else 0
    detail = ", ".join(f"{label} {count}" for label, count in sorted(counts.items()))
    if len(counts) < 2:
        return Result("class balance", FAIL, f"only one class present: {detail}")
    if minority < 0.20:
        return Result("class balance", WARN, f"{detail} - minority class under 20%")
    return Result("class balance", PASS, detail)


def check_rationales(labels: list[dict]) -> Result:
    if not labels:
        return Result("rationale quality", PENDING, "no labels yet")
    suspects = [(record["alert_id"], suspect_rationale(record)) for record in labels]
    flagged = [(aid, why) for aid, why in suspects if why]
    if flagged:
        return Result("rationale quality", WARN,
                      f"{len(flagged)} need rewording, e.g. {flagged[0][0]}: {flagged[0][1]}")
    return Result("rationale quality", PASS, f"all {len(labels)} rationales describe their alert")


def check_provenance(alerts: list[dict]) -> Result:
    """Every real alert must point back into a dataset whose bytes are locked by checksum."""
    if not MANIFEST_PATH.is_file():
        return Result("provenance", PENDING, "no data/manifest-raw.json yet")
    manifest = json.loads(MANIFEST_PATH.read_text(encoding="utf-8"))
    known = {dataset_id: {member["name"] for member in entry["members"]}
             for dataset_id, entry in manifest["datasets"].items()}
    problems = []
    for alert in alerts:
        if alert["origin"] != "real":
            continue
        dataset = alert["provenance"]["dataset"]
        source = alert["provenance"]["source_file"]
        if dataset not in known or source not in known[dataset]:
            problems.append(f"{alert['alert_id']} -> {dataset}/{source}")
    if problems:
        return Result("provenance", FAIL, f"{len(problems)} alerts point outside the manifest: {problems[0]}")
    return Result("provenance", PASS, "every real alert traces to a checksummed source file")


def validate() -> tuple[list[Result], dict]:
    real = load_jsonl(REAL_PATH)
    twins = load_jsonl(LOOKALIKE_PATH)
    alerts = real + twins
    label_records = load_jsonl(LABELS_PATH)
    labels = {record["alert_id"]: record for record in label_records}

    results = [
        check_schema(alerts),
        check_unique_ids(alerts),
        check_no_answer_key_in_alerts(alerts),
        *check_labels(alerts, label_records),
        check_pairs(alerts, labels),
        *check_split(alerts, labels),
        check_balance(label_records),
        check_rationales(label_records),
        check_provenance(alerts),
    ]
    report = {
        "counts": {"real_alerts": len(real), "lookalike_alerts": len(twins),
                   "labels": len(label_records)},
        "results": [{"check": r.name, "status": r.status, "detail": r.detail} for r in results],
        "status": {status: sum(1 for r in results if r.status == status)
                   for status in (PASS, FAIL, WARN, PENDING)},
    }
    return results, report


def run() -> int:
    results, report = validate()
    write_manifest(report, REPORT_PATH)

    width = max(len(r.name) for r in results)
    print("corpus validate")
    for result in results:
        print(f"  [{result.status:<7}] {result.name.ljust(width)}  {result.detail}")
    failures = report["status"][FAIL]
    print(f"RESULT: {report['status'][PASS]} passed, {failures} failed, "
          f"{report['status'][WARN]} warnings, {report['status'][PENDING]} pending")
    return 1 if failures else EXIT_OK