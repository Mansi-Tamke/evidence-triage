"""Merge the labellers' files into one ground truth, and measure how far they agreed.

Run with:
  python -m corpus merge

What it does:
  1. reads every data/alerts/labels-<name>.jsonl, including the template-built look-alike labels;
  2. where two labellers judged the same alert, reports agreement and Cohen's kappa;
  3. an alert they DISAGREED on is not merged: it is listed for discussion, because silently
     picking one side would hide exactly the cases the protocol says to resolve openly;
  4. runs a sanity check for rationales that contradict their label or repeat the menu text;
  5. writes the settled labels to data/alerts/labels.jsonl.

Cohen's kappa measures agreement above what two labellers would reach by chance. Raw agreement
looks impressive when almost everything is one class, which is why the protocol asks for kappa.

Output: data/alerts/labels.jsonl, data/alerts/agreement.json

Exit codes: 0 ok, 2 input missing, 7 unresolved disagreements remain.
"""

from __future__ import annotations

import json
from collections import Counter, defaultdict
from pathlib import Path

from corpus.fetch import EXIT_CONFIG, EXIT_OK, write_manifest

PROJECT_ROOT = Path(__file__).resolve().parent.parent
ALERTS_DIR = PROJECT_ROOT / "data" / "alerts"
REAL_PATH = ALERTS_DIR / "real.jsonl"
LOOKALIKE_PATH = ALERTS_DIR / "lookalike.jsonl"
MERGED_PATH = ALERTS_DIR / "labels.jsonl"
AGREEMENT_PATH = ALERTS_DIR / "agreement.json"

EXIT_DISAGREEMENT = 7
TEMPLATE_LABELLER = "lookalike_template"
KAPPA_TARGET = 0.80
# Wording taken from the review tool's own menu. A rationale that just repeats it says nothing
# about the alert, so it is reported rather than silently accepted as evidence.
MENU_PHRASES = (
    "documented legitimate activity", "deciding facts make it malicious",
    "a legitimate explanation covers it", "suspicious path, parent, obfuscation",
    "conflict: suspicious and legitimate", "undecidable from what the system",
)
RULE_OF_LABEL = {"R2": "benign", "R3": "malicious", "R4": "benign"}


def load_label_files() -> dict[str, list[dict]]:
    """labeller name -> their labels, read from labels-<name>.jsonl."""
    per_labeller: dict[str, list[dict]] = {}
    for path in sorted(ALERTS_DIR.glob("labels-*.jsonl")):
        name = path.stem[len("labels-"):]
        records = [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]
        if records:
            per_labeller[name] = records
    return per_labeller


def cohens_kappa(pairs: list[tuple[str, str]]) -> float | None:
    """Agreement corrected for chance. None when it cannot be computed."""
    if not pairs:
        return None
    total = len(pairs)
    observed = sum(1 for first, second in pairs if first == second) / total
    first_counts = Counter(first for first, _ in pairs)
    second_counts = Counter(second for _, second in pairs)
    expected = sum((first_counts[label] / total) * (second_counts[label] / total)
                   for label in set(first_counts) | set(second_counts))
    if expected >= 1.0:
        return None          # both labellers used a single class: kappa is undefined
    return (observed - expected) / (1 - expected)


def suspect_rationale(record: dict) -> str | None:
    """Return why a rationale looks wrong, or None if it reads fine."""
    rationale = record["rationale"]
    lowered = rationale.lower()
    for code, implied in RULE_OF_LABEL.items():
        if rationale.startswith(f"Protocol {code}:") and record["label"] != implied:
            return f"rule {code} implies {implied}, but the label is {record['label']}"
    for phrase in MENU_PHRASES:
        if phrase in lowered:
            return "the rationale repeats the menu text instead of describing the alert"
    if len(rationale.split(":", 1)[-1].split()) < 4:
        return "the rationale is too short to justify the decision"
    return None


def merge(per_labeller: dict[str, list[dict]]) -> tuple[list[dict], dict]:
    by_alert: dict[str, dict[str, dict]] = defaultdict(dict)
    for name, records in per_labeller.items():
        for record in records:
            by_alert[record["alert_id"]][name] = record

    human_labellers = sorted(n for n in per_labeller if n != TEMPLATE_LABELLER)
    settled: list[dict] = []
    disagreements: list[dict] = []
    pairs: list[tuple[str, str]] = []
    suspects: list[dict] = []
    double_labelled = 0

    for alert_id in sorted(by_alert):
        judgements = by_alert[alert_id]
        human = {name: record for name, record in judgements.items() if name in human_labellers}
        if len(human) >= 2:
            double_labelled += 1
            first, second = (human[name] for name in sorted(human)[:2])
            pairs.append((first["label"], second["label"]))
            if first["label"] != second["label"]:
                disagreements.append({
                    "alert_id": alert_id,
                    "labels": {name: record["label"] for name, record in sorted(human.items())},
                    "rationales": {name: record["rationale"] for name, record in sorted(human.items())},
                })
                continue
        chosen = next(iter(sorted(judgements.items())))[1]
        settled.append(chosen)
        reason = suspect_rationale(chosen)
        if reason:
            suspects.append({"alert_id": alert_id, "labelled_by": chosen["labelled_by"],
                             "label": chosen["label"], "rationale": chosen["rationale"],
                             "problem": reason})

    kappa = cohens_kappa(pairs)
    summary = {
        "labellers": {name: len(records) for name, records in sorted(per_labeller.items())},
        "agreement": {
            "alerts_judged_by_two_labellers": double_labelled,
            "agreed": sum(1 for a, b in pairs if a == b),
            "disagreed": len(disagreements),
            "raw_agreement": round(sum(1 for a, b in pairs if a == b) / len(pairs), 3) if pairs else None,
            "cohens_kappa": round(kappa, 3) if kappa is not None else None,
            "kappa_target": KAPPA_TARGET,
            "kappa_note": None if kappa is not None else
            "kappa needs both labellers and at least two label values among the shared alerts",
        },
        "settled": {"total": len(settled),
                    "by_label": dict(sorted(Counter(r["label"] for r in settled).items())),
                    "by_source": dict(sorted(Counter(r["label_source"] for r in settled).items()))},
        "disagreements": disagreements,
        "suspect_rationales": suspects,
    }
    return settled, summary


def coverage(settled: list[dict]) -> dict:
    def ids(path: Path) -> set[str]:
        if not path.is_file():
            return set()
        return {json.loads(line)["alert_id"] for line in path.read_text(encoding="utf-8").splitlines() if line.strip()}

    real, twins = ids(REAL_PATH), ids(LOOKALIKE_PATH)
    settled_ids = {record["alert_id"] for record in settled}
    return {"real_alerts": len(real), "real_labelled": len(real & settled_ids),
            "real_unlabelled": len(real - settled_ids),
            "lookalike_alerts": len(twins), "lookalike_labelled": len(twins & settled_ids)}


def write_merged(settled: list[dict]) -> None:
    MERGED_PATH.parent.mkdir(parents=True, exist_ok=True)
    with MERGED_PATH.open("w", encoding="utf-8", newline="\n") as handle:
        for record in sorted(settled, key=lambda r: r["alert_id"]):
            handle.write(json.dumps(record, sort_keys=True, ensure_ascii=True) + "\n")


def run() -> int:
    per_labeller = load_label_files()
    if not per_labeller:
        print(f"[FAIL] no labels-*.jsonl files in {ALERTS_DIR} - run `python -m corpus review` first")
        return EXIT_CONFIG

    settled, summary = merge(per_labeller)
    summary["coverage"] = coverage(settled)
    write_merged(settled)
    write_manifest(summary, AGREEMENT_PATH)

    print("corpus merge")
    for name, count in summary["labellers"].items():
        print(f"    {name:<20} {count:>5} labels")
    agreement = summary["agreement"]
    print(f"  judged by two labellers         {agreement['alerts_judged_by_two_labellers']:>6}")
    if agreement["cohens_kappa"] is not None:
        print(f"    raw agreement                 {agreement['raw_agreement']:.3f}")
        print(f"    Cohen's kappa                 {agreement['cohens_kappa']:.3f}   "
              f"(target {KAPPA_TARGET})")
    else:
        print(f"    kappa not computable yet: {agreement['kappa_note']}")
    print(f"  settled labels                  {summary['settled']['total']:>6}   "
          + "  ".join(f"{k} {v}" for k, v in summary["settled"]["by_label"].items()))
    cover = summary["coverage"]
    print(f"  real alerts labelled            {cover['real_labelled']:>6} of {cover['real_alerts']}"
          f"   ({cover['real_unlabelled']} still to do)")
    print(f"  look-alike twins labelled       {cover['lookalike_labelled']:>6} of {cover['lookalike_alerts']}")
    if summary["suspect_rationales"]:
        print(f"  SUSPECT rationales              {len(summary['suspect_rationales']):>6}   "
              "(listed in agreement.json - fix these before the split)")
    if summary["disagreements"]:
        print(f"  UNRESOLVED disagreements        {len(summary['disagreements']):>6}")
        for item in summary["disagreements"][:5]:
            print(f"    {item['alert_id']}  " + ", ".join(f"{n}={l}" for n, l in item["labels"].items()))
        print("RESULT: discuss these against the protocol, correct the losing file, and re-run")
        return EXIT_DISAGREEMENT
    print(f"RESULT: {len(settled)} settled labels  ->  {MERGED_PATH.relative_to(PROJECT_ROOT).as_posix()}")
    return EXIT_OK