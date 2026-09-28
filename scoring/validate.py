"""python -m scoring validate - re-derive every result directory as a stranger would.

`python -m scoring score` is a producer and trusts itself. This is the gate (scoring spec
Section 9). It writes nothing. For every data/results/<run_id>/<split>/ it checks:

  1  every input hash in manifest.json matches the file on disk now
  2  every Table 3-5 row re-derives from corpus/score.py's own score() run on a prediction
     FILE - Module 4's for Tables 3-4, a freshly written baseline file for Table 5 - which is a
     different path through the scorer than the one `score` took
  3  every benign-decision precision (M2) equals TN / (TN + FN) of its own confusion counts
  4  no quarantined alert is in the split, and no quarantined id appears in the output (E3)
  5  Table 2: verdicts + failures = the split's alerts, for every configuration (F2)
  6  Table 6: every transition matrix sums to the split's alerts
  7  Table 10 re-derives from decisions.jsonl restricted to the split
  8  results.json, report.md and both figures are byte-identical when rebuilt

Exit codes: 0 all passed, 1 a check failed, 11 nothing to validate.
"""

from __future__ import annotations

import json
import tempfile
from pathlib import Path
from unittest import mock

from scoring import behaviour, report, run
from scoring.inputs import ScoringError, load, load_jsonl
from scoring.paths import DEFAULT, SCORED_SPLITS, Paths

EXIT_OK, EXIT_FAILED, EXIT_NOTHING = 0, 1, 11

# score.py's own names for the quantities a row carries
SAME_NAME = ("coverage", "abstention_rate", "precision", "recall_covered", "recall_overall",
             "false_positive_rate", "selective_risk")


def result_dirs(paths: Paths) -> list[Path]:
    if not paths.results.is_dir():
        return []
    return sorted(d for d in paths.results.glob("*/*")
                  if d.is_dir() and (d / "results.json").is_file())


def split_of(result_dir: Path) -> str:
    name = result_dir.name
    return "test" if name.startswith("test-d5-") else name


def _compare_row(label: str, row: dict, report_: dict, problems: list[str]) -> None:
    overall = report_["overall"]
    for name in SAME_NAME:
        if row["rates"][name]["value"] != overall[name]:
            problems.append(f"{label} {name}: results {row['rates'][name]['value']}, "
                            f"score() {overall[name]}")
    for name in ("covered", "abstained", "missing_predictions", "errors_including_missing"):
        if row[name] != overall[name]:
            problems.append(f"{label} {name}: results {row[name]}, score() {overall[name]}")
    if row["confusion_on_covered"] != overall["confusion_on_covered"]:
        problems.append(f"{label} confusion counts differ from score()")
    for name in ("precision", "recall_covered"):
        mine, theirs = row["ci95"][name], report_["confidence_intervals"][name]
        theirs = None if theirs is None else {"low": theirs["ci95_low"], "high": theirs["ci95_high"]}
        if mine != theirs:
            problems.append(f"{label} {name} interval: results {mine}, score() {theirs}")


def check_scorer(paths: Paths, result_dir: Path, results: dict, split: str,
                 run_dir: Path) -> list[str]:
    """Check 2: through corpus.score.score(), on files, with the scorer's paths pointed here."""
    from corpus import baselines
    from corpus import score as corpus_score

    problems: list[str] = []
    with mock.patch.object(corpus_score, "REAL_PATH", paths.real), \
         mock.patch.object(corpus_score, "LOOKALIKE_PATH", paths.lookalike), \
         mock.patch.object(corpus_score, "LABELS_PATH", paths.labels):
        for table in ("table3_headline", "table4_lenient"):
            for name, row in results[table]["rows"].items():
                path = run_dir / f"predictions-{name}.jsonl"
                if not path.is_file():                 # every record failed: score an empty file
                    with tempfile.TemporaryDirectory() as tmp:
                        path = Path(tmp) / "empty.jsonl"
                        path.write_text("", encoding="utf-8")
                        _compare_row(name, row, corpus_score.score(path, split), problems)
                    continue
                _compare_row(name, row, corpus_score.score(path, split), problems)
        alerts = [a for a in corpus_score.load_jsonl(paths.real) + corpus_score.load_jsonl(paths.lookalike)]
        labels = {r["alert_id"]: r for r in corpus_score.load_jsonl(paths.labels)}
        in_split = [a for a in alerts if labels.get(a["alert_id"], {}).get("split") == split]
        with tempfile.TemporaryDirectory() as tmp:
            for name, row in results["table5_baselines"]["rows"].items():
                path = Path(tmp) / f"{name}.jsonl"
                path.write_text("".join(json.dumps(p) + "\n" for p in baselines.predict(name, in_split)),
                                encoding="utf-8")
                _compare_row(name, row, corpus_score.score(path, split), problems)
    return problems


def check_m2(results: dict) -> list[str]:
    problems = []
    for table in ("table3_headline", "table4_lenient", "table5_baselines"):
        for name, row in results[table]["rows"].items():
            c = row["confusion_on_covered"]
            denominator = c["tn"] + c["fn"]
            expected = round(c["tn"] / denominator, 4) if denominator else None
            got = row["rates"]["benign_precision"]
            if (got["value"], got["numerator"], got["denominator"]) != (expected, c["tn"], denominator):
                problems.append(f"{name}: benign-decision precision {got} != TN/(TN+FN) of {c}")
    return problems


def check_quarantine(paths: Paths, result_dir: Path, split: str) -> list[str]:
    quarantined = set(json.loads(paths.quarantine.read_text(encoding="utf-8")).get("alert_ids", []))
    in_split = {r["alert_id"] for r in load_jsonl(paths.labels) if r.get("split") == split}
    problems = [f"{i} is quarantined and in {split}" for i in sorted(quarantined & in_split)]
    for name in ("results.json", "report.md", "manifest.json"):
        text = (result_dir / name).read_text(encoding="utf-8") if (result_dir / name).is_file() else ""
        problems += [f"{i} appears in {name}" for i in sorted(quarantined) if i in text]
    return problems


def validate_dir(paths: Paths, result_dir: Path) -> list[tuple[str, list[str]]]:
    split = split_of(result_dir)
    run_dir = paths.decisions / result_dir.parent.name
    manifest = json.loads((result_dir / "manifest.json").read_text(encoding="utf-8"))
    results = json.loads((result_dir / "results.json").read_text(encoding="utf-8"))
    findings: list[tuple[str, list[str]]] = []

    now = run.input_hashes(paths, run_dir)
    recorded = manifest.get("input_sha256", {})
    findings.append(("1 input hashes unchanged",
                     [f"{name} changed since scoring" for name in sorted(set(now) | set(recorded))
                      if now.get(name) != recorded.get(name)]))
    if findings[-1][1]:
        # the inputs moved: nothing below would be re-deriving THIS result
        return findings + [("2-8 skipped", ["inputs changed; re-derivation would not be meaningful"])]

    findings.append(("2 Tables 3-5 re-derive via score()",
                     check_scorer(paths, result_dir, results, split, run_dir)))
    findings.append(("3 M2 = TN / (TN + FN)", check_m2(results)))
    findings.append(("4 quarantine absent (E3)", check_quarantine(paths, result_dir, split)))

    alerts = results["table1_corpus"]["alerts"]
    findings.append(("5 Table 2 sums (F2)",
                     [f"{n}: {r['verdicts']} + {r['failures']} != {alerts}"
                      for n, r in results["table2_completeness"]["configurations"].items()
                      if r["verdicts"] + r["failures"] != alerts]))
    findings.append(("6 Table 6 sums",
                     [f"{n}: sums to {s['alerts']}, split has {alerts}"
                      for n, s in results["table6_transitions"]["steps"].items()
                      if s["alerts"] != alerts
                      or sum(sum(r.values()) for r in s["matrix"].values()) != alerts]))

    try:
        inputs = load(paths, split, run_dir)
        rebuilt_t10 = behaviour.table10_verifier(inputs)
        rebuilt = run.build_tables(inputs, paths)
    except ScoringError as exc:
        return findings + [("7-8 rebuild", [str(exc)])]
    findings.append(("7 Table 10 re-derives",
                     [] if rebuilt_t10 == results["table10_verifier"] else ["Table 10 differs"]))

    problems = []
    fresh = json.dumps(rebuilt, indent=2, sort_keys=True, ensure_ascii=True) + "\n"
    if fresh.encode("ascii") != (result_dir / "results.json").read_bytes():
        problems.append("results.json differs when rebuilt")
    for name, text in (("report.md", report.render_markdown(results, manifest)),
                       ("figure1.svg", report.figure1_svg(results)),
                       ("figure2.svg", report.figure2_svg(results))):
        path = result_dir / name
        if not path.is_file() or path.read_bytes() != text.encode("utf-8"):
            problems.append(f"{name} differs when re-rendered")
    findings.append(("8 byte-identical rebuild", problems))
    return findings


def main(paths: Paths = DEFAULT, echo=print) -> int:
    dirs = result_dirs(paths)
    if not dirs:
        echo("nothing to validate: no data/results/<run_id>/<split>/results.json")
        return EXIT_NOTHING
    failed = 0
    for result_dir in dirs:
        echo(f"validating {paths.relative(result_dir)}")
        for name, problems in validate_dir(paths, result_dir):
            ok = not problems
            failed += not ok
            detail = "" if ok else "; ".join(problems[:3]) + (f" (+{len(problems) - 3} more)"
                                                               if len(problems) > 3 else "")
            echo(f"  [{' OK ' if ok else 'FAIL'}] {name:38s} {detail}")
    echo("RESULT: all checks passed" if not failed else f"RESULT: {failed} check(s) failed")
    return EXIT_OK if not failed else EXIT_FAILED
