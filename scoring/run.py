"""Score one split: every table of scoring spec Section 6, written once, with its provenance.

  python -m scoring score --split dev     a rehearsal (spec D1, D2): may be re-run after a
                                          recorded defect fix (D3)
  python -m scoring score --split test    scored ONCE (D4): refuses if a result exists
  python -m scoring score --split test --d5-rescore
                                          the one permitted re-score, after a label change
                                          logged in docs/label-changelog.md (D5); written to a
                                          new directory, the first result is kept

Output, under data/results/<run_id>/<split>/ :
  results.json    Tables 1-10 as counts and rates (no formatting)
  manifest.json   the SHA-256 of every input, the spec version, the preconditions as found
  report.md, figure1.svg, figure2.svg
                  rendered from results.json alone (scoring/report.py)

Both are deterministic: sorted keys, no timestamps, LF endings - scoring the same inputs twice
gives byte-identical files (spec Section 9.8). The commit that adds them records when.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Callable

from scoring import SPEC_VERSION, behaviour, preconditions, report, study2, tables
from scoring.inputs import Inputs, ScoringError, load
from scoring.paths import SCORED_SPLITS, Paths

EXIT_OK, EXIT_NOT_READY, EXIT_FAILED, EXIT_ALREADY_SCORED = 0, 8, 9, 10


def sha256_of(path: Path) -> str | None:
    return hashlib.sha256(path.read_bytes()).hexdigest() if path.is_file() else None


def write_json(obj, path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    text = json.dumps(obj, indent=2, sort_keys=True, ensure_ascii=True) + "\n"
    with path.open("w", encoding="ascii", newline="\n") as handle:
        handle.write(text)


def build_tables(inputs: Inputs, paths: Paths) -> dict:
    """Every table of Section 6 and, for a Study 2 run only, Table S2-1 (study 2 spec 7)."""
    built = {
        "table1_corpus": tables.table1_corpus(inputs, paths),
        "table2_completeness": tables.table2_completeness(inputs),
        "table3_headline": tables.table3_headline(inputs),
        "table4_lenient": tables.table4_lenient(inputs),
        "table5_baselines": tables.table5_baselines(inputs),
        "table6_transitions": tables.table6_transitions(inputs),
        "table7_pairs": tables.table7_pairs(inputs),
        "table8_slices": tables.table8_slices(inputs),
        "table9_confidence": tables.table9_confidence(inputs),
        "table10_verifier": behaviour.table10_verifier(inputs),
    }
    if inputs.run_dir is not None and study2.is_study_2(paths, inputs.run_dir):
        built["table_s2_1"] = study2.table_s2_1(inputs)
    return built


def input_hashes(paths: Paths, run_dir: Path) -> dict:
    hashed = {
        "data/alerts/labels.jsonl": paths.labels,
        "data/alerts/split.json": paths.split,
        "data/alerts/quarantine.json": paths.quarantine,
        "data/alerts/real.jsonl": paths.real,
        "data/alerts/lookalike.jsonl": paths.lookalike,
        "corpus/score.py": paths.score_py,
        "docs/scoring-spec.md": paths.spec,
        "docs/label-changelog.md": paths.changelog,
        f"data/decisions/{run_dir.name}/decisions.jsonl": run_dir / "decisions.jsonl",
    }
    for path in sorted(run_dir.glob("predictions-*.jsonl")):
        hashed[f"data/decisions/{run_dir.name}/{path.name}"] = path
    return {name: sha256_of(path) for name, path in sorted(hashed.items())}


def output_dir(paths: Paths, run_dir: Path, split: str, d5_rescore: bool) -> Path:
    base = paths.results / run_dir.name
    if split != "test" or not d5_rescore:
        return base / split
    n = 1
    while (base / f"test-d5-{n}").exists():
        n += 1
    return base / f"test-d5-{n}"


def score_split(split: str, paths: Paths, run_id: str | None = None, d5_rescore: bool = False,
                validator: Callable | None = None, echo=print) -> int:
    if split not in SCORED_SPLITS:
        echo(f"[FAIL] E2: split must be one of {SCORED_SPLITS}")
        return EXIT_FAILED
    kwargs = {"validator": validator} if validator else {}
    checks = preconditions.evaluate(paths, run_id, **kwargs)
    blocking = [c for c in checks if c.status in preconditions.BLOCKING]
    if blocking:
        for c in blocking:
            echo(f"  [{c.status}] {c.rule} {c.title}: {c.detail}")
        echo("RESULT: preconditions not met - run `python -m scoring check`; nothing was scored")
        return EXIT_FAILED if any(c.status == preconditions.FAIL for c in blocking) else EXIT_NOT_READY

    run_dir = preconditions.decision_runs(paths)[0] if run_id is None else paths.decisions / run_id

    if split == "test":
        first = paths.results / run_dir.name / "test"
        if d5_rescore and not first.exists():
            echo("[FAIL] D5: there is no first test result to re-score; run without --d5-rescore")
            return EXIT_FAILED
        if d5_rescore and not paths.changelog.is_file():
            echo("[FAIL] D5: a re-score needs a label change logged in docs/label-changelog.md")
            return EXIT_FAILED
        if not d5_rescore and first.exists():
            echo(f"[REFUSED] D4: test is scored once, and {paths.relative(first)} exists.")
            echo("          The only permitted re-score is --d5-rescore after a logged label change.")
            return EXIT_ALREADY_SCORED
    elif d5_rescore:
        echo("[FAIL] D5 applies to test only")
        return EXIT_FAILED

    try:
        inputs = load(paths, split, run_dir)
        if study2.is_study_2(paths, run_dir) and split == "test":
            missing = study2.test_split_incomplete(inputs)
            if missing:
                echo(f"[NOT READY] Study 2 R2: {len(missing)} of {len(inputs.ids)} test alert(s) "
                     f"have no bare or no evidence decision, first {missing[0]}. Test is scored "
                     "once, so it is not scored before the batch reaches every test alert.")
                echo("RESULT: nothing was written")
                return EXIT_NOT_READY
        results = build_tables(inputs, paths)
    except ScoringError as exc:
        echo(f"[FAIL] {exc}")
        echo("RESULT: nothing was written")
        return EXIT_FAILED

    # E3, once more, on the finished output: no quarantined id anywhere in it.
    text = json.dumps(results)
    leaked = sorted(i for i in inputs.quarantined if i in text)
    if leaked:
        echo(f"[FAIL] E3: quarantined alert {leaked[0]} appears in the results; nothing was written")
        return EXIT_FAILED

    out = output_dir(paths, run_dir, split, d5_rescore)
    manifest = {
        "scoring_spec_version": SPEC_VERSION,
        "split": split,
        "run_id": run_dir.name,
        "output": paths.relative(out),
        "d5_rescore": d5_rescore,
        "alerts_scored": len(inputs.ids),
        "preconditions": [{"rule": c.rule, "status": c.status, "detail": c.detail} for c in checks],
        "input_sha256": input_hashes(paths, run_dir),
    }
    write_json(results, out / "results.json")
    write_json(manifest, out / "manifest.json")
    report.render(out)

    headline = results["table3_headline"]["rows"]
    echo(f"scoring {split}   run {run_dir.name}   {len(inputs.ids)} alerts")
    for name, row in headline.items():
        r = row["rates"]
        echo(f"  {name:9s} coverage {r['coverage']['numerator']}/{r['coverage']['denominator']}   "
             f"precision {r['precision']['numerator']}/{r['precision']['denominator']}   "
             f"errors incl. missing {row['errors_including_missing']}")
    if "table_s2_1" in results:
        for key, c in results["table_s2_1"]["comparisons"].items():
            d = c["precision_difference"]
            shown = ("undefined" if d is None else
                     f"{d['point']:+g} [{d['ci95_low']:+g}, {d['ci95_high']:+g}]")
            tag = f"   {c['hypothesis']}: {c['verdict']}" if c["hypothesis"] else ""
            echo(f"  S2-1 {key:22s} precision difference {shown}{tag}")
        if split == "dev":
            echo("  NOTE  Study 2 dev is the 10-alert rehearsal (study 2 spec R1): the other "
                 "dev alerts have no prediction by design, and no dev figure is reported.")
    echo(f"RESULT: written -> {paths.relative(out)}/ "
         "(results.json, manifest.json, report.md, figure1.svg, figure2.svg)")
    return EXIT_OK
