"""Module 5 command line.

  python -m scoring check [--run RUN_ID]
      report every precondition of scoring spec Section 3
  python -m scoring score --split dev|test [--run RUN_ID] [--d5-rescore]
      score one split and write data/results/<run_id>/<split>/ (see scoring/run.py)
  python -m scoring report --split dev|test [--run RUN_ID]
      re-render report.md and the figures from an existing results.json (changes no number)
  python -m scoring validate
      re-derive every result directory as a stranger would (scoring spec Section 9)

Exit codes: 0 ok, 8 not ready (something PENDING), 9 a precondition or rule FAILED,
            10 test already scored (rule D4). `validate`: 0 passed, 1 failed, 11 nothing to do.
"""

from __future__ import annotations

import argparse

from scoring import SPEC_VERSION, preconditions, report
from scoring.paths import DEFAULT, SCORED_SPLITS
from scoring.run import EXIT_ALREADY_SCORED, EXIT_FAILED, EXIT_NOT_READY, EXIT_OK, score_split

__all__ = ["EXIT_OK", "EXIT_NOT_READY", "EXIT_FAILED", "EXIT_ALREADY_SCORED", "check", "main"]


def check(run_id: str | None, echo=print, paths=DEFAULT, validator=None) -> int:
    kwargs = {"validator": validator} if validator else {}
    checks = preconditions.evaluate(paths, run_id, **kwargs)
    echo(f"scoring check   docs/scoring-spec.md {SPEC_VERSION}")
    for c in checks:
        echo(f"  [{c.status:<8}] {c.rule}  {c.title:<36} {c.detail}")
    failed = [c for c in checks if c.status == preconditions.FAIL]
    pending = [c for c in checks if c.status == preconditions.PENDING]
    if failed:
        echo(f"RESULT: {len(failed)} precondition(s) FAILED - fix before anything is scored")
        return EXIT_FAILED
    if pending:
        echo(f"RESULT: not ready - {len(pending)} precondition(s) pending: "
             + ", ".join(c.rule for c in pending))
        return EXIT_NOT_READY
    echo("RESULT: ready to score")
    return EXIT_OK


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m scoring")
    sub = parser.add_subparsers(dest="command", required=True)
    p_check = sub.add_parser("check", help="report every precondition of scoring spec Section 3")
    p_check.add_argument("--run", default=None, help="the data/decisions/<run_id> to use")
    p_score = sub.add_parser("score", help="score one split (test: once only, rule D4)")
    p_score.add_argument("--split", required=True, choices=SCORED_SPLITS)
    p_score.add_argument("--run", default=None, help="the data/decisions/<run_id> to use")
    p_score.add_argument("--d5-rescore", action="store_true",
                         help="re-score test after a label change logged in docs/label-changelog.md")
    p_report = sub.add_parser("report", help="re-render report.md and figures from results.json")
    p_report.add_argument("--split", required=True, choices=SCORED_SPLITS)
    p_report.add_argument("--run", default=None, help="the data/decisions/<run_id> to use")
    sub.add_parser("validate", help="re-derive every result directory (scoring spec Section 9)")
    args = parser.parse_args(argv)
    if args.command == "check":
        return check(args.run)
    if args.command == "score":
        return score_split(args.split, DEFAULT, args.run, args.d5_rescore)
    if args.command == "report":
        return rerender(args.split, args.run)
    if args.command == "validate":
        from scoring import validate
        return validate.main()
    return EXIT_FAILED


def rerender(split: str, run_id: str | None, paths=DEFAULT, echo=print) -> int:
    runs = [p.name for p in preconditions.decision_runs(paths)] if run_id is None else [run_id]
    if len(runs) != 1:
        echo(f"[FAIL] name one run with --run (found {len(runs)})")
        return EXIT_FAILED
    out = paths.results / runs[0] / split
    if not (out / "results.json").is_file():
        echo(f"[FAIL] {paths.relative(out)}/results.json not found - score the split first")
        return EXIT_FAILED
    for path in report.render(out):
        echo(f"  wrote {paths.relative(path)}  ({path.stat().st_size} bytes)")
    echo("RESULT: rendered from results.json; no number was recomputed")
    return EXIT_OK


if __name__ == "__main__":
    raise SystemExit(main())
