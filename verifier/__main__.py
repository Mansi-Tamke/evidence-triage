"""Command-line entry point:  python -m verifier <command>

Module 4 has one CLI, the same shape as Modules 1-3. Commands are added by the steps that
need them.
"""

from __future__ import annotations

import argparse
import sys


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="python -m verifier",
        description="Module 4: grounding verifier and abstention policy.",
    )
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("check", help="preflight: confirm every input is present, pinned and allowed")

    p_dev = sub.add_parser("dev", help="development tooling on the quarantine only (rules T1, T2)")
    p_dev.add_argument("action", choices=("sheets", "import", "run", "compare"),
                       help="sheets: write the blank judging sheets; "
                            "import: read one author's filled sheet; "
                            "run: the verifier on the quarantine, once the T2 lock passes; "
                            "compare: measure it against the reference (rule T3)")
    p_dev.add_argument("--author", default=None, help="mansi or pratiksha (for import)")
    p_dev.add_argument("--force", action="store_true",
                       help="overwrite judging sheets even if they already contain judgements")

    p_run = sub.add_parser("run", help="the production pass over the whole corpus; refuses until "
                                       "the tables are frozen (rule T5) and the batch is complete")
    p_run.add_argument("--study", choices=("1", "2"), default="1",
                       help="1: prompt t4 (default); 2: prompt t5, docs/study2-spec.md")
    sub.add_parser("validate", help="the gate: re-derive every decision record and audit that "
                                    "no forbidden input was opened (spec section 10)")

    args = parser.parse_args(argv)

    if args.command == "check":
        from verifier import check
        return check.run()
    if args.command == "dev":
        from verifier import dev
        return dev.run(args.action, author=args.author, force=args.force)

    if args.command == "run":
        from verifier import production
        return production.main(study=args.study)
    if args.command == "validate":
        from verifier import validate
        return validate.run()

    parser.error(f"unknown command {args.command!r}")
    return 2


if __name__ == "__main__":
    sys.exit(main())
