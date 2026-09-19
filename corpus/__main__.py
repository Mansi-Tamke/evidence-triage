"""Command-line entry point:  python -m corpus <command>"""

from __future__ import annotations

import argparse
import sys


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="python -m corpus",
        description="Module 1: alert corpus, ground truth and scorer.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    sub.add_parser("check", help="preflight: confirm the environment is ready")

    p_fetch = sub.add_parser("fetch", help="download pinned source datasets and verify checksums")
    p_fetch.add_argument("--offline", action="store_true",
                         help="verify files already on disk against the manifest; no network access")

    p_rules = sub.add_parser("rules", help="download pinned Sigma rules, verify, apply selection policy")
    p_rules.add_argument("--offline", action="store_true",
                         help="use the rule asset already on disk; no network access")

    sub.add_parser("detect", help="run the selected Sigma rules over the downloaded events")

    sub.add_parser("normalise", help="turn raw detections into normalised, deduplicated alerts")

    sub.add_parser("propose", help="propose ground-truth labels under protocol rule R1")

    args = parser.parse_args(argv)

    # Imports happen per command, so `check` still works before the Sigma packages are installed.
    if args.command == "check":
        from corpus import check
        return check.run()
    if args.command == "fetch":
        from corpus import fetch
        return fetch.run(offline=args.offline)
    if args.command == "rules":
        from corpus import rules
        return rules.run(offline=args.offline)
    if args.command == "detect":
        from corpus import detect
        return detect.run()
    if args.command == "normalise":
        from corpus import normalise
        return normalise.run()
    if args.command == "propose":
        from corpus import labelling
        return labelling.run()
    parser.error(f"unknown command: {args.command}")
    return 2


if __name__ == "__main__":
    sys.exit(main())