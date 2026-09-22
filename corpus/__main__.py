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

    sub.add_parser("merge", help="merge labellers into one ground truth and score agreement")

    sub.add_parser("lookalike", help="build look-alike twins from labelled alerts")

    p_baselines = sub.add_parser("baselines",
                                help="run the trivial baselines and calibrate the scorer")
    p_baselines.add_argument("--split", choices=("dev", "test", "all"), default="test")

    p_score = sub.add_parser("score", help="score a prediction file against the ground truth")
    p_score.add_argument("--predictions", required=True, help="path to a JSON Lines prediction file")
    p_score.add_argument("--split", choices=("dev", "test"), default=None,
                         help="score only this side of the split (default: everything labelled)")

    sub.add_parser("validate", help="re-check every promise the corpus makes")

    p_split = sub.add_parser("split", help="build or verify the frozen dev/test split")
    p_split.add_argument("--refreeze", action="store_true",
                         help="deliberately replace a frozen split; disclose this in the datasheet")

    p_quarantine = sub.add_parser(
        "quarantine",
        help="build or verify the frozen prompt-development quarantine set")
    p_quarantine.add_argument("--refreeze", action="store_true",
                              help="deliberately replace a frozen quarantine set; "
                                   "disclose this in the datasheet")

    p_review = sub.add_parser("review", help="interactive label review, one alert at a time")
    p_review.add_argument("--labeller", required=True,
                          help="your name; each labeller writes their own file")
    p_review.add_argument("--only", choices=("all", "proposed", "needs-review"), default="all")
    p_review.add_argument("--limit", type=int, default=None, help="review at most this many now")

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
    if args.command == "merge":
        from corpus import merge
        return merge.run()
    if args.command == "lookalike":
        from corpus import lookalike
        return lookalike.run()
    if args.command == "baselines":
        from corpus import baselines
        return baselines.run(None if args.split == "all" else args.split)
    if args.command == "score":
        from corpus import score
        return score.run(args.predictions, args.split)
    if args.command == "validate":
        from corpus import validate
        return validate.run()
    if args.command == "split":
        from corpus import split
        return split.run(refreeze=args.refreeze)
    if args.command == "quarantine":
        from corpus import quarantine
        return quarantine.run(refreeze=args.refreeze)
    if args.command == "review":
        from corpus import review
        return review.run(args.labeller, args.only, args.limit)
    parser.error(f"unknown command: {args.command}")
    return 2


if __name__ == "__main__":
    sys.exit(main())