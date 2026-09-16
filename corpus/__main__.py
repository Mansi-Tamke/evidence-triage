"""Command-line entry point:  python -m corpus <command>"""

from __future__ import annotations

import argparse
import sys

from corpus import check


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="python -m corpus",
        description="Module 1: alert corpus, ground truth and scorer.",
    )
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("check", help="preflight: confirm the environment is ready")

    args = parser.parse_args(argv)
    if args.command == "check":
        return check.run()
    parser.error(f"unknown command: {args.command}")
    return 2


if __name__ == "__main__":
    sys.exit(main())