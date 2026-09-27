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

    args = parser.parse_args(argv)

    if args.command == "check":
        from verifier import check
        return check.run()

    parser.error(f"unknown command {args.command!r}")
    return 2


if __name__ == "__main__":
    sys.exit(main())
