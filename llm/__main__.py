"""Command-line entry point:  python -m llm <command>

Module 3 has one CLI, the same shape as Modules 1 and 2. Commands are added by the
steps that need them.
"""

from __future__ import annotations

import argparse
import sys


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="python -m llm",
        description="Module 3: LLM triage with citation-bearing structured output.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    sub.add_parser("check", help="preflight: confirm the pinned evidence is trustworthy")

    p_backend = sub.add_parser("backend",
                               help="probe the local model runtime; generates nothing")
    p_backend.add_argument("--model", default=None, help="resolve this tag to a weight digest")
    p_backend.add_argument("--host", default=None, help="override the runtime address")

    p_cache = sub.add_parser("cache", help="summarise the response cache, or verify every entry")
    p_cache.add_argument("--verify", action="store_true",
                         help="re-hash every stored response and re-derive every key")

    args = parser.parse_args(argv)

    # Imports happen per command, so `check` still works before later steps exist.
    if args.command == "check":
        from llm import check
        return check.run()
    if args.command == "backend":
        from llm.backends import ollama
        return ollama.run(args.model, args.host or ollama.DEFAULT_HOST)
    if args.command == "cache":
        from llm import cache
        return cache.run(check=args.verify)
    parser.error(f"unknown command: {args.command}")
    return 2


if __name__ == "__main__":
    sys.exit(main())
