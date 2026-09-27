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

    p_triage = sub.add_parser("triage", help="run the triage stage over a selection of alerts")
    p_triage.add_argument("--backend", default="replay", help="replay (default) or ollama")
    p_triage.add_argument("--model", default="", help="model tag, e.g. qwen3:8b")
    p_triage.add_argument("--model-digest", default="",
                          help="pin the weight digest instead of asking the runtime")
    p_triage.add_argument("--alerts", default="quarantine",
                          help="quarantine (default), all, or a comma-separated list of ids")
    p_triage.add_argument("--configs", default="all",
                          help="all (default), or a comma-separated list of configuration names")
    p_triage.add_argument("--runs", type=int, default=1, help="how many runs per alert")
    p_triage.add_argument("--dry-run", action="store_true",
                          help="build and measure every prompt; call nothing, write nothing")
    p_triage.add_argument("--host", default=None, help="override the runtime address")
    p_triage.add_argument("--retry-failed", action="store_true",
                          help="re-attempt records that failed as timeout or backend_error. "
                               "A model's own output (not_json, schema_invalid, "
                               "claim_without_citation and the rest) is never retried.")

    p_validate = sub.add_parser("validate",
                                help="re-derive every recorded run from its own fields, and audit "
                                     "that no forbidden input was opened")
    p_validate.add_argument("--run", default=None, help="one run id; default every run found")

    p_conf = sub.add_parser("conformance",
                            help="what a run can be measured on without ground truth")
    p_conf.add_argument("--run", default=None, help="one run id; default every run found")

    p_backend = sub.add_parser("backend",
                               help="probe the local model runtime; generates nothing")
    p_backend.add_argument("--model", default=None, help="resolve this tag to a weight digest")
    p_backend.add_argument("--host", default=None, help="override the runtime address")
    p_backend.add_argument("--benchmark", action="store_true",
                           help="time one generation over synthetic filler; no corpus data")
    p_backend.add_argument("--chars", type=int, default=13_561,
                           help="synthetic prompt size; the default is this corpus's largest")

    p_cache = sub.add_parser("cache", help="summarise the response cache, or verify every entry")
    p_cache.add_argument("--verify", action="store_true",
                         help="re-hash every stored response and re-derive every key")

    args = parser.parse_args(argv)

    # Imports happen per command, so `check` still works before later steps exist.
    if args.command == "check":
        from llm import check
        return check.run()
    if args.command == "triage":
        from llm import run as run_module
        return run_module.run(backend_name=args.backend, model=args.model,
                             model_digest=args.model_digest, alerts=args.alerts,
                             configs=args.configs, runs=args.runs, dry=args.dry_run,
                             host=args.host, retry_failed=args.retry_failed)
    if args.command == "validate":
        from llm import validate as validate_module
        return validate_module.run(args.run)
    if args.command == "conformance":
        from llm import conformance
        return conformance.run(args.run)
    if args.command == "backend":
        from llm.backends import ollama
        return ollama.run(args.model, args.host or ollama.DEFAULT_HOST,
                          bench=args.benchmark, chars=args.chars)
    if args.command == "cache":
        from llm import cache
        return cache.run(check=args.verify)
    parser.error(f"unknown command: {args.command}")
    return 2


if __name__ == "__main__":
    sys.exit(main())
