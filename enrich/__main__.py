"""Command-line entry point:  python -m enrich <command>

Module 2 has one CLI, the same shape as Module 1's. Commands are added by the
steps that need them; every one of them is deterministic and uses no language
model.
"""

from __future__ import annotations

import argparse
import sys


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="python -m enrich",
        description="Module 2: deterministic enrichment of alerts into numbered evidence bundles.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    sub.add_parser("check", help="preflight: confirm every input enrichment needs is present")

    p_refs = sub.add_parser("refs", help="build the pinned reference data, or verify it")
    p_refs.add_argument("--verify", action="store_true",
                        help="re-hash every reference file and its sources; build nothing")
    p_refs.add_argument("--only", action="append", metavar="NAMESPACE",
                        help="build just this namespace; may be repeated")

    p_build = sub.add_parser("build", help="run every enricher over the corpus and write "
                                          "data/evidence/bundles.jsonl")
    p_build.add_argument("--limit", type=int, metavar="N",
                         help="build only the first N alerts by id and write nothing; "
                              "for inspecting the output without replacing the corpus")
    p_build.add_argument("--allow-degraded", action="store_true",
                         help="report enricher problems and continue instead of failing; "
                              "for diagnosis, never for a build Modules 3-5 will use")
    p_build.add_argument("--verify-determinism", action="store_true",
                         help="run every enricher twice per alert and compare; slower")

    p_show = sub.add_parser("show", help="print one alert's view exactly as a model will read it")
    p_show.add_argument("alert_id", help="the alert to show, e.g. A-5a3930fedb9f")
    p_show.add_argument("--bare", action="store_true",
                        help="the ablation's control view: the alert facts with no evidence")

    p_leak = sub.add_parser("leakage", help="prove enrichment cannot see the answer: "
                                            "source, runtime, bundle and separability checks")
    p_leak.add_argument("--skip-runtime", action="store_true",
                        help="skip the audit-hook build; source and bundle checks only")

    p_val = sub.add_parser("validate", help="the gate: re-check every claim these bundles make")
    p_val.add_argument("--quick", action="store_true",
                       help="skip the fresh-process rebuild and the runtime file audit")

    sub.add_parser("health", help="how much evidence each alert actually got, and where it is thin")

    args = parser.parse_args(argv)

    # Imported per command, so `check` still runs when a later step's dependency is missing.
    if args.command == "check":
        from enrich import check
        return check.run()
    if args.command == "refs":
        from enrich import refs
        return refs.run(verify_only=args.verify, only=args.only)
    if args.command == "build":
        from enrich import assemble
        return assemble.run(limit=args.limit,
                            allow_degraded=args.allow_degraded,
                            verify_determinism=args.verify_determinism)

    if args.command == "show":
        from enrich import views
        return views.run(args.alert_id, "bare" if args.bare else "evidence")

    if args.command == "leakage":
        from enrich import leakage
        return leakage.run(skip_runtime=args.skip_runtime)

    if args.command == "validate":
        from enrich import validate
        return validate.run(quick=args.quick)

    if args.command == "health":
        from enrich import health
        return health.run()

    parser.error(f"unknown command: {args.command}")
    return 2


if __name__ == "__main__":
    sys.exit(main())
