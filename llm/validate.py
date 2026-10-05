"""Read Module 3's recorded runs back as a stranger would, and reproduce every claim they make.

    python -m llm validate                 every run under data/runs
    python -m llm validate --run <run_id>   one run

WHAT THIS IS FOR
----------------
`conformance` asks what the model did. This asks whether the files on disk are what they
say they are. The two are deliberately separate: a conformance report computed from
records nobody re-derived would be a summary of an assumption.

Nothing here calls a model, and nothing here reads a label. Every check re-computes a
value from the record's own fields plus Module 2's pinned output, and compares.

THE AUDIT HOOK
--------------
`llm/paths.py` declares FORBIDDEN_INPUTS and explains why the raw alert files are on that
list even though Module 2 needed them. That docstring is a promise. This module installs
a `sys.addaudithook` that watches every file open for the whole validation and reports any
forbidden path that was touched, which turns the promise into a measurement.

The hook can only see what happens after it is installed, and it is installed before
anything is read. It is not a sandbox - it cannot PREVENT a read - so its value is
evidentiary: a clean run is evidence, and a dirty run names the file and the caller.

Exit codes: 0 every check passed, 1 a check failed, 2 there was nothing to validate.
"""

from __future__ import annotations

import json
import sys
from dataclasses import dataclass, field
from pathlib import Path

from enrich import canon
from llm import cache, parse, paths, prompt
from llm.models import CONFIGURATION_VIEW, Configuration, RunRecord

EXIT_OK = 0
EXIT_FAILED = 1
EXIT_NOTHING = 2


# --------------------------------------------------------------------------- #
# The audit hook
# --------------------------------------------------------------------------- #

@dataclass
class OpenAudit:
    """Every forbidden path opened while this is armed, with the code that opened it."""

    touched: list[tuple[str, str]] = field(default_factory=list)
    armed: bool = False
    _forbidden: tuple[str, ...] = ()

    def arm(self) -> None:
        self._forbidden = tuple(str(p.resolve()) for p in paths.FORBIDDEN_INPUTS)
        self.armed = True
        sys.addaudithook(self._hook)

    def _hook(self, event: str, arguments: tuple) -> None:
        # Only file opens, and only while armed. Keep this cheap: it runs on every open in
        # the process, including every one pydantic and json make.
        if not self.armed or event != "open" or not arguments:
            return
        target = arguments[0]
        if not isinstance(target, (str, bytes, Path)):
            return
        try:
            resolved = str(Path(str(target)).resolve())
        except (OSError, ValueError):
            return
        for forbidden in self._forbidden:
            # A directory on the list forbids everything under it (data/metadata).
            if resolved == forbidden or resolved.startswith(forbidden + "/") \
                    or resolved.startswith(forbidden + "\\"):
                where = self._caller()
                self.touched.append((resolved, where))
                return

    @staticmethod
    def _caller() -> str:
        """The first frame outside this file, so the report names the code at fault."""
        try:
            frame = sys._getframe(1)
        except ValueError:                                  # pragma: no cover
            return "unknown"
        here = Path(__file__).resolve()
        while frame is not None:
            name = Path(frame.f_code.co_filename)
            try:
                same = name.resolve() == here
            except (OSError, ValueError):
                same = False
            if not same:
                return f"{paths.relative(name)}:{frame.f_lineno}"
            frame = frame.f_back
        return "unknown"


# --------------------------------------------------------------------------- #
# Checks over one run
# --------------------------------------------------------------------------- #

@dataclass
class Findings:
    checked: int = 0
    problems: list[str] = field(default_factory=list)

    def check(self, condition: bool, message: str) -> None:
        self.checked += 1
        if not condition:
            self.problems.append(message)


def validate_run(directory: Path, views: dict[str, dict], bundles: dict[str, dict],
                 findings: Findings) -> dict:
    """Re-derive every claim the records in one run directory make about themselves."""
    from llm.run import read_records

    records = read_records(directory / "records.jsonl")
    where = paths.relative(directory)
    findings.check(bool(records), f"{where}: records.jsonl holds no records")

    by_version: set[str] = set()
    superseded: set[str] = set()
    for (alert_id, configuration, run_index), record in sorted(records.items()):
        tag = f"{where} {alert_id} {configuration} run{run_index}"
        by_version.add(record.prompt_version)

        # 1. The cache key re-derives from the record's own fields (section 13).
        findings.check(record.cache_key == record.expected_cache_key,
                       f"{tag}: cache_key {record.cache_key[:12]} does not re-derive from this "
                       f"record's own prompt, model and params (expected "
                       f"{record.expected_cache_key[:12]})")

        # 2. The alert is one Module 2 actually produced.
        findings.check(alert_id in views, f"{tag}: no view exists for this alert")
        findings.check(alert_id in bundles, f"{tag}: no bundle exists for this alert")
        if alert_id not in views or alert_id not in bundles:
            continue

        entry = views[alert_id]
        view_name = CONFIGURATION_VIEW[Configuration(configuration)]

        # 3. The view hash is the one views.jsonl records, not something re-derived loosely.
        findings.check(record.view_name == view_name,
                       f"{tag}: records view_name {record.view_name.value!r}, but "
                       f"{configuration} uses {view_name.value!r} (section 7.1)")
        findings.check(record.view_sha256 == entry["sha256"][view_name.value],
                       f"{tag}: view_sha256 does not match views.jsonl")

        # 4. The bundle hash matches.
        findings.check(record.bundle_hash == bundles[alert_id]["bundle_hash"],
                       f"{tag}: bundle_hash does not match bundles.jsonl")

        # 5. The prompt re-assembles, byte for byte, to the digest recorded - for every version
        #    whose text prompt.py still holds (t4, Study 1, and t5, Study 2: prompt.TEXTS).
        #
        #    Rule P6 keeps only the DIGEST of the pilot texts t1-t3, so `prompt.build` cannot
        #    produce their wording. prompt_sha256 covers the
        #    instructions AND the view together, so a pinned instruction digest is not enough to
        #    recompute it. A record written under a superseded version is therefore unverifiable on
        #    this one point, by design, and saying so is more useful than either skipping it in
        #    silence or reporting it as a failure. Everything else about such a record - its cache
        #    key, view hash, bundle hash, cached bytes and re-parse - is checked exactly as usual.
        #
        #    This is tolerable only because those versions are pilots that no result uses. The two
        #    scored versions keep their texts, which is what lets Study 1 stay verifiable after
        #    Study 2 made t5 current.
        if record.prompt_version in prompt.TEXTS:
            rebuilt = prompt.build(entry["text"][view_name.value], Configuration(configuration),
                                   version=record.prompt_version)
            findings.check(rebuilt.sha256 == record.prompt_sha256,
                           f"{tag}: the prompt does not re-assemble to prompt_sha256 "
                           f"{record.prompt_sha256[:12]} (got {rebuilt.sha256[:12]}). Either the "
                           f"view changed or the instruction text for "
                           f"{record.prompt_version} did.")
            # Section 13.10, rule P2: the prompt carries the view verbatim and adds no alert fact.
            # Counted rather than merely found, because a view appearing twice would mean the
            # harness had quoted the alert somewhere of its own.
            view_text = entry["text"][view_name.value]
            findings.check(rebuilt.text.count(view_text) == 1,
                           f"{tag}: the view appears {rebuilt.text.count(view_text)} time(s) in "
                           f"the prompt; it must appear exactly once (P2)")
        else:
            superseded.add(record.prompt_version)

        # 6. X1: nothing in the record names origin, provenance or a label.
        blob = json.dumps(record.model_dump(mode="json"), sort_keys=True)
        as_keys = set(_all_keys(record.model_dump(mode="json")))
        for name in paths.FORBIDDEN_FIELD_NAMES:
            findings.check(name not in as_keys, f"{tag}: the record carries a {name!r} field (X1)")
        findings.check('"origin"' not in blob and '"provenance"' not in blob,
                       f"{tag}: the record mentions origin or provenance (X1)")

        # 7. The response bytes are in the cache and hash to what the record says.
        if record.response_sha256 is None:
            findings.check(record.called is False or record.failure is not None,
                           f"{tag}: no response hash, but the record is not a failure (X3)")
            continue
        held = cache.get(record.cache_key)
        findings.check(held is not None,
                       f"{tag}: cache entry {record.cache_key[:12]} is missing, so this result "
                       f"cannot be replayed (rule D7)")
        if held is None:
            continue
        findings.check(held.response_sha256 == record.response_sha256,
                       f"{tag}: the cached bytes hash to {held.response_sha256[:12]}, the record "
                       f"says {record.response_sha256[:12]}")
        findings.check(held.derived_key == record.cache_key,
                       f"{tag}: the cache entry's own inputs derive a different key than the one "
                       f"it is filed under")

        # 8. Re-parsing the cached bytes reproduces the recorded outcome. This is the one that
        #    would catch a verdict edited by hand after the fact.
        outcome = parse.parse_for_bundle(held.response, bundles[alert_id],
                                         configuration=Configuration(configuration),
                                         prompt_version=record.prompt_version)
        findings.check(outcome.ok == record.parse_ok,
                       f"{tag}: re-parsing the cached response "
                       f"{'succeeds' if outcome.ok else 'fails'}, but the record says "
                       f"parse_ok={record.parse_ok}")
        if outcome.ok and record.verdict is not None:
            findings.check(canon.digest(outcome.verdict.model_dump(mode="json"))
                           == canon.digest(record.verdict.model_dump(mode="json")),
                           f"{tag}: re-parsing the cached response gives a different verdict than "
                           f"the one recorded")
        if not outcome.ok and record.failure is not None:
            findings.check(outcome.failure.kind == record.failure.kind,
                           f"{tag}: re-parsing gives failure {outcome.failure.kind.value!r}, the "
                           f"record says {record.failure.kind.value!r}")

    # Section 13.7. The three configurations that share the `evidence` view must share one cache
    # key per alert - that is the whole reason the ablation costs 316 calls and not 632, and it
    # holds only because the key is blind to the configuration (rule D3). Vacuous while only one
    # of the three has been run, and the property that matters at the full batch.
    from llm.prompt import CITATIONS_REQUIRED
    sharing: dict[str, set[str]] = {}
    for (alert_id, configuration, run_index), record in records.items():
        if run_index == 0 and Configuration(configuration) in CITATIONS_REQUIRED:
            sharing.setdefault(alert_id, set()).add(record.cache_key)
    for alert_id, keys in sorted(sharing.items()):
        findings.check(len(keys) == 1,
                       f"{where} {alert_id}: the configurations sharing the evidence view have "
                       f"{len(keys)} different cache keys, so the ablation is paying for the same "
                       f"call more than once and rule D3 is broken")

    # Section 13.8, rule F2. Every attempt ends as exactly one of a verdict or a failure, so the
    # two must add up to the records attempted - per configuration, because an ablation that lost
    # an alert from one arm and not another would still balance in total.
    per_configuration: dict[str, list[int]] = {}
    for (alert_id, configuration, run_index), record in records.items():
        tally = per_configuration.setdefault(configuration, [0, 0, 0])
        tally[0] += 1
        tally[1] += 1 if record.verdict is not None else 0
        tally[2] += 1 if record.failure is not None else 0
    for configuration, (attempted, verdicts, failures) in sorted(per_configuration.items()):
        findings.check(verdicts + failures == attempted,
                       f"{where} {configuration}: {verdicts} verdict(s) plus {failures} failure(s) "
                       f"is not {attempted} attempt(s) (F2)")

    # One run directory holds one prompt version, or its records are not comparable.
    findings.check(len(by_version) <= 1,
                   f"{where}: records from more than one prompt version share a run directory: "
                   f"{sorted(by_version)}")

    return {"records": len(records), "prompt_versions": sorted(by_version),
            "superseded": sorted(superseded)}


def _all_keys(value, out=None):
    out = [] if out is None else out
    if isinstance(value, dict):
        for key, inner in value.items():
            out.append(key)
            _all_keys(inner, out)
    elif isinstance(value, list):
        for inner in value:
            _all_keys(inner, out)
    return out


# --------------------------------------------------------------------------- #
# CLI
# --------------------------------------------------------------------------- #

def run_directories(run_id: str | None = None) -> list[Path]:
    if run_id:
        return [paths.RUNS / run_id]
    return sorted(path.parent for path in paths.RUNS.glob("*/records.jsonl"))


def run(run_id: str | None = None, echo=print) -> int:
    audit = OpenAudit()
    audit.arm()                      # before anything at all is read

    directories = [d for d in run_directories(run_id) if (d / "records.jsonl").is_file()]
    if not directories:
        echo("FAIL  no run records found under data/runs; run python -m llm triage first")
        return EXIT_NOTHING

    from llm.run import load_inputs
    try:
        inputs = load_inputs()
    except (FileNotFoundError, ValueError) as exc:
        echo(f"FAIL  {exc}")
        return EXIT_FAILED

    echo("llm validate")
    echo(f"  audit hook     armed over {len(paths.FORBIDDEN_INPUTS)} forbidden path(s)")

    findings = Findings()
    for directory in directories:
        summary = validate_run(directory, inputs.views, inputs.bundles, findings)
        note = ""
        if summary["superseded"]:
            note = (f"  [prompt {','.join(summary['superseded'])} is superseded: its instruction "
                    f"text is no longer in the tree, so prompt_sha256 is not recomputable - "
                    f"pilot only]")
        echo(f"  {directory.name:<34} {summary['records']:>3} record(s), prompt "
             f"{','.join(summary['prompt_versions']) or '-'}{note}")

    echo(f"  re-derived     {findings.checked} check(s) over "
         f"{len(directories)} run director(ies)")

    if audit.touched:
        for path, caller in audit.touched:
            findings.problems.append(
                f"a forbidden input was opened: {paths.relative(Path(path))} by {caller}")
        echo(f"  [!] audit      {len(audit.touched)} forbidden open(s) DETECTED")
    else:
        echo("  audit          no forbidden input was opened")

    if findings.problems:
        echo("")
        for problem in findings.problems[:40]:
            echo(f"  FAIL  {problem}")
        if len(findings.problems) > 40:
            echo(f"  ... and {len(findings.problems) - 40} more")
        echo("")
        echo(f"RESULT: {len(findings.problems)} of {findings.checked} check(s) failed")
        return EXIT_FAILED

    echo("")
    echo(f"RESULT: every recorded run re-derives from its own fields and Module 2's pinned "
         f"output; {findings.checked} checks passed")
    return EXIT_OK
