"""Preflight check for Module 2: is everything enrichment depends on actually here?

Run with:  python -m enrich check
Exit code: 0 = every check passed, 1 = at least one check failed.

This is deliberately cheap. It confirms the inputs exist, parse, and match the
one checksum that matters most (the Sigma rule asset, which is git-ignored and
therefore the input most likely to be missing or wrong on a fresh clone). Deep
verification of the whole chain stays where Module 1 put it, in
`python -m corpus validate` and verify_corpus.py.
"""

from __future__ import annotations

import hashlib
import importlib
import json
import os
import sys
from dataclasses import dataclass
from pathlib import Path

from enrich import paths

MIN_PYTHON = (3, 12)
REQUIRED_PACKAGES = ("pydantic",)


@dataclass
class Result:
    name: str
    ok: bool
    detail: str
    info: bool = False  # informational only: never fails the run


def note(name: str, detail: str) -> Result:
    return Result(name, True, detail, info=True)


# --------------------------------------------------------------------------- #
# Environment
# --------------------------------------------------------------------------- #

def check_python() -> Result:
    v = sys.version_info
    ok = (v.major, v.minor) >= MIN_PYTHON
    need = f"{MIN_PYTHON[0]}.{MIN_PYTHON[1]}"
    return Result("python version", ok, f"{v.major}.{v.minor}.{v.micro} (need >= {need})")


def check_venv() -> Result:
    expected = (paths.PROJECT_ROOT / ".venv").resolve()
    actual = Path(sys.prefix).resolve()
    if sys.prefix == sys.base_prefix:
        return Result("virtual environment", False,
                      "NOT active - run .\\.venv\\Scripts\\Activate.ps1")
    if actual != expected:
        return Result("virtual environment", False,
                      f"wrong venv active: {actual} (expected {expected})")
    return Result("virtual environment", True, str(actual))


def check_drive() -> Result:
    if os.name != "nt":
        return Result("project drive", True, f"not Windows, skipped ({paths.PROJECT_ROOT})")
    drive = paths.PROJECT_ROOT.drive.upper()
    return Result("project drive", drive == "D:", f"{paths.PROJECT_ROOT} (expected D:)")


def check_packages() -> list[Result]:
    results: list[Result] = []
    for name in REQUIRED_PACKAGES:
        try:
            module = importlib.import_module(name)
        except ImportError:
            results.append(Result(f"package {name}", False, "NOT installed"))
            continue
        version = getattr(module, "__version__", "unknown")
        results.append(Result(f"package {name}", True, str(version)))
    return results


def check_module_one() -> Result:
    """Module 2 reuses Module 1's Alert model rather than redefining it."""
    try:
        corpus = importlib.import_module("corpus")
        models = importlib.import_module("corpus.models")
    except ImportError as exc:
        return Result("module 1 importable", False, f"cannot import corpus: {exc}")
    if not hasattr(models, "Alert"):
        return Result("module 1 importable", False, "corpus.models has no Alert class")
    version = getattr(corpus, "__version__", "unknown")
    return Result("module 1 importable", True, f"corpus {version}, Alert model found")


def check_dirs() -> list[Result]:
    results: list[Result] = []
    for rel in paths.REQUIRED_DIRS:
        path = paths.PROJECT_ROOT / rel
        results.append(Result(f"folder {rel}", path.is_dir(),
                              "present" if path.is_dir() else "MISSING"))
    return results


# --------------------------------------------------------------------------- #
# Inputs
# --------------------------------------------------------------------------- #

def check_required_inputs() -> list[Result]:
    results: list[Result] = []
    for label, path in paths.REQUIRED_INPUTS:
        rel = paths.relative(path)
        if path.is_dir():
            count = sum(1 for _ in path.iterdir())
            results.append(Result(f"input {label}", count > 0,
                                  f"{rel} ({count} files)" if count else f"{rel} is EMPTY"))
            continue
        if not path.is_file():
            results.append(Result(f"input {label}", False, f"{rel} MISSING"))
            continue
        size = path.stat().st_size
        results.append(Result(f"input {label}", size > 0,
                              f"{rel} ({size:,} bytes)" if size else f"{rel} is EMPTY"))
    return results


def check_rule_asset_hash() -> Result:
    """The rule asset is git-ignored, so verify it is the pinned one before trusting it."""
    if not paths.MANIFEST_RULES.is_file() or not paths.SIGMA_ZIP.is_file():
        return Result("rule asset checksum", False, "manifest or asset missing (see above)")
    try:
        manifest = json.loads(paths.MANIFEST_RULES.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        return Result("rule asset checksum", False, f"manifest is not valid JSON: {exc}")
    expected = manifest.get("sha256")
    if not expected:
        return Result("rule asset checksum", False, "manifest declares no sha256")

    digest = hashlib.sha256()
    with paths.SIGMA_ZIP.open("rb") as handle:
        for block in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(block)
    actual = digest.hexdigest()
    tag = manifest.get("tag", "unknown release")
    if actual != expected:
        return Result("rule asset checksum", False,
                      f"MISMATCH: expected {expected[:16]}..., got {actual[:16]}... "
                      "- re-run python -m corpus rules")
    return Result("rule asset checksum", True, f"{tag} matches ({actual[:16]}...)")


def check_rule_catalogue() -> Result:
    if not paths.RULES_SELECTED.is_file():
        return Result("rule catalogue", False, "rules-selected.json missing (see above)")
    try:
        catalogue = json.loads(paths.RULES_SELECTED.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        return Result("rule catalogue", False, f"not valid JSON: {exc}")
    rules = catalogue.get("rules", [])
    tag = catalogue.get("release", {}).get("tag", "unknown")
    if not rules:
        return Result("rule catalogue", False, "no rules listed")
    with_hash = sum(1 for r in rules if r.get("sha256"))
    ok = with_hash == len(rules)
    detail = f"{len(rules):,} rules from {tag}, {with_hash:,} carry a sha256"
    return Result("rule catalogue", ok, detail)


def _read_alerts(path: Path) -> tuple[list[dict], str | None]:
    alerts: list[dict] = []
    for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), start=1):
        if not line.strip():
            continue
        try:
            alerts.append(json.loads(line))
        except json.JSONDecodeError as exc:
            return alerts, f"line {number} is not valid JSON: {exc}"
    return alerts, None


def check_alert_files() -> list[Result]:
    results: list[Result] = []
    label_keys = {"label", "labels", "verdict", "ground_truth", "is_malicious"}
    for path in paths.ALERT_FILES:
        rel = paths.relative(path)
        if not path.is_file():
            results.append(Result(f"parse {rel}", False, "MISSING"))
            continue
        alerts, error = _read_alerts(path)
        if error:
            results.append(Result(f"parse {rel}", False, error))
            continue
        missing_id = [i for i, a in enumerate(alerts) if not a.get("alert_id")]
        leaked = sorted({k for a in alerts for k in a if k in label_keys})
        if missing_id:
            results.append(Result(f"parse {rel}", False,
                                  f"{len(missing_id)} record(s) without an alert_id"))
        elif leaked:
            results.append(Result(f"parse {rel}", False,
                                  f"alerts carry label-like key(s): {', '.join(leaked)}"))
        else:
            results.append(Result(f"parse {rel}", True,
                                  f"{len(alerts)} alerts, all with an alert_id, none labelled"))
    return results


def check_alert_ids_unique() -> Result:
    seen: dict[str, str] = {}
    clashes: list[str] = []
    total = 0
    for path in paths.ALERT_FILES:
        if not path.is_file():
            return Result("alert ids unique", False, "an alert file is missing (see above)")
        alerts, error = _read_alerts(path)
        if error:
            return Result("alert ids unique", False, error)
        for alert in alerts:
            total += 1
            alert_id = alert.get("alert_id", "")
            if alert_id in seen:
                clashes.append(alert_id)
            seen[alert_id] = paths.relative(path)
    if clashes:
        return Result("alert ids unique", False,
                      f"{len(clashes)} duplicate id(s), first: {clashes[0]}")
    return Result("alert ids unique", True, f"{total} alerts, {len(seen)} distinct ids")


# --------------------------------------------------------------------------- #
# Notes: true but not pass/fail
# --------------------------------------------------------------------------- #

def notes() -> list[Result]:
    results: list[Result] = []

    for label, path in paths.OPTIONAL_INPUTS:
        rel = paths.relative(path)
        if path.exists():
            results.append(note(f"{label}", f"{rel} present"))
        else:
            results.append(note(f"{label}",
                                f"{rel} not built yet - not needed, enrichment is per alert"))

    present = [paths.relative(p) for p in paths.FORBIDDEN_INPUTS if p.exists()]
    results.append(note("answer key", f"{len(present)} file(s) on disk, off limits to enrich/"))

    outputs = [p for p in (paths.REFERENCE, paths.EVIDENCE) if p.exists()]
    if outputs:
        results.append(note("module 2 outputs",
                            ", ".join(paths.relative(p) for p in outputs)))
    else:
        results.append(note("module 2 outputs", "none yet (created by later steps)"))

    return results


# --------------------------------------------------------------------------- #

def run() -> int:
    results: list[Result] = [
        check_python(),
        check_venv(),
        check_drive(),
        *check_packages(),
        check_module_one(),
        *check_dirs(),
        *check_required_inputs(),
        check_rule_asset_hash(),
        check_rule_catalogue(),
        *check_alert_files(),
        check_alert_ids_unique(),
        *notes(),
    ]

    width = max(len(r.name) for r in results)
    print(f"module 2 (enrich) preflight  (root: {paths.PROJECT_ROOT})")
    for r in results:
        if r.info:
            tag = "[note]"
        elif r.ok:
            tag = "[ OK ]"
        else:
            tag = "[FAIL]"
        print(f"  {tag} {r.name.ljust(width)}  {r.detail}")

    graded = [r for r in results if not r.info]
    failed = [r for r in graded if not r.ok]
    if failed:
        print(f"RESULT: {len(failed)} of {len(graded)} checks failed")
        return 1
    print(f"RESULT: all {len(graded)} checks passed")
    return 0
