"""Preflight for Module 4: is everything the verifier will read present, pinned and allowed?

Run with:  python -m verifier check
Exit code: 0 = every check passed, 1 = at least one check failed.

Reuses Module 3's environment checks rather than restating them, and adds what Module 4
needs on top: the bundles match their manifest, the reference files match theirs (the
verifier re-evaluates assertions against both, rule V1), at least one run under the frozen
prompt exists, the forbidden list really is a superset of Module 3's (rule G2), and no
module under verifier/ names a forbidden input in code.

Nothing here calls a model, and nothing here reads a label.
"""

from __future__ import annotations

import json

from llm import check as llm_check
from llm import paths as llm_paths
from llm.check import Result, note, sha256_file

from verifier import paths


# --------------------------------------------------------------------------- #
# Inputs
# --------------------------------------------------------------------------- #

def check_required_inputs() -> list[Result]:
    results: list[Result] = []
    for label, path in paths.REQUIRED_INPUTS:
        rel = paths.relative(path)
        if not path.is_file():
            results.append(Result(f"input {label}", False, f"{rel} MISSING"))
            continue
        size = path.stat().st_size
        results.append(Result(f"input {label}", size > 0,
                              f"{rel} ({size:,} bytes)" if size else f"{rel} is EMPTY"))
    return results


def check_bundles_pinned() -> Result:
    """V1 re-evaluates assertions from bundles.jsonl, so it must be the pinned file."""
    name = "bundles match manifest"
    try:
        manifest = json.loads(paths.EVIDENCE_MANIFEST.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        return Result(name, False, f"cannot read the evidence manifest: {exc}")
    expected = (manifest.get("outputs", {}).get("bundles") or {}).get("sha256")
    if not expected or not paths.BUNDLES.is_file():
        return Result(name, False, "no declared sha256, or bundles.jsonl missing")
    actual = sha256_file(paths.BUNDLES)
    if actual != expected:
        return Result(name, False, f"MISMATCH: manifest {expected[:16]}..., file {actual[:16]}...")
    return Result(name, True, f"{actual[:16]}...")


def check_reference_store() -> Result:
    """V1 resolves `ref.` subjects through enrich.refs.Store, which verifies each reference
    file against data/manifest-enrich.json the first time it is used. Force that now."""
    name = "reference files match manifest"
    try:
        from enrich.refs import Store
        store = Store()
        spaces = store.namespaces()
        for namespace in spaces:
            store.lookup(namespace, ("__preflight_probe__",))
    except Exception as exc:   # any failure here means V1 cannot run
        return Result(name, False, f"{type(exc).__name__}: {exc}")
    return Result(name, bool(spaces), f"{len(spaces)} namespace(s): {', '.join(spaces)}")


def frozen_runs(version: str = paths.FROZEN_PROMPT_VERSION) -> list[tuple[str, int]]:
    """Run directories whose manifest names `version` (Study 1's frozen t4 unless told otherwise),
    with their record counts."""
    found: list[tuple[str, int]] = []
    if not paths.RUNS.is_dir():
        return found
    for run_dir in sorted(p for p in paths.RUNS.iterdir() if p.is_dir()):
        manifest_path = run_dir / "manifest.json"
        records_path = run_dir / "records.jsonl"
        if not manifest_path.is_file() or not records_path.is_file():
            continue
        try:
            manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        except json.JSONDecodeError:
            continue
        if (manifest.get("prompt") or {}).get("version") != version:
            continue
        with records_path.open("rb") as handle:
            count = sum(1 for line in handle if line.strip())
        found.append((run_dir.name, count))
    return found


def check_frozen_runs() -> Result:
    runs = frozen_runs()
    detail = (", ".join(f"{name} ({count} records)" for name, count in runs) if runs
              else f"no run under prompt {paths.FROZEN_PROMPT_VERSION} found in "
                   f"{paths.relative(paths.RUNS)}")
    return Result(f"runs under prompt {paths.FROZEN_PROMPT_VERSION}", bool(runs), detail)


# --------------------------------------------------------------------------- #
# Forbidden inputs (G2, G3)
# --------------------------------------------------------------------------- #

def check_forbidden_superset() -> Result:
    """G2: everything Module 3 may not open, Module 4 may not open either."""
    ours, theirs = set(paths.FORBIDDEN_INPUTS), set(llm_paths.FORBIDDEN_INPUTS)
    missing = theirs - ours
    extra = sorted(paths.relative(p) for p in ours - theirs)
    ok = not missing and paths.SPLIT in ours and paths.QUARANTINE in paths.PRODUCTION_FORBIDDEN
    return Result("forbidden list covers module 3", ok,
                  f"{len(theirs)} inherited + {', '.join(extra)}; production pass also forbids "
                  f"{paths.relative(paths.QUARANTINE)}" if ok
                  else f"missing: {sorted(paths.relative(p) for p in missing)}")


def forbidden_needles() -> tuple[str, ...]:
    """Same rule as llm.check.forbidden_needles: the repo-relative path always, the bare
    basename only when it has an extension (a directory's basename is an ordinary word)."""
    needles: set[str] = set()
    for forbidden in paths.PRODUCTION_FORBIDDEN:
        needles.add(paths.relative(forbidden))
        if forbidden.suffix:
            needles.add(forbidden.name)
    return tuple(sorted(needles))


def check_forbidden_unreachable() -> Result:
    """No module under verifier/ names a forbidden input in a code string. paths.py is the
    one place allowed to declare them. The real proof is the audit hook of rule G4."""
    needles = forbidden_needles()
    hits: list[str] = []
    scanned = 0
    for module in sorted((paths.PROJECT_ROOT / "verifier").rglob("*.py")):
        if "__pycache__" in module.parts or module.name == "paths.py":
            continue
        scanned += 1
        try:
            literals = llm_check.code_strings(module.read_text(encoding="utf-8"))
        except SyntaxError as exc:
            hits.append(f"{module.name} does not parse: {exc}")
            continue
        for literal in literals:
            for needle in needles:
                if needle in literal:
                    hits.append(f"{module.name} has a string literal naming {needle}")
    return Result("forbidden inputs unreachable", not hits,
                  f"{len(needles)} spelling(s), none in a code string across {scanned} "
                  f"module(s)" if not hits else "; ".join(sorted(set(hits))[:3]))


# --------------------------------------------------------------------------- #
# Outputs
# --------------------------------------------------------------------------- #

def check_outputs_writable() -> list[Result]:
    """Written and left in place, for the reason llm.check.check_runs_dir gives."""
    results: list[Result] = []
    for folder in (paths.DECISIONS, paths.VERIFIER_DATA):
        try:
            folder.mkdir(parents=True, exist_ok=True)
            (folder / ".gitkeep").write_text("", encoding="ascii")
        except OSError as exc:
            results.append(Result(f"{folder.name} folder writable", False, str(exc)))
            continue
        results.append(Result(f"{folder.name} folder writable", True, paths.relative(folder)))
    return results


def notes() -> list[Result]:
    spec = paths.VERIFIER_SPEC
    if not spec.is_file():
        return [Result("verifier spec", False, f"{paths.relative(spec)} MISSING")]
    version = next((line.split("**Version:**", 1)[1].strip()
                    for line in spec.read_text(encoding="utf-8").splitlines()
                    if line.startswith("**Version:**")), "no version line")
    return [note("verifier spec", f"{paths.relative(spec)}, version {version}")]


# --------------------------------------------------------------------------- #

def run() -> int:
    results: list[Result] = [
        llm_check.check_python(),
        llm_check.check_venv(),
        llm_check.check_drive(),
        *check_required_inputs(),
        check_bundles_pinned(),
        check_reference_store(),
        llm_check.check_quarantine(),
        check_frozen_runs(),
        check_forbidden_superset(),
        check_forbidden_unreachable(),
        *check_outputs_writable(),
        *notes(),
    ]

    width = max(len(r.name) for r in results)
    print(f"module 4 (verifier) preflight  (root: {paths.PROJECT_ROOT})")
    for r in results:
        tag = "[note]" if r.info else ("[ OK ]" if r.ok else "[FAIL]")
        print(f"  {tag} {r.name.ljust(width)}  {r.detail}")

    graded = [r for r in results if not r.info]
    failed = [r for r in graded if not r.ok]
    if failed:
        print(f"RESULT: {len(failed)} of {len(graded)} checks failed")
        return 1
    print(f"RESULT: all {len(graded)} checks passed")
    return 0
