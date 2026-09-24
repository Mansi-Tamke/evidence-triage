"""Preflight for Module 3: is the evidence Module 3 is about to prompt from trustworthy?

Run with:  python -m llm check
Exit code: 0 = every check passed, 1 = at least one check failed.

Module 2's preflight asked "are the inputs present". This one asks a harder question,
because of what Module 3 is about to do with them: it is about to send this text to a
model and record the answer as a result. So it re-derives the things a result depends on.

Four of these checks are not conveniences:

  EVIDENCE MATCHES ITS MANIFEST. bundles.jsonl and views.jsonl are re-hashed and compared
  to data/evidence/manifest.json. A model run against an unpinned bundle produces a number
  nobody can trace back to an input, and there is no way to tell afterwards which it was.

  EVERY VIEW HASHES TO ITS RECORDED DIGEST. views.jsonl stores each view's SHA-256 beside
  its text. Module 3 will quote that digest in every run record, so if the two ever
  disagree the digest is a decoration rather than an identity.

  THE EVIDENCE VIEW STARTS WITH THE BARE VIEW, BYTE FOR BYTE. This is the property the
  whole Module 5 ablation rests on (docs/evidence-spec.md, rule V1). If it fails, the
  bare and evidence configurations differ in how the alert was described as well as in
  whether evidence was present, and no reader could separate the two effects. Module 2
  asserts it at build time; Module 3 re-checks it on the file it actually reads.

  NO VIEW MENTIONS ORIGIN OR PROVENANCE. Structurally impossible via SafeAlert, and
  re-checked here on the rendered text, because the text is the thing that travels to
  the model.

None of these checks calls a model, and none of them reads a label.
"""

from __future__ import annotations

import hashlib
import importlib
import json
import os
import re
import sys
from dataclasses import dataclass
from pathlib import Path

from llm import paths

MIN_PYTHON = (3, 12)
REQUIRED_PACKAGES = ("pydantic",)

SEPARATOR = "\n\n"        # what enrich.views puts between the bare view and the evidence


@dataclass
class Result:
    name: str
    ok: bool
    detail: str
    info: bool = False    # informational only: never fails the run


def note(name: str, detail: str) -> Result:
    return Result(name, True, detail, info=True)


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for block in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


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
        results.append(Result(f"package {name}", True,
                             str(getattr(module, "__version__", "unknown"))))
    return results


def check_earlier_modules() -> list[Result]:
    """Module 3 reuses Modules 1 and 2 rather than reimplementing them."""
    results: list[Result] = []
    wanted = (
        ("corpus.models", "Alert"),
        ("corpus.quarantine", "quarantined_ids"),
        ("enrich.assemble", "read_bundles"),
        ("enrich.views", "read_views"),
        ("enrich.models", "EvidenceBundle"),
        ("enrich.evaluate", "evaluate"),
    )
    for module_name, attribute in wanted:
        try:
            module = importlib.import_module(module_name)
        except ImportError as exc:
            results.append(Result(f"api {module_name}.{attribute}", False, f"import failed: {exc}"))
            continue
        ok = hasattr(module, attribute)
        results.append(Result(f"api {module_name}.{attribute}", ok,
                              "present" if ok else "MISSING - the Module 2 API changed"))
    return results


def check_dirs() -> list[Result]:
    results: list[Result] = []
    for rel in paths.REQUIRED_DIRS:
        path = paths.PROJECT_ROOT / rel
        results.append(Result(f"folder {rel}", path.is_dir(),
                              "present" if path.is_dir() else "MISSING"))
    return results


def check_required_inputs() -> list[Result]:
    results: list[Result] = []
    for label, path in paths.REQUIRED_INPUTS:
        rel = paths.relative(path)
        if not path.is_file():
            hint = " - run python -m enrich build" if path.parent == paths.EVIDENCE else ""
            results.append(Result(f"input {label}", False, f"{rel} MISSING{hint}"))
            continue
        size = path.stat().st_size
        results.append(Result(f"input {label}", size > 0,
                              f"{rel} ({size:,} bytes)" if size else f"{rel} is EMPTY"))
    return results


def check_runs_dir() -> Result:
    """Module 3 writes here. Better to find out now than after a model call.

    The probe is `.gitkeep`, written and LEFT IN PLACE, rather than a temporary file that
    is created and deleted. Two reasons: an empty directory is not tracked by Git, so the
    placeholder is wanted anyway; and a probe that must be deleted turns any environment
    where deletion is restricted into a spurious failure that also leaves litter behind.
    Writing it is idempotent, so the check can run any number of times.
    """
    try:
        paths.RUNS.mkdir(parents=True, exist_ok=True)
        (paths.RUNS / ".gitkeep").write_text("", encoding="ascii")
    except OSError as exc:
        return Result("runs folder writable", False, f"{paths.relative(paths.RUNS)}: {exc}")
    return Result("runs folder writable", True, paths.relative(paths.RUNS))


# --------------------------------------------------------------------------- #
# The evidence Module 3 is about to prompt from
# --------------------------------------------------------------------------- #

def _manifest() -> dict | None:
    if not paths.EVIDENCE_MANIFEST.is_file():
        return None
    try:
        return json.loads(paths.EVIDENCE_MANIFEST.read_text(encoding="utf-8"))
    except json.JSONDecodeError:
        return None


def check_evidence_hashes() -> list[Result]:
    """The evidence must be the pinned evidence, not merely present."""
    manifest = _manifest()
    if manifest is None:
        return [Result("evidence matches manifest", False,
                       "data/evidence/manifest.json missing or not valid JSON")]
    results: list[Result] = []
    for key, path in (("bundles", paths.BUNDLES), ("views", paths.VIEWS)):
        declared = (manifest.get("outputs", {}).get(key) or {})
        expected = declared.get("sha256")
        if not path.is_file():
            results.append(Result(f"{key} match manifest", False, "file missing (see above)"))
            continue
        if not expected:
            results.append(Result(f"{key} match manifest", False,
                                  f"manifest declares no sha256 for {key}"))
            continue
        actual = sha256_file(path)
        if actual != expected:
            results.append(Result(f"{key} match manifest", False,
                                  f"MISMATCH: manifest says {expected[:16]}..., file is "
                                  f"{actual[:16]}... - re-run python -m enrich build"))
            continue
        records = declared.get("records")
        suffix = f", {records} records" if records else ""
        results.append(Result(f"{key} match manifest", True, f"{actual[:16]}...{suffix}"))
    return results


def _read_views() -> tuple[list[dict], str | None]:
    if not paths.VIEWS.is_file():
        return [], "views.jsonl missing"
    out: list[dict] = []
    for number, line in enumerate(paths.VIEWS.read_text(encoding="ascii").splitlines(), start=1):
        if not line.strip():
            continue
        try:
            out.append(json.loads(line))
        except json.JSONDecodeError as exc:
            return out, f"line {number} is not valid JSON: {exc}"
    return out, None


def check_views() -> list[Result]:
    views, error = _read_views()
    if error:
        return [Result("views parse", False, error)]

    results = [Result("views parse", True, f"{len(views)} alerts, both views each")]

    # every recorded digest is the digest of the recorded text
    wrong_digest: list[str] = []
    wrong_chars: list[str] = []
    for entry in views:
        for name, text in entry["text"].items():
            if hashlib.sha256(text.encode("utf-8")).hexdigest() != entry["sha256"][name]:
                wrong_digest.append(f"{entry['alert_id']}/{name}")
            if len(text) != entry["chars"][name]:
                wrong_chars.append(f"{entry['alert_id']}/{name}")
    results.append(Result("view digests recompute", not wrong_digest,
                          f"{len(views) * 2} views, all digests match" if not wrong_digest
                          else f"{len(wrong_digest)} mismatch, first {wrong_digest[0]}"))
    results.append(Result("view char counts", not wrong_chars,
                          "recorded lengths match the text" if not wrong_chars
                          else f"{len(wrong_chars)} mismatch, first {wrong_chars[0]}"))

    # rule V1: the ablation's foundation
    broken = [e["alert_id"] for e in views
              if not e["text"]["evidence"].startswith(e["text"]["bare"] + SEPARATOR)]
    results.append(Result("evidence view extends bare", not broken,
                          f"all {len(views)} alerts: evidence starts with bare, byte for byte"
                          if not broken
                          else f"{len(broken)} alert(s) BREAK rule V1, first {broken[0]}"))

    # Nothing that identifies the alert's source may be RENDERED AS A FIELD.
    #
    # This is a deliberately narrow check, arrived at by measuring two wider ones that do
    # not work:
    #
    #   A substring search for "origin" fires on 152 of the 316 views in this corpus. Every
    #   hit is `OriginalFileName`, the Sysmon field every K4 process-identity item is built
    #   from. A preflight that fails on a real field gets switched off, and then it guards
    #   nothing.
    #
    #   A whole-word search is clean on this corpus (zero hits for all eight names) but is
    #   not safe over time: "origin", "label" and "rationale" are ordinary English words, and
    #   K1 and K2 evidence quotes Sigma rule descriptions written by other people. One future
    #   rule release saying "the origin host" would fail this check for no reason.
    #
    # A word in prose is not a leak. A FIELD is. In a rendered view a field occupies its own
    # indented line, name first, so that is what is matched: the name at the start of an
    # indented line, followed by whitespace. Prose cannot produce that shape, and a leaked
    # field cannot avoid it. The exact-key scan over bundles.jsonl below is the other half.
    leaked: list[str] = []
    for entry in views:
        for name, text in entry["text"].items():
            for field in paths.FORBIDDEN_FIELD_NAMES:
                if re.search(rf"^[ \t]+{re.escape(field)}[ \t]", text,
                             flags=re.IGNORECASE | re.MULTILINE):
                    leaked.append(f"{entry['alert_id']}/{name}:{field}")
    results.append(Result("views render no forbidden field", not leaked,
                          f"{len(paths.FORBIDDEN_FIELD_NAMES)} name(s) checked as rendered "
                          f"fields across {len(views) * 2} views, none present"
                          if not leaked else f"{len(leaked)} hit(s), first {leaked[0]}"))
    return results


def _keys_at_any_depth(node, found: set[str]) -> None:
    if isinstance(node, dict):
        for key, value in node.items():
            found.add(key)
            _keys_at_any_depth(value, found)
    elif isinstance(node, list):
        for item in node:
            _keys_at_any_depth(item, found)


def check_bundles_no_forbidden_keys() -> Result:
    """The exact half of the pair above: no forbidden name is a KEY anywhere in a bundle.

    Structurally impossible - a bundle is built from a SafeAlert, which has no `origin` and
    no `provenance` field - and re-checked here on the serialised bytes as a stranger would
    read them, because Module 3 reads the file rather than the objects that wrote it.
    Exact key equality, so there is nothing to be a false positive about.
    """
    if not paths.BUNDLES.is_file():
        return Result("bundles carry no forbidden key", False, "bundles.jsonl missing (see above)")
    forbidden = {name.lower() for name in paths.FORBIDDEN_FIELD_NAMES}
    hits: list[str] = []
    keys: set[str] = set()
    count = 0
    for line in paths.BUNDLES.read_text(encoding="ascii").splitlines():
        if not line.strip():
            continue
        count += 1
        try:
            record = json.loads(line)
        except json.JSONDecodeError as exc:
            return Result("bundles carry no forbidden key", False, f"record {count}: {exc}")
        seen: set[str] = set()
        _keys_at_any_depth(record, seen)
        keys |= seen
        bad = sorted(k for k in seen if k.lower() in forbidden)
        if bad:
            hits.append(f"{record.get('alert_id', '?')}: {', '.join(bad)}")
    if hits:
        return Result("bundles carry no forbidden key", False,
                      f"{len(hits)} bundle(s), first {hits[0]}")
    return Result("bundles carry no forbidden key", True,
                  f"{len(keys)} distinct key(s) across {count} bundles, none forbidden")


def check_bundles_and_views_agree() -> Result:
    if not paths.BUNDLES.is_file() or not paths.VIEWS.is_file():
        return Result("bundles and views agree", False, "a file is missing (see above)")
    try:
        bundle_ids = [json.loads(line)["alert_id"]
                      for line in paths.BUNDLES.read_text(encoding="ascii").splitlines()
                      if line.strip()]
        view_ids = [json.loads(line)["alert_id"]
                    for line in paths.VIEWS.read_text(encoding="ascii").splitlines()
                    if line.strip()]
    except (json.JSONDecodeError, KeyError) as exc:
        return Result("bundles and views agree", False, f"cannot read ids: {exc}")
    if len(set(bundle_ids)) != len(bundle_ids):
        return Result("bundles and views agree", False, "bundles.jsonl has duplicate alert_ids")
    if bundle_ids != sorted(bundle_ids):
        return Result("bundles and views agree", False, "bundles.jsonl is not sorted by alert_id")
    if bundle_ids != view_ids:
        missing = set(bundle_ids) ^ set(view_ids)
        return Result("bundles and views agree", False,
                      f"{len(missing)} alert(s) in one file and not the other")
    return Result("bundles and views agree", True,
                  f"{len(bundle_ids)} alerts, same ids in the same order")


def check_quarantine() -> Result:
    """Prompt development may only touch these alerts, so the list must be intact."""
    try:
        from corpus import quarantine
    except ImportError as exc:
        return Result("quarantine set", False, f"cannot import corpus.quarantine: {exc}")
    if not paths.QUARANTINE.is_file():
        return Result("quarantine set", False,
                      "data/alerts/quarantine.json MISSING - run python -m corpus quarantine")
    try:
        body = quarantine.read(paths.QUARANTINE)
    except (json.JSONDecodeError, OSError) as exc:
        return Result("quarantine set", False, f"unreadable: {exc}")
    stored, recomputed = body.get("sha256"), quarantine.freeze_hash(body)
    if stored != recomputed:
        return Result("quarantine set", False,
                      f"EDITED after freezing: records {str(stored)[:12]}, hashes to "
                      f"{recomputed[:12]} - run python -m corpus quarantine")
    ids = body.get("alert_ids") or []
    return Result("quarantine set", bool(ids),
                  f"{len(ids)} alert(s), sha256 {recomputed[:12]}" if ids
                  else "lists no alerts")


def forbidden_needles() -> tuple[str, ...]:
    """The strings that would actually appear in code opening a forbidden input.

    The repo-relative path always; the bare basename only when it carries an extension.
    That second condition is the whole point of this function. `data/metadata` is a
    DIRECTORY, so its basename is the word "metadata" - and a module that documents its own
    metadata file, as llm/cache.py does fifteen times, is not reaching for the dataset
    documentation. Matching a bare common word produced exactly that false positive, and a
    check that fires on ordinary prose is a check that gets switched off.
    """
    needles: set[str] = set()
    for forbidden in paths.FORBIDDEN_INPUTS:
        needles.add(paths.relative(forbidden))
        if forbidden.suffix:
            needles.add(forbidden.name)
    return tuple(sorted(needles))


def code_strings(source: str) -> list[str]:
    """Every string literal a module uses AS CODE - docstrings excluded, comments absent.

    Parsed rather than pattern-matched, after two false positives taught the same lesson twice.
    Stripping the module docstring by hand left every FUNCTION docstring in scope, so this very
    module failed its own check for explaining in prose that `data/metadata` is a directory.

    A module may discuss a forbidden path as much as it likes; documenting a rule is how the
    rule survives. It may not put one in a string literal, because that is the only form that
    can open a file. Comments never reach the AST at all, so they are free by construction.
    """
    import ast
    tree = ast.parse(source)
    docstrings: set[int] = set()
    for node in ast.walk(tree):
        if isinstance(node, (ast.Module, ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)):
            body = getattr(node, "body", None)
            if body and isinstance(body[0], ast.Expr) and isinstance(body[0].value, ast.Constant):
                if isinstance(body[0].value.value, str):
                    docstrings.add(id(body[0].value))
    return [node.value for node in ast.walk(tree)
            if isinstance(node, ast.Constant) and isinstance(node.value, str)
            and id(node) not in docstrings]


def check_forbidden_unreachable() -> Result:
    """Nothing under llm/ may name a forbidden input in code. The real proof is step 3.12's
    runtime audit hook; this is the cheap version that catches a mistake as it is made."""
    needles = forbidden_needles()
    hits: list[str] = []
    scanned = 0
    for module in sorted((paths.PROJECT_ROOT / "llm").rglob("*.py")):
        if "__pycache__" in module.parts or module.name == "paths.py":
            continue
        scanned += 1
        try:
            literals = code_strings(module.read_text(encoding="utf-8"))
        except SyntaxError as exc:
            hits.append(f"{module.name} does not parse: {exc}")
            continue
        for literal in literals:
            for needle in needles:
                if needle in literal:
                    hits.append(f"{module.name} has a string literal naming {needle}")
    return Result("forbidden inputs unreachable", not hits,
                  f"{len(needles)} spelling(s) of {len(paths.FORBIDDEN_INPUTS)} forbidden "
                  f"path(s), none in a code string across {scanned} module(s)" if not hits
                  else "; ".join(sorted(set(hits))[:3]))


# --------------------------------------------------------------------------- #
# Notes: true but not pass/fail
# --------------------------------------------------------------------------- #

def notes() -> list[Result]:
    results: list[Result] = []
    for label, path in paths.OPTIONAL_INPUTS:
        if path.exists():
            results.append(note(label, f"{paths.relative(path)} present"))
        else:
            results.append(note(label, f"{paths.relative(path)} not built yet - not needed by "
                                       "Module 3, which never branches on dev versus test"))
    present = [p for p in paths.FORBIDDEN_INPUTS if p.exists()]
    results.append(note("off limits", f"{len(present)} of {len(paths.FORBIDDEN_INPUTS)} "
                                      "forbidden path(s) on disk, unreachable from llm/"))
    manifest = _manifest()
    if manifest:
        stats = manifest.get("statistics", {})
        items = stats.get("items", {})
        results.append(note("evidence built", f"{stats.get('bundles', '?')} bundles, "
                                              f"{items.get('total', '?')} items, "
                                              f"median {items.get('median', '?')} per alert"))
    if paths.TRIAGE_SPEC.is_file():
        text = paths.TRIAGE_SPEC.read_text(encoding="utf-8")
        found = re.search(r"^\*\*Version:\*\* (\S+)", text, flags=re.MULTILINE)
        version = found.group(1) if found else "unversioned"
        results.append(note("triage spec",
                            f"{paths.relative(paths.TRIAGE_SPEC)} v{version}"))
    else:
        results.append(note("triage spec",
                            f"{paths.relative(paths.TRIAGE_SPEC)} not written yet - step 3.3"))
    from llm import cache
    summary = cache.stats()
    if summary["entries"]:
        results.append(note("response cache",
                            f"{summary['entries']} entry/entries, "
                            f"{summary['response_bytes']:,} bytes "
                            f"({paths.relative(paths.CACHE)}) - "
                            f"python -m llm cache --verify to re-hash"))
    else:
        results.append(note("response cache",
                            "empty - no model has been called yet (step 3.10)"))
    from llm import backends, schema
    available = []
    for name in backends.NAMES:
        try:
            backends.create(name, model_id="probe", model_digest="probe")
        except ImportError:
            continue                      # its dependency is not installed here
        except ValueError:
            continue
        except Exception:                 # constructed, but could not be reached: still built
            available.append(name)
        else:
            available.append(name)
    results.append(note("model backends",
                        f"{', '.join(available) or 'none'} constructible "
                        f"(declared: {', '.join(backends.NAMES)})"))
    results.append(note("output schema", f"{schema.SCHEMA_VERSION}, "
                                         f"digest {schema.digest()[:12]}"))
    return results


# --------------------------------------------------------------------------- #

def run() -> int:
    results: list[Result] = [
        check_python(),
        check_venv(),
        check_drive(),
        *check_packages(),
        *check_earlier_modules(),
        *check_dirs(),
        *check_required_inputs(),
        check_runs_dir(),
        *check_evidence_hashes(),
        check_bundles_and_views_agree(),
        *check_views(),
        check_bundles_no_forbidden_keys(),
        check_quarantine(),
        check_forbidden_unreachable(),
        *notes(),
    ]

    width = max(len(r.name) for r in results)
    print(f"module 3 (llm) preflight  (root: {paths.PROJECT_ROOT})")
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
