"""Preflight check: confirms the environment is ready before any corpus work.

Run with:  python -m corpus check
Exit code: 0 = every check passed, 1 = at least one check failed.
"""

from __future__ import annotations

import importlib
import os
import sys
from dataclasses import dataclass
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
MIN_PYTHON = (3, 12)
REQUIRED_DIRS = ("corpus", "data/raw", "data/alerts", "docs", "tests")
REQUIRED_PACKAGES = ("pydantic",)


@dataclass
class Result:
    name: str
    ok: bool
    detail: str


def check_python() -> Result:
    v = sys.version_info
    ok = (v.major, v.minor) >= MIN_PYTHON
    need = f"{MIN_PYTHON[0]}.{MIN_PYTHON[1]}"
    return Result("python version", ok, f"{v.major}.{v.minor}.{v.micro} (need >= {need})")


def check_venv() -> Result:
    expected = (PROJECT_ROOT / ".venv").resolve()
    actual = Path(sys.prefix).resolve()
    if sys.prefix == sys.base_prefix:
        return Result("virtual environment", False, "NOT active - run .\\.venv\\Scripts\\Activate.ps1")
    if actual != expected:
        return Result("virtual environment", False, f"wrong venv active: {actual} (expected {expected})")
    return Result("virtual environment", True, str(actual))


def check_drive() -> Result:
    if os.name != "nt":
        return Result("project drive", True, f"not Windows, skipped ({PROJECT_ROOT})")
    drive = PROJECT_ROOT.drive.upper()
    return Result("project drive", drive == "D:", f"{PROJECT_ROOT} (expected D:)")


def check_dirs() -> list[Result]:
    results = []
    for rel in REQUIRED_DIRS:
        path = PROJECT_ROOT / rel
        results.append(Result(f"folder {rel}", path.is_dir(), "present" if path.is_dir() else "MISSING"))
    return results


def check_packages() -> list[Result]:
    results = []
    for name in REQUIRED_PACKAGES:
        try:
            module = importlib.import_module(name)
        except ImportError:
            results.append(Result(f"package {name}", False, "NOT installed"))
            continue
        version = getattr(module, "__version__", getattr(module, "VERSION", "unknown"))
        results.append(Result(f"package {name}", True, str(version)))
    return results


def run() -> int:
    results = [check_python(), check_venv(), check_drive(), *check_dirs(), *check_packages()]
    width = max(len(r.name) for r in results)
    print(f"evidence-triage preflight  (root: {PROJECT_ROOT})")
    for r in results:
        tag = "[ OK ]" if r.ok else "[FAIL]"
        print(f"  {tag} {r.name.ljust(width)}  {r.detail}")
    failed = sum(1 for r in results if not r.ok)
    if failed:
        print(f"RESULT: {failed} check(s) failed")
        return 1
    print(f"RESULT: all {len(results)} checks passed")
    return 0