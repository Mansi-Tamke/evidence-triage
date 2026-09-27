"""Tests for `python -m llm validate`: the re-derivation pass and its audit hook.

NOTE ON THE AUDIT HOOK. `sys.addaudithook` cannot be uninstalled, and a hook added inside
the test process would then run on every file open for the rest of the suite. So the
matching logic is tested by calling the hook directly, without installing it, and the
end-to-end behaviour is tested in a subprocess where installing it is harmless.
"""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import pytest

from llm import paths, validate as v
from llm.models import Configuration
from llm.run import read_records

ROOT = paths.PROJECT_ROOT


# --------------------------------------------------------------------------- #
# The audit hook's matching, without installing it
# --------------------------------------------------------------------------- #

def armed_audit() -> v.OpenAudit:
    audit = v.OpenAudit()
    audit._forbidden = tuple(str(p.resolve()) for p in paths.FORBIDDEN_INPUTS)
    audit.armed = True                      # deliberately NOT audit.arm()
    return audit


def test_the_hook_catches_a_forbidden_file():
    audit = armed_audit()
    audit._hook("open", (str(paths.DATA / "alerts" / "labels.jsonl"),))
    assert len(audit.touched) == 1
    assert "labels.jsonl" in audit.touched[0][0]


def test_the_hook_catches_anything_under_a_forbidden_directory():
    """data/metadata is a directory on the list: everything beneath it is off limits."""
    audit = armed_audit()
    audit._hook("open", (str(paths.DATASET_METADATA / "anything" / "deep.yml"),))
    assert len(audit.touched) == 1


def test_the_hook_catches_the_raw_alert_files():
    """Forbidden to Module 3 though Module 2 needed them: they carry origin and provenance."""
    audit = armed_audit()
    for name in ("real.jsonl", "lookalike.jsonl"):
        audit._hook("open", (str(paths.DATA / "alerts" / name),))
    assert len(audit.touched) == 2


def test_the_hook_ignores_permitted_files():
    audit = armed_audit()
    for allowed in (paths.VIEWS, paths.BUNDLES, paths.QUARANTINE, paths.TRIAGE_SPEC):
        audit._hook("open", (str(allowed),))
    assert audit.touched == []


def test_the_hook_ignores_events_that_are_not_opens():
    audit = armed_audit()
    audit._hook("exec", (str(paths.DATA / "alerts" / "labels.jsonl"),))
    assert audit.touched == []


def test_a_disarmed_hook_records_nothing():
    audit = v.OpenAudit()
    audit._forbidden = (str((paths.DATA / "alerts" / "labels.jsonl").resolve()),)
    audit.armed = False
    audit._hook("open", (str(paths.DATA / "alerts" / "labels.jsonl"),))
    assert audit.touched == []


def test_every_forbidden_path_is_covered_by_the_hook():
    """The hook is only as good as the list, so check it against the list itself."""
    audit = armed_audit()
    for forbidden in paths.FORBIDDEN_INPUTS:
        audit.touched.clear()
        probe = forbidden / "x" if forbidden.is_dir() else forbidden
        audit._hook("open", (str(probe),))
        assert audit.touched, f"{paths.relative(forbidden)} is on the list but not caught"


# --------------------------------------------------------------------------- #
# Re-derivation, against the real recorded runs
# --------------------------------------------------------------------------- #

def real_run_directory() -> Path:
    directories = [d for d in v.run_directories() if (d / "records.jsonl").is_file()]
    if not directories:
        pytest.skip("no recorded runs; run python -m llm triage first")
    return directories[-1]


@pytest.fixture(scope="module")
def inputs():
    if not paths.VIEWS.is_file() or not paths.BUNDLES.is_file():
        pytest.skip("evidence not built")
    from llm.run import load_inputs
    return load_inputs()


def test_the_recorded_runs_re_derive(inputs):
    findings = v.Findings()
    v.validate_run(real_run_directory(), inputs.views, inputs.bundles, findings)
    assert findings.problems == []
    assert findings.checked > 0


def test_a_tampered_cache_key_is_caught(tmp_path, inputs):
    """The check that makes the records evidence rather than assertion."""
    source = real_run_directory() / "records.jsonl"
    lines = [json.loads(line) for line in source.read_text(encoding="ascii").splitlines() if line]
    lines[0]["cache_key"] = "0" * 64
    target = tmp_path / "records.jsonl"
    target.write_text("".join(json.dumps(r, sort_keys=True, separators=(",", ":")) + "\n"
                             for r in lines), encoding="ascii")
    findings = v.Findings()
    v.validate_run(tmp_path, inputs.views, inputs.bundles, findings)
    assert any("does not re-derive" in p for p in findings.problems)


def test_a_tampered_verdict_is_caught(tmp_path, inputs):
    """Editing a recorded verdict by hand must not survive: the cached bytes are re-parsed."""
    source = real_run_directory() / "records.jsonl"
    lines = [json.loads(line) for line in source.read_text(encoding="ascii").splitlines() if line]
    edited = next((r for r in lines if r.get("verdict")), None)
    if edited is None:
        pytest.skip("no parsed verdict in the latest run")
    edited["verdict"]["confidence"] = 0.123456
    target = tmp_path / "records.jsonl"
    target.write_text("".join(json.dumps(r, sort_keys=True, separators=(",", ":")) + "\n"
                             for r in lines), encoding="ascii")
    findings = v.Findings()
    v.validate_run(tmp_path, inputs.views, inputs.bundles, findings)
    assert any("different verdict" in p for p in findings.problems)


def test_a_tampered_view_hash_is_caught(tmp_path, inputs):
    source = real_run_directory() / "records.jsonl"
    lines = [json.loads(line) for line in source.read_text(encoding="ascii").splitlines() if line]
    lines[0]["view_sha256"] = "f" * 64
    (tmp_path / "records.jsonl").write_text(
        "".join(json.dumps(r, sort_keys=True, separators=(",", ":")) + "\n" for r in lines),
        encoding="ascii")
    findings = v.Findings()
    v.validate_run(tmp_path, inputs.views, inputs.bundles, findings)
    assert any("view_sha256" in p for p in findings.problems)


def test_records_from_two_prompt_versions_in_one_directory_are_refused(tmp_path, inputs):
    """A run directory is the unit of comparability, so mixed versions inside one is an error."""
    source = real_run_directory() / "records.jsonl"
    lines = [json.loads(line) for line in source.read_text(encoding="ascii").splitlines() if line]
    if len(lines) < 2:
        pytest.skip("need two records")
    lines[1]["prompt_version"] = "t0-not-a-real-version"
    (tmp_path / "records.jsonl").write_text(
        "".join(json.dumps(r, sort_keys=True, separators=(",", ":")) + "\n" for r in lines),
        encoding="ascii")
    findings = v.Findings()
    v.validate_run(tmp_path, inputs.views, inputs.bundles, findings)
    assert any("more than one prompt version" in p for p in findings.problems)


# --------------------------------------------------------------------------- #
# End to end, in a fresh process where installing the hook is harmless
# --------------------------------------------------------------------------- #

def test_validate_passes_on_the_real_runs_and_reports_a_clean_audit():
    if not list(paths.RUNS.glob("*/records.jsonl")):
        pytest.skip("no recorded runs")
    process = subprocess.run([sys.executable, "-m", "llm", "validate"],
                             cwd=ROOT, capture_output=True, text=True)
    assert process.returncode == v.EXIT_OK, process.stdout + process.stderr
    assert "no forbidden input was opened" in process.stdout


def test_validate_reports_nothing_to_do_rather_than_passing_vacuously(tmp_path, monkeypatch):
    monkeypatch.setattr(paths, "RUNS", tmp_path / "empty")
    lines: list[str] = []
    assert v.run(echo=lines.append) == v.EXIT_NOTHING
    assert any("no run records" in line for line in lines)


# --------------------------------------------------------------------------- #
# The section 13 invariants that hold over a run rather than over one record
# --------------------------------------------------------------------------- #

def test_a_cache_key_that_differs_between_evidence_configurations_is_caught(tmp_path, inputs):
    """Section 13.7. The ablation costs 316 calls instead of 632 only because the three
    configurations sharing the evidence view share one cache key. If that ever stops being true the
    ablation is paying twice for the same call and rule D3 has been broken."""
    source = real_run_directory() / "records.jsonl"
    rows = [json.loads(line) for line in source.read_text(encoding="ascii").splitlines() if line]
    template = next((r for r in rows if r["configuration"] == "evidence"), None)
    if template is None:
        pytest.skip("no evidence record in the latest run")
    twin = dict(template)
    twin["configuration"] = "verified"          # shares the evidence view, so must share the key
    twin["cache_key"] = "1" * 64                # ... and here it does not
    (tmp_path / "records.jsonl").write_text(
        "".join(json.dumps(r, sort_keys=True, separators=(",", ":")) + "\n"
                for r in [*rows, twin]), encoding="ascii")
    findings = v.Findings()
    v.validate_run(tmp_path, inputs.views, inputs.bundles, findings)
    assert any("different cache keys" in p for p in findings.problems)


def test_the_real_runs_share_one_cache_key_across_the_evidence_configurations(inputs):
    findings = v.Findings()
    v.validate_run(real_run_directory(), inputs.views, inputs.bundles, findings)
    assert not any("different cache keys" in p for p in findings.problems)


def test_the_section_13_checklist_is_all_implemented():
    """The spec lists what `validate` does. A list longer than the code is how a gate comes to be
    trusted for something it never checked - section 12 of this spec was wrong that way once.
    Each phrase below is the distinctive wording of one numbered item in section 13.
    """
    source = Path(v.__file__).read_text(encoding="utf-8")
    for item, needle in (
        ("13.1 view digest", "view_sha256 does not match"),
        ("13.2 bundle hash", "bundle_hash does not match"),
        ("13.3 prompt re-assembles", "does not re-assemble"),
        ("13.4 response re-hashes and re-parses", "re-parsing the cached response"),
        ("13.7 shared cache key", "different cache keys"),
        ("13.8 F2 balance", "(F2)"),
        ("13.9 audit hook", "forbidden input was opened"),
        ("13.9 forbidden field name", "FORBIDDEN_FIELD_NAMES"),
        ("13.10 view appears once", "must appear exactly once"),
    ):
        assert needle in source, f"section {item} is declared in the spec but not in validate.py"
