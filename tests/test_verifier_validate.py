"""Tests for verifier.validate - the Module 4 gate (spec section 10).

The gate's worth is that it FAILS when a decision file is wrong, so most tests here damage a
copy of the real development decisions and assert the right check notices. Skipped where the
development run has not happened.
"""

from __future__ import annotations

import json
import shutil

import pytest

from verifier import paths, validate

REAL = paths.VERIFIER_DATA / "dev-decisions.jsonl"
pytestmark = pytest.mark.skipif(not REAL.is_file(), reason="no development run on disk")


def _copy(monkeypatch, tmp_path, edit=None):
    target_dir = tmp_path / "verifier-data"
    target_dir.mkdir()
    lines = REAL.read_text(encoding="ascii").splitlines()
    if edit:
        lines = edit([json.loads(l) for l in lines])
        lines = [json.dumps(d, sort_keys=True, separators=(",", ":")) for d in lines]
    (target_dir / "dev-decisions.jsonl").write_bytes(("\n".join(lines) + "\n").encode("ascii"))
    monkeypatch.setattr(paths, "VERIFIER_DATA", target_dir)
    monkeypatch.setattr(paths, "DECISIONS", tmp_path / "no-decisions")
    return target_dir / "dev-decisions.jsonl"


def failing(findings) -> set[str]:
    return {f.name for f in findings if f.problems}


def test_the_real_development_decisions_pass():
    assert failing(validate.validate_file(REAL)) == set()


def test_an_edited_final_decision_is_caught(monkeypatch, tmp_path):
    def edit(ds):
        for d in ds:
            if d["configuration"] == "full" and d.get("final_decision"):
                d["final_decision"] = "malicious" if d["model_decision"] == "malicious" else "benign"
                break
        return ds
    path = _copy(monkeypatch, tmp_path, edit)
    bad = failing(validate.validate_file(path))
    assert {"2-3 re-derives", "10 byte-identical rebuild"} <= bad


def test_an_edited_claim_status_is_caught(monkeypatch, tmp_path):
    def edit(ds):
        for d in ds:
            if d.get("claims"):
                c = d["claims"][0]
                c["status"] = "supported" if c["status"] == "rejected" else "rejected"
                break
        return ds
    path = _copy(monkeypatch, tmp_path, edit)
    bad = failing(validate.validate_file(path))
    assert "2-3 re-derives" in bad and "7 configurations agree" in bad


def test_a_forbidden_key_is_caught(monkeypatch, tmp_path):
    def edit(ds):
        ds[0]["origin"] = "real"
        return ds
    path = _copy(monkeypatch, tmp_path, edit)
    assert "9 no forbidden key or name" in failing(validate.validate_file(path))


def test_a_wrong_tables_digest_is_caught(monkeypatch, tmp_path):
    def edit(ds):
        ds[0]["tables_sha256"] = "0" * 64
        return ds
    path = _copy(monkeypatch, tmp_path, edit)
    assert "8 tables pinned" in failing(validate.validate_file(path))


def test_a_missing_record_unbalances_the_configurations(monkeypatch, tmp_path):
    path = _copy(monkeypatch, tmp_path, lambda ds: ds[:-1])
    assert "6 failures pass through" in failing(validate.validate_file(path))


def test_the_audit_hook_sees_a_forbidden_open(monkeypatch, tmp_path):
    """Armed on a stand-in forbidden file, so the test never opens a real forbidden input."""
    stand_in = tmp_path / "labels.jsonl"
    stand_in.write_text("{}", encoding="ascii")
    monkeypatch.setattr(paths, "PRODUCTION_FORBIDDEN", (stand_in,))
    audit = validate.VerifierAudit()
    audit.arm()
    try:
        stand_in.read_text(encoding="ascii")
        (tmp_path / "harmless.txt").write_text("x", encoding="ascii")
    finally:
        audit.armed = False
    assert [p for p, _ in audit.touched] == [str(stand_in.resolve())]
