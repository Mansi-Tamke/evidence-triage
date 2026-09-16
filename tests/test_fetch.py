"""Offline tests for corpus.fetch - no network access needed."""

from __future__ import annotations

import io
import zipfile
from pathlib import Path

import pytest

from corpus import fetch

COMMIT = "d9d40ef123d2c87d5d3df28c96bcab4f0faccc87"


def make_zip(files: dict[str, bytes]) -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        for name, data in files.items():
            archive.writestr(name, data)
    return buffer.getvalue()


def write_config(path: Path, commit: str = COMMIT, host_file: str = "datasets/atomic/x/host/a.zip",
                 dataset_id: str = "SDWIN-201018195009", repeat: int = 1) -> Path:
    entries = "".join(
        f'\n[[dataset]]\nid = "{dataset_id}"\ntitle = "t"\ntechnique = "T1003.001"\nhost_file = "{host_file}"\n'
        for _ in range(repeat)
    )
    path.write_text(f'[source]\nrepo = "OTRF/Security-Datasets"\ncommit = "{commit}"\n{entries}', encoding="utf-8")
    return path


# ---- config -----------------------------------------------------------------

def test_real_config_loads_and_is_pinned():
    config = fetch.load_config()
    assert fetch.COMMIT_PATTERN.fullmatch(config.commit)
    assert len(config.datasets) == 15
    assert len({d.id for d in config.datasets}) == 15
    assert config.url("datasets/x.zip").startswith(f"https://raw.githubusercontent.com/OTRF/Security-Datasets/{config.commit}/")


def test_branch_name_instead_of_commit_rejected(tmp_path):
    with pytest.raises(fetch.ConfigError, match="40-character"):
        fetch.load_config(write_config(tmp_path / "c.toml", commit="master"))


def test_path_traversal_in_config_rejected(tmp_path):
    with pytest.raises(fetch.ConfigError, match="unsafe"):
        fetch.load_config(write_config(tmp_path / "c.toml", host_file="datasets/../../etc/passwd"))


def test_duplicate_dataset_rejected(tmp_path):
    with pytest.raises(fetch.ConfigError, match="duplicate"):
        fetch.load_config(write_config(tmp_path / "c.toml", repeat=2))


def test_empty_config_file_rejected(tmp_path):
    empty = tmp_path / "c.toml"
    empty.write_bytes(b"")
    with pytest.raises(fetch.ConfigError, match="empty"):
        fetch.load_config(empty)


# ---- archive safety ----------------------------------------------------------

def test_safe_archive_accepted():
    with zipfile.ZipFile(io.BytesIO(make_zip({"events.json": b"{}\n{}\n"}))) as archive:
        assert [m.filename for m in fetch.safe_members(archive)] == ["events.json"]


@pytest.mark.parametrize("bad_name", ["../evil.json", "/abs/evil.json", "C:/evil.json", "..\\evil.json"])
def test_zip_slip_rejected(bad_name):
    with zipfile.ZipFile(io.BytesIO(make_zip({bad_name: b"{}"}))) as archive:
        with pytest.raises(fetch.IntegrityError, match="unsafe"):
            fetch.safe_members(archive)


def test_non_json_member_rejected():
    with zipfile.ZipFile(io.BytesIO(make_zip({"payload.exe": b"MZ"}))) as archive:
        with pytest.raises(fetch.IntegrityError, match="non-JSON"):
            fetch.safe_members(archive)


# ---- lock behaviour ----------------------------------------------------------

@pytest.fixture
def sandbox(tmp_path, monkeypatch):
    monkeypatch.setattr(fetch, "PROJECT_ROOT", tmp_path)
    monkeypatch.setattr(fetch, "RAW_DIR", tmp_path / "data" / "raw")
    monkeypatch.setattr(fetch, "METADATA_DIR", tmp_path / "data" / "metadata")
    config = fetch.Config("OTRF/Security-Datasets", COMMIT, "MIT",
                          (fetch.Dataset("SDWIN-201018195009", "t", "T1003.001", "datasets/a/host/a.zip"),))
    return tmp_path, config


def test_first_fetch_records_hashes_then_offline_verifies(sandbox, monkeypatch):
    root, config = sandbox
    archive = make_zip({"events.json": b'{"EventID":1}\n{"EventID":2}\n'})
    served = {config.url("datasets/a/host/a.zip"): archive,
              config.url("datasets/atomic/_metadata/SDWIN-201018195009.yaml"): b"id: SDWIN-201018195009\n"}
    monkeypatch.setattr(fetch, "download", lambda url: served[url])

    entry, action = fetch.fetch_one(config, config.datasets[0], None, offline=False)
    assert action == "downloaded"
    assert entry["archive"]["sha256"] == fetch.sha256_bytes(archive)
    assert entry["members"][0]["events"] == 2
    assert (root / "data" / "raw" / "SDWIN-201018195009" / "events.json").is_file()

    monkeypatch.setattr(fetch, "download", lambda url: pytest.fail("offline run must not download"))
    again, action = fetch.fetch_one(config, config.datasets[0], entry, offline=True)
    assert action == "verified"
    assert again == entry


def test_tampered_archive_fails_and_is_not_overwritten(sandbox, monkeypatch):
    root, config = sandbox
    good = make_zip({"events.json": b'{"EventID":1}\n'})
    served = {config.url("datasets/a/host/a.zip"): good,
              config.url("datasets/atomic/_metadata/SDWIN-201018195009.yaml"): b"id: x\n"}
    monkeypatch.setattr(fetch, "download", lambda url: served[url])
    entry, _ = fetch.fetch_one(config, config.datasets[0], None, offline=False)

    archive_path = root / "data" / "raw" / "SDWIN-201018195009" / "a.zip"
    tampered = make_zip({"events.json": b'{"EventID":4688}\n'})
    archive_path.write_bytes(tampered)

    with pytest.raises(fetch.IntegrityError, match="archive SHA-256 mismatch"):
        fetch.fetch_one(config, config.datasets[0], entry, offline=True)
    assert archive_path.read_bytes() == tampered   # evidence left in place for inspection


def test_manifest_is_deterministic(tmp_path):
    manifest = {"source": {"commit": COMMIT}, "datasets": {"b": {"x": 1}, "a": {"y": 2}}}
    first, second = tmp_path / "m1.json", tmp_path / "m2.json"
    fetch.write_manifest(manifest, first)
    fetch.write_manifest(dict(reversed(list(manifest.items()))), second)
    assert first.read_bytes() == second.read_bytes()
    assert b"\r\n" not in first.read_bytes()