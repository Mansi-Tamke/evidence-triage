"""Download the pinned source datasets and record their checksums.

Run with:
  python -m corpus fetch            download anything missing, verify everything
  python -m corpus fetch --offline  verify files already on disk, never touch the network

Integrity model ("trust on first use, then lock"):
  - the first successful download of a file records its SHA-256 in data/manifest-raw.json;
  - every later run must reproduce exactly that hash, otherwise the run FAILS and nothing is overwritten;
  - the manifest is committed to Git, so a changed upstream file can never slip in unnoticed.

Exit codes: 0 ok, 1 integrity failure, 2 configuration error, 3 network error.
"""

from __future__ import annotations

import hashlib
import io
import json
import re
import time
import tomllib
import urllib.error
import urllib.request
import zipfile
from dataclasses import dataclass
from pathlib import Path, PurePosixPath

PROJECT_ROOT = Path(__file__).resolve().parent.parent
CONFIG_PATH = PROJECT_ROOT / "data" / "datasets.toml"
MANIFEST_PATH = PROJECT_ROOT / "data" / "manifest-raw.json"
METADATA_DIR = PROJECT_ROOT / "data" / "metadata"
RAW_DIR = PROJECT_ROOT / "data" / "raw"

RAW_URL = "https://raw.githubusercontent.com/{repo}/{commit}/{path}"
COMMIT_PATTERN = re.compile(r"^[0-9a-f]{40}$")
DATASET_ID_PATTERN = re.compile(r"^SDWIN-[0-9]{12}$")
MAX_UNCOMPRESSED_BYTES = 500 * 1024 * 1024   # zip-bomb guard
TIMEOUT_SECONDS = 60
RETRIES = 3

EXIT_OK, EXIT_INTEGRITY, EXIT_CONFIG, EXIT_NETWORK = 0, 1, 2, 3


class ConfigError(Exception):
    pass


class IntegrityError(Exception):
    pass


class NetworkError(Exception):
    pass


@dataclass(frozen=True)
class Dataset:
    id: str
    title: str
    technique: str
    host_file: str


@dataclass(frozen=True)
class Config:
    repo: str
    commit: str
    license: str
    datasets: tuple[Dataset, ...]

    def url(self, path: str) -> str:
        return RAW_URL.format(repo=self.repo, commit=self.commit, path=path)


# ---- configuration -----------------------------------------------------------

def _safe_repo_path(path: str) -> str:
    p = PurePosixPath(path)
    if p.is_absolute() or ".." in p.parts or not path.startswith("datasets/"):
        raise ConfigError(f"unsafe or unexpected repository path: {path!r}")
    return path


def load_config(path: Path = CONFIG_PATH) -> Config:
    if not path.is_file():
        raise ConfigError(f"config not found: {path}")
    if path.stat().st_size == 0:
        raise ConfigError(f"config is empty (0 bytes): {path}")
    with path.open("rb") as fh:
        raw = tomllib.load(fh)

    source = raw.get("source", {})
    commit = source.get("commit", "")
    if not COMMIT_PATTERN.fullmatch(commit):
        raise ConfigError("source.commit must be a full 40-character commit hash, never a branch name")

    datasets: list[Dataset] = []
    seen: set[str] = set()
    for entry in raw.get("dataset", []):
        ds = Dataset(entry["id"], entry["title"], entry["technique"], _safe_repo_path(entry["host_file"]))
        if not DATASET_ID_PATTERN.fullmatch(ds.id):
            raise ConfigError(f"bad dataset id: {ds.id!r}")
        if ds.id in seen:
            raise ConfigError(f"duplicate dataset id: {ds.id}")
        seen.add(ds.id)
        datasets.append(ds)
    if not datasets:
        raise ConfigError("no [[dataset]] entries in config")

    return Config(source["repo"], commit, source.get("license", "unknown"), tuple(datasets))


# ---- primitives --------------------------------------------------------------

def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def download(url: str) -> bytes:
    request = urllib.request.Request(url, headers={"User-Agent": "evidence-triage-corpus/0.1"})
    last_error: Exception | None = None
    for attempt in range(1, RETRIES + 1):
        try:
            with urllib.request.urlopen(request, timeout=TIMEOUT_SECONDS) as response:
                return response.read()
        except urllib.error.HTTPError as exc:
            if 400 <= exc.code < 500:
                raise NetworkError(f"HTTP {exc.code} for {url}") from exc
            last_error = exc
        except (urllib.error.URLError, TimeoutError, ConnectionError) as exc:
            last_error = exc
        time.sleep(2 * attempt)
    raise NetworkError(f"failed after {RETRIES} attempts: {url} ({last_error})")


def safe_members(archive: zipfile.ZipFile) -> list[zipfile.ZipInfo]:
    """Reject anything that could write outside the target folder or exhaust the disk."""
    members, total = [], 0
    for info in archive.infolist():
        if info.is_dir():
            continue
        name = PurePosixPath(info.filename.replace("\\", "/"))
        if name.is_absolute() or ".." in name.parts or ":" in info.filename:
            raise IntegrityError(f"unsafe path inside archive: {info.filename!r}")
        if name.suffix.lower() != ".json":
            raise IntegrityError(f"unexpected non-JSON file inside archive: {info.filename!r}")
        total += info.file_size
        if total > MAX_UNCOMPRESSED_BYTES:
            raise IntegrityError("archive expands beyond the size limit")
        members.append(info)
    if not members:
        raise IntegrityError("archive contains no JSON files")
    return members


def _check_hash(kind: str, dataset_id: str, actual: str, expected: str | None) -> None:
    if expected is not None and actual != expected:
        raise IntegrityError(
            f"{dataset_id}: {kind} SHA-256 mismatch\n"
            f"    expected {expected}\n    actual   {actual}\n"
            "    The file differs from the one recorded in the manifest. Nothing was overwritten."
        )


def _write_bytes(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)


# ---- one dataset -------------------------------------------------------------

def fetch_one(config: Config, ds: Dataset, locked: dict | None, offline: bool) -> tuple[dict, str]:
    """Returns (manifest entry, action) where action is 'downloaded' or 'verified'."""
    archive_name = PurePosixPath(ds.host_file).name
    archive_path = RAW_DIR / ds.id / archive_name
    metadata_repo_path = f"datasets/atomic/_metadata/{ds.id}.yaml"
    metadata_path = METADATA_DIR / f"{ds.id}.yaml"
    locked = locked or {}
    action = "verified"

    # metadata YAML (small, committed to Git: it is the labelling evidence for rule R1)
    if metadata_path.is_file():
        metadata = metadata_path.read_bytes()
    elif offline:
        raise IntegrityError(f"{ds.id}: metadata missing on disk and --offline was given")
    else:
        metadata = download(config.url(metadata_repo_path))
        action = "downloaded"
    _check_hash("metadata", ds.id, sha256_bytes(metadata), locked.get("metadata", {}).get("sha256"))

    # host archive (large, git-ignored: re-downloadable and checksummed instead)
    if archive_path.is_file():
        archive_bytes = archive_path.read_bytes()
    elif offline:
        raise IntegrityError(f"{ds.id}: archive missing on disk and --offline was given")
    else:
        archive_bytes = download(config.url(ds.host_file))
        action = "downloaded"
    _check_hash("archive", ds.id, sha256_bytes(archive_bytes), locked.get("archive", {}).get("sha256"))

    # extract and hash every member
    members_out = []
    with zipfile.ZipFile(io.BytesIO(archive_bytes)) as archive:
        for info in safe_members(archive):
            data = archive.read(info)
            members_out.append({
                "name": PurePosixPath(info.filename.replace("\\", "/")).name,
                "sha256": sha256_bytes(data),
                "bytes": len(data),
                "events": sum(1 for line in data.splitlines() if line.strip()),
            })
            member_path = RAW_DIR / ds.id / members_out[-1]["name"]
            if not member_path.is_file() or sha256_bytes(member_path.read_bytes()) != members_out[-1]["sha256"]:
                _write_bytes(member_path, data)

    locked_members = {m["name"]: m["sha256"] for m in locked.get("members", [])}
    for member in members_out:
        if member["name"] in locked_members:
            _check_hash(f"member {member['name']}", ds.id, member["sha256"], locked_members[member["name"]])

    # only write to disk once every hash has passed
    _write_bytes(metadata_path, metadata)
    _write_bytes(archive_path, archive_bytes)

    entry = {
        "title": ds.title,
        "technique": ds.technique,
        "metadata": {
            "path": metadata_path.relative_to(PROJECT_ROOT).as_posix(),
            "url": config.url(metadata_repo_path),
            "sha256": sha256_bytes(metadata),
            "bytes": len(metadata),
        },
        "archive": {
            "path": archive_path.relative_to(PROJECT_ROOT).as_posix(),
            "url": config.url(ds.host_file),
            "sha256": sha256_bytes(archive_bytes),
            "bytes": len(archive_bytes),
        },
        "members": sorted(members_out, key=lambda m: m["name"]),
    }
    return entry, action


# ---- manifest ----------------------------------------------------------------

def load_manifest(path: Path = MANIFEST_PATH) -> dict:
    if not path.is_file():
        return {}
    return json.loads(path.read_text(encoding="utf-8"))


def write_manifest(manifest: dict, path: Path = MANIFEST_PATH) -> None:
    # Deterministic output: no timestamps, sorted keys, LF endings.
    # Re-running on unchanged data produces a byte-identical file, so `git diff` stays empty.
    text = json.dumps(manifest, indent=2, sort_keys=True, ensure_ascii=True) + "\n"
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8", newline="\n") as fh:
        fh.write(text)


# ---- command -----------------------------------------------------------------

def run(offline: bool = False) -> int:
    try:
        config = load_config()
    except (ConfigError, KeyError, tomllib.TOMLDecodeError) as exc:
        print(f"[FAIL] configuration: {exc}")
        return EXIT_CONFIG

    previous = load_manifest()
    if previous and previous.get("source", {}).get("commit") not in (None, config.commit):
        print("[FAIL] data/datasets.toml pins a different commit than data/manifest-raw.json")
        print("       Changing the pinned commit is a deliberate decision: delete the manifest to re-lock.")
        return EXIT_INTEGRITY
    locked_datasets = previous.get("datasets", {})

    mode = "offline verification" if offline else "fetch + verify"
    print(f"corpus fetch ({mode})  source: {config.repo}@{config.commit[:12]}  datasets: {len(config.datasets)}")

    entries: dict[str, dict] = {}
    failures = 0
    for ds in config.datasets:
        try:
            entry, action = fetch_one(config, ds, locked_datasets.get(ds.id), offline)
        except IntegrityError as exc:
            print(f"  [FAIL] {exc}")
            failures += 1
            continue
        except NetworkError as exc:
            print(f"  [FAIL] {ds.id}: network error: {exc}")
            return EXIT_NETWORK
        entries[ds.id] = entry
        events = sum(m["events"] for m in entry["members"])
        state = "LOCKED" if ds.id in locked_datasets else "NEW   "
        print(f"  [ OK ] {ds.id}  {state}  {action:<10}  {entry['archive']['bytes']:>9,} B  "
              f"sha256 {entry['archive']['sha256'][:12]}  {events:>7,} events  {ds.technique}")

    dropped = sorted(set(locked_datasets) - {ds.id for ds in config.datasets})
    if failures:
        print(f"RESULT: {failures} dataset(s) failed integrity checks. Manifest NOT updated.")
        return EXIT_INTEGRITY

    manifest = {
        "source": {"repo": config.repo, "commit": config.commit, "license": config.license},
        "datasets": entries,
    }
    write_manifest(manifest)
    total_events = sum(m["events"] for e in entries.values() for m in e["members"])
    total_bytes = sum(e["archive"]["bytes"] for e in entries.values())
    print(f"RESULT: {len(entries)} datasets OK, {total_bytes:,} bytes of archives, {total_events:,} events")
    if dropped:
        print(f"NOTE:   removed from config since last lock: {', '.join(dropped)}")
    print(f"        manifest: {MANIFEST_PATH.relative_to(PROJECT_ROOT).as_posix()}")
    return EXIT_OK