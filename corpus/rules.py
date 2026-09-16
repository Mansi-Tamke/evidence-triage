"""Download the pinned Sigma rule release, lock its checksum, and apply the selection policy.

Run with:
  python -m corpus rules            download if missing, verify, select, write the selected-rule list
  python -m corpus rules --offline  same, but never touch the network

Outputs (both committed to Git):
  data/manifest-rules.json  SHA-256 of the release asset (trust on first use, then locked)
  data/rules-selected.json  every selected rule with its id, title, level, status, path and SHA-256,
                            plus a count of every rule excluded and why

Exit codes: 0 ok, 1 integrity failure, 2 configuration error, 3 network error.
"""

from __future__ import annotations

import io
import tomllib
import zipfile
from collections import Counter
from dataclasses import dataclass
from pathlib import Path

from sigma.backends.sqlite import sqliteBackend
from sigma.collection import SigmaCollection
from sigma.pipelines.sysmon import sysmon_pipeline
from sigma.pipelines.windows import windows_logsource_pipeline
from sigma.rule import SigmaRule

from corpus.fetch import (
    EXIT_CONFIG, EXIT_INTEGRITY, EXIT_NETWORK, EXIT_OK,
    ConfigError, IntegrityError, NetworkError,
    download, load_manifest, sha256_bytes, write_manifest,
)

PROJECT_ROOT = Path(__file__).resolve().parent.parent
CONFIG_PATH = PROJECT_ROOT / "data" / "sigma.toml"
MANIFEST_PATH = PROJECT_ROOT / "data" / "manifest-rules.json"
SELECTED_PATH = PROJECT_ROOT / "data" / "rules-selected.json"
ASSET_DIR = PROJECT_ROOT / "data" / "raw" / "sigma"

LEVEL_ORDER = {"informational": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}


@dataclass(frozen=True)
class SigmaConfig:
    tag: str
    asset: str
    url: str
    license: str
    path_prefix: str
    statuses: tuple[str, ...]
    min_level: str


@dataclass(frozen=True)
class SelectedRule:
    rule: SigmaRule
    path: str
    sha256: str
    query: str


def load_config(path: Path = CONFIG_PATH) -> SigmaConfig:
    if not path.is_file() or path.stat().st_size == 0:
        raise ConfigError(f"config missing or empty: {path}")
    with path.open("rb") as fh:
        raw = tomllib.load(fh)
    release, selection = raw["release"], raw["selection"]
    if release["tag"] not in release["url"]:
        raise ConfigError("release.url must contain the pinned release.tag")
    if selection["min_level"] not in LEVEL_ORDER:
        raise ConfigError(f"selection.min_level must be one of {list(LEVEL_ORDER)}")
    return SigmaConfig(
        tag=release["tag"], asset=release["asset"], url=release["url"], license=release["license"],
        path_prefix=selection["path_prefix"], statuses=tuple(s.lower() for s in selection["statuses"]),
        min_level=selection["min_level"],
    )


def obtain_asset(config: SigmaConfig, offline: bool) -> tuple[bytes, str]:
    """Return (asset bytes, action). Fails if the bytes differ from the locked hash."""
    asset_path = ASSET_DIR / config.asset
    locked = load_manifest(MANIFEST_PATH)
    if locked and locked.get("tag") != config.tag:
        raise IntegrityError("data/sigma.toml pins a different tag than data/manifest-rules.json")

    if asset_path.is_file():
        data, action = asset_path.read_bytes(), "verified"
    elif offline:
        raise IntegrityError(f"{asset_path} missing and --offline was given")
    else:
        data, action = download(config.url), "downloaded"

    actual, expected = sha256_bytes(data), locked.get("sha256")
    if expected is not None and actual != expected:
        raise IntegrityError(f"rule asset SHA-256 mismatch\n    expected {expected}\n    actual   {actual}")

    asset_path.parent.mkdir(parents=True, exist_ok=True)
    asset_path.write_bytes(data)
    write_manifest({"tag": config.tag, "asset": config.asset, "url": config.url,
                    "license": config.license, "sha256": actual, "bytes": len(data)}, MANIFEST_PATH)
    return data, action


def make_backend() -> sqliteBackend:
    """Sysmon pipeline first (maps categories like process_creation to Channel + EventID),
    then the generic Windows pipeline (maps services like security, system, powershell)."""
    return sqliteBackend(sysmon_pipeline() + windows_logsource_pipeline(), collect_errors=True)


def _name(value) -> str:
    return value.name.lower() if value is not None else "none"


def select_rules(asset: bytes, config: SigmaConfig) -> tuple[list[SelectedRule], Counter]:
    """Apply the selection policy. Every excluded rule is counted under a named reason."""
    backend = make_backend()
    min_rank = LEVEL_ORDER[config.min_level]
    selected: list[SelectedRule] = []
    excluded: Counter = Counter()

    with zipfile.ZipFile(io.BytesIO(asset)) as archive:
        names = sorted(n for n in archive.namelist() if n.startswith(config.path_prefix) and n.endswith(".yml"))
        for name in names:
            text = archive.read(name)
            try:
                rules = SigmaCollection.from_yaml(text.decode("utf-8")).rules
            except Exception:
                excluded["parse error"] += 1
                continue
            for rule in rules:
                if _name(rule.status) not in config.statuses:
                    excluded[f"status {_name(rule.status)}"] += 1
                    continue
                if LEVEL_ORDER.get(_name(rule.level), -1) < min_rank:
                    excluded[f"level {_name(rule.level)}"] += 1
                    continue
                try:
                    queries = backend.convert_rule(rule)
                except Exception:
                    excluded["conversion error"] += 1
                    continue
                if not queries or not isinstance(queries[0], str):
                    excluded["no query produced"] += 1
                    continue
                query = queries[0]
                # Guard: a query with no Channel/EventID condition would run against EVERY event
                # and raise nonsense alerts. Its log source is not mapped by the pipelines.
                if "Channel" not in query and "EventID" not in query:
                    excluded["log source not mapped"] += 1
                    continue
                selected.append(SelectedRule(rule, name, sha256_bytes(text), query))

    selected.sort(key=lambda s: str(s.rule.id))
    return selected, excluded


def write_selected(selected: list[SelectedRule], excluded: Counter, config: SigmaConfig) -> None:
    document = {
        "release": {"tag": config.tag, "license": config.license},
        "policy": {"path_prefix": config.path_prefix, "statuses": list(config.statuses),
                   "min_level": config.min_level},
        "counts": {"selected": len(selected), "excluded": dict(sorted(excluded.items()))},
        "rules": [
            {"id": str(s.rule.id), "title": s.rule.title, "level": _name(s.rule.level),
             "status": _name(s.rule.status), "path": s.path, "sha256": s.sha256}
            for s in selected
        ],
    }
    write_manifest(document, SELECTED_PATH)


def run(offline: bool = False) -> int:
    try:
        config = load_config()
    except (ConfigError, KeyError, tomllib.TOMLDecodeError) as exc:
        print(f"[FAIL] configuration: {exc}")
        return EXIT_CONFIG
    try:
        asset, action = obtain_asset(config, offline)
    except IntegrityError as exc:
        print(f"[FAIL] {exc}")
        return EXIT_INTEGRITY
    except NetworkError as exc:
        print(f"[FAIL] network error: {exc}")
        return EXIT_NETWORK

    print(f"corpus rules  release: {config.tag}  asset: {config.asset}  {action}  "
          f"{len(asset):,} B  sha256 {sha256_bytes(asset)[:12]}")
    print("  converting rules (takes about 20-60 seconds)...")
    selected, excluded = select_rules(asset, config)
    write_selected(selected, excluded, config)

    total = len(selected) + sum(excluded.values())
    print(f"  rules under {config.path_prefix:<16} {total:>5}")
    for reason, count in sorted(excluded.items(), key=lambda kv: -kv[1]):
        print(f"    excluded: {reason:<28} {count:>5}")
    levels = Counter(_name(s.rule.level) for s in selected)
    print(f"  selected                        {len(selected):>5}   "
          + "  ".join(f"{lv} {levels[lv]}" for lv in LEVEL_ORDER if levels[lv]))
    print(f"RESULT: {len(selected)} rules selected  ->  {SELECTED_PATH.relative_to(PROJECT_ROOT).as_posix()}")
    return EXIT_OK