"""Pinned reference data: the only thing besides the alert that enrichment may read.

Rule D4 of docs/evidence-spec.md says every input other than the alert is a file
under data/ whose SHA-256 is recorded in a manifest. This module is how that
works in practice.

A **namespace** is one reference file, addressed as `ref.<namespace>.<path>` from
an assertion. Each is produced by a named builder from inputs that are themselves
pinned, and the result is recorded in data/manifest-enrich.json with its hash,
its size, its entry count, and the hash of everything it was built from.

Two properties are deliberate:

  Built, not fetched at use time. Enrichment reads the built file, never the
  source archive. A bundle build therefore cannot depend on a 3,300-member zip
  being walked in the same order twice (rule D5).

  Verified on load. The Store re-hashes a namespace file the first time it is
  read and refuses it if the manifest disagrees. A reference file edited by hand
  cannot quietly change what the model was told.

FORM ON DISK. Reference files are written in the project's canonical JSON form -
sorted keys, no whitespace, ASCII - and with LF line endings, explicitly. On
Windows a text-mode write would insert CR bytes and change the hash, which would
look like tampering.

WHITESPACE IN REFERENCE TEXT. Rule descriptions and false-positive notes are
folded to single lines (runs of whitespace collapsed to one space). They exist to
be quoted inside evidence statements, which are single-line by construction. This
is the one place a value is normalised; it does not apply to event fields, which
are never rewritten (see enrich/fields.py).
"""

from __future__ import annotations

import hashlib
import json
import zipfile
from typing import Any, Callable, NamedTuple

from enrich import baseline, canon, paths
from enrich.evaluate import NOT_FOUND, Resolution, step

MANIFEST_VERSION = "1"


class BuilderSpec(NamedTuple):
    name: str
    version: int
    build: Callable[[], dict[str, Any]]
    describes: str


# --------------------------------------------------------------------------- #
# On-disk helpers
# --------------------------------------------------------------------------- #

def _sha256_file(path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for block in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def _write_canonical(path, document: dict[str, Any]) -> tuple[str, int]:
    """Write a reference file in canonical form with LF endings. Returns hash, bytes."""
    payload = canon.canonical_bytes(document)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(payload)
    return hashlib.sha256(payload).hexdigest(), len(payload)


def _write_manifest(manifest: dict[str, Any]) -> None:
    text = json.dumps(manifest, sort_keys=True, indent=2, ensure_ascii=True) + "\n"
    paths.MANIFEST_ENRICH.write_bytes(text.encode("ascii"))


def read_manifest() -> dict[str, Any]:
    if not paths.MANIFEST_ENRICH.is_file():
        return {"manifest_version": MANIFEST_VERSION, "namespaces": {}}
    return json.loads(paths.MANIFEST_ENRICH.read_text(encoding="utf-8"))


def fold(value: Any) -> str:
    """Collapse any run of whitespace to one space. See the module docstring."""
    return " ".join(str(value).split())


# --------------------------------------------------------------------------- #
# The store
# --------------------------------------------------------------------------- #

class Store:
    """Reads built reference files, verifying each against the manifest on first use."""

    def __init__(self, manifest: dict[str, Any] | None = None) -> None:
        self._manifest = manifest if manifest is not None else read_manifest()
        self._loaded: dict[str, dict[str, Any]] = {}

    # -- ReferenceStore protocol ------------------------------------------- #

    def namespaces(self) -> tuple[str, ...]:
        return tuple(sorted(self._manifest.get("namespaces", {})))

    def input_path(self, namespace: str) -> str:
        entry = self._entry(namespace)
        return entry["path"]

    def lookup(self, namespace: str, path: tuple[str, ...]) -> Resolution:
        if not path or namespace not in self._manifest.get("namespaces", {}):
            return NOT_FOUND
        current: Any = self._entries(namespace)
        for segment in path:
            # The same stepping function the assertion evaluator uses, so a subject
            # that resolves here resolves identically when Module 4 re-checks it.
            found = step(current, segment)
            if not found.found:
                return NOT_FOUND
            current = found.value
        return Resolution(current, True)

    # -- internals --------------------------------------------------------- #

    def _entry(self, namespace: str) -> dict[str, Any]:
        entry = self._manifest.get("namespaces", {}).get(namespace)
        if entry is None:
            raise KeyError(f"reference namespace {namespace!r} is not in "
                           f"{paths.relative(paths.MANIFEST_ENRICH)}; "
                           "run python -m enrich refs")
        return entry

    def _entries(self, namespace: str) -> dict[str, Any]:
        if namespace not in self._loaded:
            entry = self._entry(namespace)
            path = paths.PROJECT_ROOT / entry["path"]
            if not path.is_file():
                raise FileNotFoundError(f"{entry['path']} is missing; run python -m enrich refs")
            actual = _sha256_file(path)
            if actual != entry["sha256"]:
                raise ValueError(
                    f"{entry['path']} does not match the manifest: expected "
                    f"{entry['sha256'][:16]}..., found {actual[:16]}... - the file has been "
                    "changed since it was built; rebuild with python -m enrich refs")
            document = json.loads(path.read_text(encoding="ascii"))
            self._loaded[namespace] = document.get("entries", {})
        return self._loaded[namespace]

    def entry_count(self, namespace: str) -> int:
        return len(self._entries(namespace))


# --------------------------------------------------------------------------- #
# Builder: rules
# --------------------------------------------------------------------------- #

def build_rules() -> dict[str, Any]:
    """Per-rule metadata from the pinned SigmaHQ release.

    Every rule body is verified against the sha256 that step 1.6a recorded for it
    in data/rules-selected.json, so an altered archive member cannot become
    evidence. The rule's own `detection` block is deliberately not extracted:
    enrichment states what the rule is for and how much its author trusts it, not
    how it matches.
    """
    import yaml  # imported here so `enrich check` works without PyYAML installed

    catalogue = json.loads(paths.RULES_SELECTED.read_text(encoding="utf-8"))
    selected = catalogue["rules"]
    entries: dict[str, Any] = {}
    mismatched: list[str] = []

    with zipfile.ZipFile(paths.SIGMA_ZIP) as archive:
        members = set(archive.namelist())
        for rule in sorted(selected, key=lambda r: r["id"]):
            member = rule["path"]
            if member not in members:
                mismatched.append(f"{rule['id']}: {member} is not in the archive")
                continue
            raw = archive.read(member)
            actual = hashlib.sha256(raw).hexdigest()
            if actual != rule["sha256"]:
                mismatched.append(f"{rule['id']}: {member} hashes {actual[:12]}..., "
                                  f"catalogue says {rule['sha256'][:12]}...")
                continue
            body = yaml.safe_load(raw.decode("utf-8"))
            logsource = body.get("logsource") or {}
            entries[rule["id"]] = {
                "title": fold(body.get("title", rule["title"])),
                "description": fold(body.get("description", "")),
                "level": body.get("level", rule["level"]),
                "status": body.get("status", rule["status"]),
                "author": fold(body.get("author", "")),
                "date": str(body.get("date", "")),
                "tags": [str(tag) for tag in (body.get("tags") or [])],
                "falsepositives": [fold(note) for note in (body.get("falsepositives") or [])],
                "references": [str(ref) for ref in (body.get("references") or [])],
                "logsource_category": str(logsource.get("category", "")),
                "logsource_product": str(logsource.get("product", "")),
                "logsource_service": str(logsource.get("service", "")),
                "path": member,
            }

    if mismatched:
        raise ValueError("rule bodies do not match the pinned catalogue:\n  "
                         + "\n  ".join(mismatched[:10]))

    return {
        "namespace": "rules",
        "builder_version": 1,
        "release_tag": catalogue.get("release", {}).get("tag", ""),
        "built_from": [
            {"path": paths.relative(paths.SIGMA_ZIP), "sha256": _sha256_file(paths.SIGMA_ZIP)},
            {"path": paths.relative(paths.RULES_SELECTED),
             "sha256": _sha256_file(paths.RULES_SELECTED)},
        ],
        "entries": entries,
    }


# --------------------------------------------------------------------------- #
# Builder: attack
# --------------------------------------------------------------------------- #

def attack_key(external_id: str) -> str:
    """T1218.010 -> T1218_010. A dot is only ever a path separator in a subject."""
    return external_id.strip().upper().replace(".", "_")


def _external_id(obj: dict[str, Any]) -> tuple[str, str]:
    for reference in obj.get("external_references", []):
        if reference.get("source_name") == "mitre-attack":
            return reference.get("external_id", ""), reference.get("url", "")
    return "", ""


def _fetch_attack_asset(release: dict[str, Any]):
    """Download the declared bundle once, then pin it. Verify it on every later run.

    This is the only network access anywhere in Module 2, it happens at build time,
    and it never happens again once the asset is on disk. Enrichment itself is
    offline by construction (docs/evidence-spec.md, rule 2.2).
    """
    asset = paths.ATTACK_DIR / release["asset"]
    if not asset.is_file():
        import urllib.request

        url = release["url"]
        print(f"  downloading {release['name']} {release['version']}")
        print(f"    from {url}")
        paths.ATTACK_DIR.mkdir(parents=True, exist_ok=True)
        with urllib.request.urlopen(url, timeout=300) as response, asset.open("wb") as handle:
            while True:
                block = response.read(1024 * 1024)
                if not block:
                    break
                handle.write(block)

    actual = _sha256_file(asset)
    size = asset.stat().st_size

    if paths.MANIFEST_ATTACK.is_file():
        pinned = json.loads(paths.MANIFEST_ATTACK.read_text(encoding="utf-8"))
        if pinned.get("sha256") != actual:
            raise ValueError(
                f"{paths.relative(asset)} does not match the pin in "
                f"{paths.relative(paths.MANIFEST_ATTACK)}: expected "
                f"{pinned.get('sha256', '')[:16]}..., found {actual[:16]}... - delete the asset "
                "to re-download, and say so in the datasheet if the pin is changed")
    else:
        pin = {"asset": release["asset"], "bytes": size, "license": release["license"],
               "released": release.get("released", ""), "sha256": actual,
               "url": release["url"], "version": release["version"]}
        text = json.dumps(pin, sort_keys=True, indent=2, ensure_ascii=True) + "\n"
        paths.MANIFEST_ATTACK.write_bytes(text.encode("ascii"))
        print(f"    pinned {size:,} bytes as {actual[:16]}... in "
              f"{paths.relative(paths.MANIFEST_ATTACK)}")

    return asset, actual


def build_attack() -> dict[str, Any]:
    """Technique, tactic and software names from the pinned ATT&CK release.

    Three tables, because a Sigma tag can be any of three things:

        techniques  attack.t1218.010  -> T1218_010
        tactics     attack.stealth    -> stealth
        software    attack.s0190      -> S0190

    A sub-technique's STIX `name` is only its own last part ("Regsvr32"), so
    `full_name` joins it to its parent ("System Binary Proxy Execution: Regsvr32").
    A model reading the short form alone loses what the technique is a variant of.

    Technique descriptions are deliberately not extracted: they run to paragraphs,
    and the description that explains THIS alert is the rule's own (K1).
    """
    import tomllib

    declaration = tomllib.loads(paths.ATTACK_TOML.read_text(encoding="utf-8"))
    release = declaration["release"]
    asset, asset_sha256 = _fetch_attack_asset(release)

    bundle = json.loads(asset.read_text(encoding="utf-8"))
    objects = bundle.get("objects", [])

    tactics: dict[str, Any] = {}
    for obj in objects:
        if obj.get("type") != "x-mitre-tactic":
            continue
        shortname = obj.get("x_mitre_shortname", "")
        if not shortname:
            continue
        tactic_id, url = _external_id(obj)
        tactics[shortname] = {"id": tactic_id, "name": fold(obj.get("name", "")), "url": url}

    # Techniques in two passes: parents first, so a sub-technique can name its parent.
    raw_techniques: dict[str, dict[str, Any]] = {}
    for obj in objects:
        if obj.get("type") != "attack-pattern":
            continue
        external_id, url = _external_id(obj)
        if not external_id:
            continue
        candidate = {
            "id": external_id,
            "name": fold(obj.get("name", "")),
            "tactics": sorted({phase.get("phase_name", "")
                               for phase in obj.get("kill_chain_phases", [])
                               if phase.get("phase_name")}),
            "is_subtechnique": bool(obj.get("x_mitre_is_subtechnique", False)),
            "deprecated": bool(obj.get("x_mitre_deprecated", False)),
            "revoked": bool(obj.get("revoked", False)),
            "url": url,
        }
        existing = raw_techniques.get(external_id)
        # Prefer a live object over a revoked or deprecated duplicate of the same id.
        if existing is None or (
                (existing["revoked"] or existing["deprecated"])
                and not (candidate["revoked"] or candidate["deprecated"])):
            raw_techniques[external_id] = candidate

    techniques: dict[str, Any] = {}
    for external_id, entry in sorted(raw_techniques.items()):
        parent_id = external_id.split(".")[0] if "." in external_id else ""
        parent = raw_techniques.get(parent_id, {}) if parent_id else {}
        full_name = (f"{parent['name']}: {entry['name']}"
                     if parent.get("name") else entry["name"])
        techniques[attack_key(external_id)] = {
            **entry,
            "full_name": full_name,
            "parent": parent_id,
            "tactic_names": [tactics[short]["name"] for short in entry["tactics"]
                             if short in tactics],
        }

    software: dict[str, Any] = {}
    for obj in objects:
        if obj.get("type") not in ("malware", "tool"):
            continue
        external_id, url = _external_id(obj)
        if not external_id:
            continue
        software[attack_key(external_id)] = {
            "id": external_id,
            "name": fold(obj.get("name", "")),
            "kind": obj.get("type"),
            "deprecated": bool(obj.get("x_mitre_deprecated", False)),
            "revoked": bool(obj.get("revoked", False)),
            "url": url,
        }

    return {
        "namespace": "attack",
        "builder_version": 1,
        "release_version": release["version"],
        "release_license": release["license"],
        "built_from": [
            {"path": paths.relative(asset), "sha256": asset_sha256},
            {"path": paths.relative(paths.ATTACK_TOML), "sha256": _sha256_file(paths.ATTACK_TOML)},
        ],
        "entry_count": len(techniques) + len(tactics) + len(software),
        "entries": {
            "techniques": techniques,
            "tactics": tactics,
            "software": software,
        },
    }


# --------------------------------------------------------------------------- #
# Builder: baseline
# --------------------------------------------------------------------------- #

def build_baseline() -> dict[str, Any]:
    """The prevalence and host index, from enrich/baseline.py.

    The heavy pass over 83,966 events lives in its own stdlib-only module, so this
    is a one-line delegation. The reason it is separate is stated there: no
    pydantic, no models, nothing that a 15-file data walk should have to import.
    """
    return baseline.build()


BUILDERS: dict[str, BuilderSpec] = {
    "rules": BuilderSpec("rules", 1, build_rules,
                         "what each pinned Sigma rule detects, and its author's caveats"),
    "attack": BuilderSpec("attack", 1, build_attack,
                          "readable names for the ATT&CK techniques, tactics and software "
                          "a rule's tags claim"),
    "baseline": BuilderSpec("baseline", baseline.BUILDER_VERSION, build_baseline,
                            "what is demonstrably widespread across the pinned recordings, "
                            "and what each host is observed to log"),
}


# --------------------------------------------------------------------------- #
# Commands
# --------------------------------------------------------------------------- #

def build(only: list[str] | None = None) -> int:
    wanted = list(BUILDERS) if not only else only
    unknown = [name for name in wanted if name not in BUILDERS]
    if unknown:
        print(f"unknown namespace(s): {', '.join(unknown)}")
        print(f"available: {', '.join(sorted(BUILDERS))}")
        return 2

    manifest = read_manifest()
    manifest.setdefault("manifest_version", MANIFEST_VERSION)
    manifest.setdefault("namespaces", {})

    print(f"building reference data into {paths.relative(paths.REFERENCE)}/")
    for name in wanted:
        spec = BUILDERS[name]
        document = spec.build()
        path = paths.REFERENCE / f"{name}.json"
        sha256, size = _write_canonical(path, document)
        # A builder whose entries are grouped into tables declares its own count,
        # so the manifest reports leaves rather than the number of tables.
        count = document.get("entry_count", len(document.get("entries", {})))
        manifest["namespaces"][name] = {
            "path": paths.relative(path),
            "sha256": sha256,
            "bytes": size,
            "entries": count,
            "builder_version": spec.version,
            "built_from": document.get("built_from", []),
            "describes": spec.describes,
        }
        print(f"  [built] {name:10s} {count:6,} entries  "
              f"{size:9,} bytes  {sha256[:16]}...")

    _write_manifest(manifest)
    print(f"manifest: {paths.relative(paths.MANIFEST_ENRICH)} "
          f"({len(manifest['namespaces'])} namespace(s))")
    return 0


def verify() -> int:
    manifest = read_manifest()
    declared = manifest.get("namespaces", {})
    if not declared:
        print(f"{paths.relative(paths.MANIFEST_ENRICH)} declares no namespaces - "
              "run python -m enrich refs")
        return 1

    print(f"verifying reference data against {paths.relative(paths.MANIFEST_ENRICH)}")
    failed = 0
    for name in sorted(declared):
        entry = declared[name]
        path = paths.PROJECT_ROOT / entry["path"]
        if not path.is_file():
            print(f"  [FAIL] {name:10s} {entry['path']} is MISSING")
            failed += 1
            continue
        actual = _sha256_file(path)
        if actual != entry["sha256"]:
            print(f"  [FAIL] {name:10s} hash {actual[:16]}... != "
                  f"declared {entry['sha256'][:16]}...")
            failed += 1
            continue
        for source in entry.get("built_from", []):
            source_path = paths.PROJECT_ROOT / source["path"]
            if not source_path.is_file():
                print(f"  [FAIL] {name:10s} source {source['path']} is MISSING")
                failed += 1
                break
            if _sha256_file(source_path) != source["sha256"]:
                print(f"  [FAIL] {name:10s} source {source['path']} has changed since "
                      "this namespace was built")
                failed += 1
                break
        else:
            print(f"  [ OK ] {name:10s} {entry['entries']:6,} entries  "
                  f"{entry['bytes']:9,} bytes  builder v{entry['builder_version']}")

    if failed:
        print(f"RESULT: {failed} namespace(s) failed verification")
        return 1
    print(f"RESULT: all {len(declared)} namespace(s) verified")
    return 0


def run(verify_only: bool = False, only: list[str] | None = None) -> int:
    return verify() if verify_only else build(only)
