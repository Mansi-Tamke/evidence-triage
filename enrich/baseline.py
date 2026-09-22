"""The baseline index: what is demonstrably widespread in the pinned recordings,
and what each host is observed to log.

This is the one heavy pass in Module 2 - 83,966 events across 15 recordings - so it
is isolated here, and it imports nothing but the standard library and
enrich.paths. No pydantic, no models, no canonical form: it returns a plain
dictionary and enrich/refs.py pins and serialises it like any other namespace.

WHAT THE DATA TURNED OUT TO BE, AND WHY THAT SHAPES THIS FILE

The fifteen recordings are not one estate observed over time. Each is a
self-contained scenario that exercises one tool, so that tool appears in exactly
that recording and nowhere else: ntdsutil.exe 163 events in 1 recording,
regsvr32.exe 125 in 1, bitsadmin.exe 30 in 1, esentutl.exe 89 in 1. Sixty-seven of
the 113 executables in the baseline appear in a single recording.

Leave-one-recording-out was adopted to stop an attack making its own tooling look
ordinary. Measured against this corpus it does that and then goes too far: it
drives the scenario's own tool to exactly zero. "Rare here" would therefore mean
"this is the tool this recording was made to demonstrate", which tracks the label
by construction of the corpus rather than by anything about the activity.

So prevalence is stated in ONE DIRECTION ONLY:

  ALLOWED     this executable or account is widespread - present in at least
              WIDESPREAD_MIN_RECORDINGS of the other recordings. Being seen across
              many unrelated scenarios is evidence about the software, not about
              which scenario was captured.
  NOT ALLOWED any claim that something is rare, unusual, new or absent. Nothing in
              this index can support that claim honestly, so nothing here offers
              it. Step 2.10 emits no K11 item at all when the threshold is not met,
              and K12 raises no absence item in its place.

Pair prevalence is not offered either: 147 of 158 alerts have a parent-child pair
that occurs in no other recording. The pair table is still built, under `basis`,
because the health report and the step 2.13 audit use it and because the figure
that ruled the idea out should stay visible.

TWO DIFFERENT BASELINES, ON PURPOSE

  Prevalence uses leave-one-recording-out. For a look-alike twin the excluded
  recording is its parent's, so real and synthetic alerts are treated identically
  (spec rule L5).

  Host facts use the full baseline. The question there is not rarity but what this
  machine is observed to do, and excluding its own recording would usually leave
  nothing at all. Every statement built from these says which baseline it used.

HOST IDENTITY is the host string exactly as the events log it. The same short name
appears as WORKSTATION5.theshire.local, WORKSTATION5.mordor.local and bare
WORKSTATION5, and those are three different simulated estates, not one machine
spelled three ways - merging them would invent a host that does not exist. Each
alert's own host string matches its own environment. That the spelling happens to
track the environment is luck, and is recorded as a limitation.

WHAT REACHES A BUNDLE. Only the numbers in the `per_alert` table, addressed by
alert id. The `basis` tables exist so a reader can check those numbers by hand;
they are never addressed from an assertion. No recording identifier is ever
addressable, because a recording id is provenance: putting one in a subject would
say which dataset an alert came from, and for a twin, that it has a parent.
"""

from __future__ import annotations

import hashlib
import json
from collections import defaultdict
from pathlib import Path
from typing import Any, Iterator

from enrich import paths

BUILDER_VERSION = 3

# How many recordings something must appear in before prevalence may be stated.
# A third of the fifteen: enough that it has been seen across unrelated scenarios
# rather than in one, which is the whole point of the threshold.
WIDESPREAD_MIN_RECORDINGS = 5

# Event fields the index reads. Every one survives the field policy in
# enrich/fields.py, so a statement built from this index talks about something the
# model can also see for itself.
IMAGE_FIELDS = ("Image", "ProcessName")
PARENT_FIELDS = ("ParentImage",)
ACCOUNT_FIELDS = ("User", "SubjectUserName", "AccountName")
HOST_FIELDS = ("Hostname",)

PLACEHOLDERS = frozenset({"", "-", "n/a"})


def prevalence_policy() -> str:
    """The rule in words, for the statement that quotes a prevalence figure."""
    return (f"prevalence is reported only when something appears in at least "
            f"{WIDESPREAD_MIN_RECORDINGS} recordings other than this alert's own; "
            "rarity is never reported, because in this corpus it would measure "
            "which scenario was recorded")


def key_of(value: str) -> str:
    """A reference key: lower case, and no dots, because a dot is a path separator."""
    return value.strip().lower().replace(".", "_")


def basename(path_value: str) -> str:
    """The last component of a Windows or POSIX path, lower cased."""
    cleaned = path_value.strip().strip('"').replace("/", "\\")
    return cleaned.rsplit("\\", 1)[-1].lower()


def _first(event: dict[str, Any], names: tuple[str, ...]) -> str:
    for name in names:
        value = event.get(name)
        if isinstance(value, str) and value.strip().lower() not in PLACEHOLDERS:
            return value.strip()
    return ""


def account_of(event: dict[str, Any]) -> str:
    """The bare account name, without its domain: MORDOR\\pgustavo -> pgustavo."""
    raw = _first(event, ACCOUNT_FIELDS)
    if not raw:
        return ""
    return raw.replace("/", "\\").rsplit("\\", 1)[-1].lower()


# --------------------------------------------------------------------------- #
# Reading the pinned recordings
# --------------------------------------------------------------------------- #

def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for block in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def _events(path: Path) -> Iterator[dict[str, Any]]:
    """Events from one recording. The datasets are JSON Lines; a whole-array file
    is accepted too rather than assumed away."""
    with path.open("r", encoding="utf-8") as handle:
        first = handle.read(1)
        handle.seek(0)
        if first == "[":
            for event in json.load(handle):
                if isinstance(event, dict):
                    yield event
            return
        for line in handle:
            if line.strip():
                event = json.loads(line)
                if isinstance(event, dict):
                    yield event


def recordings() -> list[tuple[str, Path, str]]:
    """(recording id, member path, declared sha256) for every pinned member.

    Read from data/manifest-raw.json, which is Module 1's authority on what the
    recordings are and what their bytes should be. Nothing here touches
    data/metadata/*.yaml, which that manifest also names: those files document each
    recording's attack step and are the answer key (spec rule L3).
    """
    manifest = json.loads(paths.MANIFEST_RAW.read_text(encoding="utf-8"))
    found: list[tuple[str, Path, str]] = []
    for dataset_id in sorted(manifest["datasets"]):
        dataset = manifest["datasets"][dataset_id]
        for member in sorted(dataset["members"], key=lambda m: m["name"]):
            found.append((dataset_id,
                          paths.RAW_DATASETS / dataset_id / member["name"],
                          member["sha256"]))
    return found


# --------------------------------------------------------------------------- #
# Counting
# --------------------------------------------------------------------------- #

def _new_counter() -> dict[str, Any]:
    return {"total": 0, "recordings": defaultdict(int), "hosts": set()}


def _new_host() -> dict[str, Any]:
    return {"events": 0, "recordings": defaultdict(int), "channels": defaultdict(int),
            "images": set(), "accounts": set()}


def count_events(verify: bool = True) -> dict[str, Any]:
    """One pass over every pinned recording. Returns the raw tallies.

    Each member is checked against the sha256 that data/manifest-raw.json declares
    for it before a single event is counted, so the index cannot be built from
    bytes that are not the pinned bytes.
    """
    images: dict[str, dict[str, Any]] = defaultdict(_new_counter)
    pairs: dict[str, dict[str, Any]] = defaultdict(_new_counter)
    accounts: dict[str, dict[str, Any]] = defaultdict(_new_counter)
    hosts: dict[str, dict[str, Any]] = defaultdict(_new_host)
    per_recording: dict[str, int] = defaultdict(int)
    total = 0
    broken: list[str] = []

    for recording_id, path, declared in recordings():
        if not path.is_file():
            broken.append(f"{paths.relative(path)} is missing")
            continue
        if verify and _sha256_file(path) != declared:
            broken.append(f"{paths.relative(path)} does not match its sha256 in "
                          f"{paths.relative(paths.MANIFEST_RAW)}")
            continue

        for event in _events(path):
            total += 1
            per_recording[recording_id] += 1

            host_key = key_of(_first(event, HOST_FIELDS))
            host = hosts[host_key] if host_key else None
            if host is not None:
                host["events"] += 1
                host["recordings"][recording_id] += 1
                channel = event.get("Channel")
                if isinstance(channel, str) and channel.strip():
                    host["channels"][channel.strip()] += 1

            image = basename(_first(event, IMAGE_FIELDS))
            if image:
                image_key = key_of(image)
                entry = images[image_key]
                entry["total"] += 1
                entry["recordings"][recording_id] += 1
                if host_key:
                    entry["hosts"].add(host_key)
                    host["images"].add(image_key)

                parent = basename(_first(event, PARENT_FIELDS))
                if parent:
                    pair = pairs[f"{key_of(parent)}>{image_key}"]
                    pair["total"] += 1
                    pair["recordings"][recording_id] += 1
                    if host_key:
                        pair["hosts"].add(host_key)

            account = account_of(event)
            if account:
                account_key = key_of(account)
                entry = accounts[account_key]
                entry["total"] += 1
                entry["recordings"][recording_id] += 1
                if host_key:
                    entry["hosts"].add(host_key)
                    host["accounts"].add(account_key)

    if broken:
        raise ValueError("the pinned recordings are not intact:\n  " + "\n  ".join(broken))

    return {
        "total": total,
        "per_recording": dict(per_recording),
        "images": images,
        "pairs": pairs,
        "accounts": accounts,
        "hosts": hosts,
    }


def _freeze(table: dict[str, dict[str, Any]]) -> dict[str, Any]:
    return {key: {"total": entry["total"],
                  "hosts": len(entry["hosts"]),
                  "recordings": dict(sorted(entry["recordings"].items()))}
            for key, entry in sorted(table.items())}


# --------------------------------------------------------------------------- #
# Which recording each alert must leave out
# --------------------------------------------------------------------------- #

def exclusions() -> dict[str, str]:
    """alert id -> the recording its prevalence figures must exclude.

    A real alert excludes the recording it came from. A look-alike excludes its
    parent's, so the two are computed identically and a twin's figures cannot be
    told apart by the method that produced them.

    Provenance is read here, at build time, and only to choose a recording to
    subtract. No recording identifier reaches a bundle.
    """
    source_of: dict[str, str] = {}
    derived_from: dict[str, str] = {}
    for path in (paths.ALERTS_REAL, paths.ALERTS_LOOKALIKE):
        if not path.is_file():
            continue
        for line in path.read_text(encoding="utf-8").splitlines():
            if not line.strip():
                continue
            alert = json.loads(line)
            provenance = alert.get("provenance") or {}
            if provenance.get("dataset"):
                source_of[alert["alert_id"]] = provenance["dataset"]
            elif provenance.get("derived_from"):
                derived_from[alert["alert_id"]] = provenance["derived_from"]

    resolved = dict(source_of)
    for alert_id, parent_id in derived_from.items():
        if parent_id in source_of:
            resolved[alert_id] = source_of[parent_id]
    return resolved


def _alert_subjects() -> dict[str, dict[str, str]]:
    """The image, account and host each alert is about."""
    subjects: dict[str, dict[str, str]] = {}
    for path in (paths.ALERTS_REAL, paths.ALERTS_LOOKALIKE):
        if not path.is_file():
            continue
        for line in path.read_text(encoding="utf-8").splitlines():
            if not line.strip():
                continue
            alert = json.loads(line)
            event = alert.get("event") or {}
            subjects[alert["alert_id"]] = {
                "image": basename(_first(event, IMAGE_FIELDS)),
                "account": account_of(event),
                "host": (alert.get("host") or "").strip().lower(),
            }
    return subjects


# --------------------------------------------------------------------------- #
# The document
# --------------------------------------------------------------------------- #

def build(verify: bool = True) -> dict[str, Any]:
    tallies = count_events(verify=verify)
    total = tallies["total"]
    per_recording = tallies["per_recording"]
    excluded_for = exclusions()
    subjects = _alert_subjects()

    def outside(table: dict[str, dict[str, Any]], key: str,
                recording: str | None) -> tuple[int, int]:
        """(events, recordings) for `key`, excluding one recording."""
        entry = table.get(key)
        if entry is None:
            return 0, 0
        counts = dict(entry["recordings"])
        if recording is not None:
            counts.pop(recording, None)
        return sum(counts.values()), len(counts)

    per_alert: dict[str, Any] = {}
    for alert_id in sorted(subjects):
        subject = subjects[alert_id]
        recording = excluded_for.get(alert_id)
        baseline_events = total - (per_recording.get(recording, 0) if recording else 0)

        image_events, image_recordings = (
            outside(tallies["images"], key_of(subject["image"]), recording)
            if subject["image"] else (0, 0))
        account_events, account_recordings = (
            outside(tallies["accounts"], key_of(subject["account"]), recording)
            if subject["account"] else (0, 0))

        host = tallies["hosts"].get(key_of(subject["host"]), {})
        per_alert[alert_id] = {
            "baseline_events": baseline_events,
            "baseline_recordings": len(per_recording) - (1 if recording else 0),
            "image": subject["image"],
            "image_events": image_events,
            "image_recordings": image_recordings,
            "image_widespread": image_recordings >= WIDESPREAD_MIN_RECORDINGS,
            "account": subject["account"],
            "account_events": account_events,
            "account_recordings": account_recordings,
            "account_widespread": account_recordings >= WIDESPREAD_MIN_RECORDINGS,
            "host": subject["host"],
            "host_events": host.get("events", 0),
            "host_recordings": len(host.get("recordings", {})),
            "host_channels": len(host.get("channels", {})),
            "host_distinct_images": len(host.get("images", set())),
            "host_distinct_accounts": len(host.get("accounts", set())),
        }

    hosts = {key: {"events": entry["events"],
                   "recordings": dict(sorted(entry["recordings"].items())),
                   "channels": dict(sorted(entry["channels"].items())),
                   "distinct_images": len(entry["images"]),
                   "distinct_accounts": len(entry["accounts"])}
             for key, entry in sorted(tallies["hosts"].items())}

    # data/manifest-raw.json pins every member's bytes, and count_events() checks
    # each one against it while reading, so the members are not re-hashed on every
    # `refs --verify`.
    built_from = [{"path": paths.relative(paths.MANIFEST_RAW),
                   "sha256": _sha256_file(paths.MANIFEST_RAW)}]

    return {
        "namespace": "baseline",
        "builder_version": BUILDER_VERSION,
        "widespread_min_recordings": WIDESPREAD_MIN_RECORDINGS,
        "prevalence_policy": prevalence_policy(),
        "built_from": built_from,
        "entry_count": len(per_alert),
        "entries": {
            # The policy is inside `entries` so that an evidence item can CITE it.
            # A model told a prevalence figure has to be able to see, from a checkable
            # reference, that silence about rarity is a rule of this project rather
            # than a finding about the alert.
            "policy": {
                "widespread_min_recordings": WIDESPREAD_MIN_RECORDINGS,
                "statement": prevalence_policy(),
                "baseline_events": total,
                "baseline_recordings": len(per_recording),
            },
            "per_alert": per_alert,
            "basis": {
                "totals": {"events": total,
                           "recordings": dict(sorted(per_recording.items()))},
                "images": _freeze(tallies["images"]),
                "pairs": _freeze(tallies["pairs"]),
                "accounts": _freeze(tallies["accounts"]),
                "hosts": hosts,
            },
        },
    }
