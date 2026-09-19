"""Propose ground-truth labels for the real alerts, following docs/labelling-protocol.md.

Run with:
  python -m corpus propose

What this does, and deliberately does not do:
  - It applies protocol rule R1 only: "the alert matches an attack step the dataset documents".
    That match is decided by two deterministic signals, never by judgement:
      A  the rule's own ATT&CK tag matches the technique the dataset documents;
      B  the alert's command fields contain the executable AND an argument from the dataset's
         documented adversary command (the `adversary_view` field of its metadata).
  - Every other alert is marked needs_review and is left WITHOUT a proposed label, because
    protocol rules R3 and R4 need a human. No tentative label is shown for those alerts, so the
    reviewer is not anchored by a machine guess before deciding.

Output: data/alerts/label-proposals.jsonl (one line per alert, in alert order)

Exit codes: 0 ok, 2 input missing.
"""

from __future__ import annotations

import json
import re
from collections import Counter
from pathlib import Path

import yaml

from corpus.fetch import EXIT_CONFIG, EXIT_OK, write_manifest

PROJECT_ROOT = Path(__file__).resolve().parent.parent
ALERTS_PATH = PROJECT_ROOT / "data" / "alerts" / "real.jsonl"
METADATA_DIR = PROJECT_ROOT / "data" / "metadata"
PROPOSALS_PATH = PROJECT_ROOT / "data" / "alerts" / "label-proposals.jsonl"
SUMMARY_PATH = PROJECT_ROOT / "data" / "alerts" / "label-proposals-summary.json"

# Fields the command-line signal is allowed to look at.
COMMAND_FIELDS = ("CommandLine", "Image", "ParentCommandLine", "ParentImage", "TargetObject",
                  "TargetFilename", "Details", "ScriptBlockText", "Payload", "ContextInfo",
                  "ImageLoaded", "SourceImage", "TargetImage", "ObjectName")
# Fields shown to the human reviewer, in this order. PowerShell and Security-log alerts keep
# their content in different fields from process-creation alerts, so the list spans all of them.
REVIEW_FIELDS = ("CommandLine", "Image", "ParentImage", "ParentCommandLine", "ScriptBlockText",
                 "Payload", "ContextInfo", "HostApplication", "TargetObject", "TargetFilename",
                 "ImageLoaded", "SourceImage", "TargetImage", "GrantedAccess", "CallTrace",
                 "ServiceName", "ServiceFileName", "ObjectName", "SubjectUserName",
                 "TargetUserName", "IntegrityLevel", "LogonId", "Details", "Path", "Data")
# Housekeeping fields that identify the log source rather than the activity. They are never
# evidence on their own, so they only appear if nothing else is available.
CONTEXT_ONLY_FIELDS = ("Channel", "EventID", "@timestamp", "EventTime", "UtcTime", "Hostname",
                       "AccountType", "EventType", "Task", "Category", "SourceName", "ProviderGuid",
                       "ProcessGuid", "ParentProcessGuid", "LogonGuid", "RecordNumber")
MIN_EVIDENCE_FIELDS = 2
MAX_EVIDENCE_FIELDS = 14
TOKEN_PATTERN = re.compile(r"[A-Za-z0-9_\-.\\/:]{4,}")
# Words that appear in almost any Windows command line. Matching one of these proves nothing,
# so they never count as evidence that the alert is the documented attack step.
GENERIC_TOKENS = frozenset({
    "administrator", "appdata", "c:\\users", "c:\\windows", "c:\\windows\\system32", "command",
    "default", "documents", "download", "false", "framework64", "microsoft", "powershell",
    "process", "program", "programdata", "programfiles", "script", "string", "system32",
    "true", "users", "windows", "wow6432node",
})
TAG_PATTERN = re.compile(r"attack\.t(\d{4})(?:\.(\d{3}))?")
MIN_ARGUMENT_LENGTH = 6
MAX_DOCUMENTED_COMMAND_CHARS = 800


def load_metadata() -> dict[str, dict]:
    metadata = {}
    for path in sorted(METADATA_DIR.glob("*.yaml")):
        document = yaml.safe_load(path.read_text(encoding="utf-8"))
        metadata[document["id"]] = document
    return metadata


def documented_techniques(metadata: dict) -> set[str]:
    techniques: set[str] = set()
    for mapping in metadata.get("attack_mappings") or []:
        technique = mapping.get("technique")
        if not technique:
            continue
        techniques.add(technique)
        sub = mapping.get("sub-technique")
        if sub:
            techniques.add(f"{technique}.{sub}")
    return techniques


def rule_techniques(alert: dict) -> set[str]:
    """Techniques the rule claims, each with its parent, e.g. T1003.001 also yields T1003."""
    techniques = set()
    for tag in alert["rule"]["tags"]:
        match = TAG_PATTERN.fullmatch(str(tag).lower())
        if match:
            parent = "T" + match.group(1)
            techniques.add(parent)
            if match.group(2):
                techniques.add(f"{parent}.{match.group(2)}")
    return techniques


def adversary_view(metadata: dict) -> str:
    return str((metadata.get("simulation") or {}).get("adversary_view") or "").strip()


def command_signal(alert: dict, metadata: dict) -> tuple[list[str], list[str]]:
    """Return (executables, arguments) from the documented command that the alert also contains."""
    view = adversary_view(metadata).lower()
    if not view:
        return [], []
    haystack = " ".join(str(alert["event"].get(field, "")) for field in COMMAND_FIELDS).lower()
    if not haystack.strip():
        return [], []

    tokens = set(TOKEN_PATTERN.findall(view))
    binaries = {token.rsplit("\\", 1)[-1] for token in tokens if token.endswith((".exe", ".dll"))}
    arguments = {token for token in tokens
                 if not token.endswith((".exe", ".dll"))
                 and len(token) >= MIN_ARGUMENT_LENGTH
                 and token not in GENERIC_TOKENS}

    found_binaries = sorted(name for name in binaries if name in haystack)
    found_arguments = sorted(argument for argument in arguments if argument in haystack)
    if found_binaries and found_arguments:
        return found_binaries, found_arguments
    return [], []


def technique_signal(alert: dict, metadata: dict) -> tuple[list[str], list[str]]:
    """Return (matching techniques, near-matches).

    A shared sub-technique (T1003.001) is a match. A shared parent alone (T1003) is only a
    near-match when both sides name DIFFERENT sub-techniques - e.g. a dataset documenting DCSync
    while the rule detects LSASS dumping. That is shown to the reviewer but never counts as R1.
    """
    documented, detected = documented_techniques(metadata), rule_techniques(alert)
    shared = documented & detected
    if not shared:
        return [], []
    specific_documented = {t for t in documented if "." in t}
    specific_detected = {t for t in detected if "." in t}
    specific_shared = sorted(t for t in shared if "." in t)
    if specific_shared:
        return specific_shared, []
    if specific_documented and specific_detected and not (specific_documented & specific_detected):
        return [], sorted(shared)
    return sorted(shared), []


def evidence_fields(alert: dict) -> dict[str, str]:
    """The fields a reviewer needs. Never returns an empty set while the event has any content:
    if none of the preferred fields are present, whatever the event does carry is shown instead."""
    event = alert["event"]
    chosen = {field: event[field] for field in REVIEW_FIELDS if event.get(field)}
    if len(chosen) < MIN_EVIDENCE_FIELDS:
        for field in sorted(event):
            if len(chosen) >= MAX_EVIDENCE_FIELDS:
                break
            if field in chosen or field in CONTEXT_ONLY_FIELDS:
                continue
            chosen[field] = event[field]
    return chosen


def propose_one(alert: dict, metadata: dict) -> dict:
    shared, near = technique_signal(alert, metadata)
    binaries, arguments = command_signal(alert, metadata)
    proposal = {
        "alert_id": alert["alert_id"],
        "dataset": alert["provenance"]["dataset"],
        "dataset_title": metadata.get("title", ""),
        "documented_technique": sorted(documented_techniques(metadata)),
        "documented_command": adversary_view(metadata)[:MAX_DOCUMENTED_COMMAND_CHARS],
        "rule_title": alert["rule"]["title"],
        "rule_level": alert["rule"]["level"],
        "host": alert["host"],
        "user": alert["user"],
        "timestamp": alert["timestamp"],
        "evidence_fields": evidence_fields(alert),
        "signals": {"technique_match": shared,
                    "technique_near_match": near,
                    "command_executables": binaries,
                    "command_arguments": arguments[:8]},
    }

    if shared or binaries:
        reasons = []
        if shared:
            reasons.append("the rule's ATT&CK tag " + ", ".join(shared)
                           + " matches the technique this dataset documents")
        if binaries:
            reasons.append("the alert's command fields contain " + ", ".join(binaries)
                           + " and " + ", ".join(arguments[:3])
                           + " from the dataset's documented adversary command")
        proposal["status"] = "proposed"
        proposal["proposed_label"] = "malicious"
        proposal["proposed_label_source"] = "dataset_metadata"
        proposal["proposed_rationale"] = (
            f"Protocol R1: dataset {alert['provenance']['dataset']} documents "
            f"\"{metadata.get('title', '')}\"; " + "; ".join(reasons) + "."
        )
        documented = documented_techniques(metadata)
        specific = sorted(t for t in documented if "." in t)
        proposal["proposed_attack_techniques"] = specific or sorted(documented)
    else:
        proposal["status"] = "needs_review"
        proposal["proposed_label"] = None
        proposal["proposed_label_source"] = None
        proposal["proposed_rationale"] = None
        proposal["proposed_attack_techniques"] = []
    return proposal


def propose_all() -> tuple[list[dict], dict]:
    alerts = [json.loads(line) for line in ALERTS_PATH.read_text(encoding="utf-8").splitlines() if line.strip()]
    metadata = load_metadata()
    proposals = [propose_one(alert, metadata[alert["provenance"]["dataset"]]) for alert in alerts]

    status = Counter(p["status"] for p in proposals)
    both = sum(1 for p in proposals
               if p["signals"]["technique_match"] and p["signals"]["command_executables"])
    summary = {
        "policy": {"rule_applied": "R1 only", "signals": ["technique tag match", "documented command match"],
                   "needs_review_alerts_get_no_proposed_label": True},
        "counts": {"alerts": len(proposals), **{k: v for k, v in sorted(status.items())},
                   "both_signals": both,
                   "technique_signal_only": sum(1 for p in proposals
                                                if p["signals"]["technique_match"]
                                                and not p["signals"]["command_executables"]),
                   "command_signal_only": sum(1 for p in proposals
                                              if p["signals"]["command_executables"]
                                              and not p["signals"]["technique_match"])},
        "by_dataset": {dataset: dict(sorted(Counter(
            p["status"] for p in proposals if p["dataset"] == dataset).items()))
            for dataset in sorted({p["dataset"] for p in proposals})},
    }
    return proposals, summary


def write_proposals(proposals: list[dict]) -> None:
    PROPOSALS_PATH.parent.mkdir(parents=True, exist_ok=True)
    with PROPOSALS_PATH.open("w", encoding="utf-8", newline="\n") as handle:
        for proposal in proposals:
            handle.write(json.dumps(proposal, sort_keys=True, ensure_ascii=True) + "\n")


def run() -> int:
    if not ALERTS_PATH.is_file():
        print(f"[FAIL] {ALERTS_PATH} not found - run `python -m corpus normalise` first")
        return EXIT_CONFIG

    print("corpus propose  (protocol rule R1 only)")
    proposals, summary = propose_all()
    write_proposals(proposals)
    write_manifest(summary, SUMMARY_PATH)

    counts = summary["counts"]
    print(f"  alerts                          {counts['alerts']:>6}")
    print(f"  proposed malicious (R1)         {counts.get('proposed', 0):>6}   "
          f"both signals {counts['both_signals']}, technique only {counts['technique_signal_only']}, "
          f"command only {counts['command_signal_only']}")
    print(f"  needs human review              {counts.get('needs_review', 0):>6}   "
          f"(no label proposed, by design)")
    print(f"RESULT: proposals written  ->  {PROPOSALS_PATH.relative_to(PROJECT_ROOT).as_posix()}")
    return EXIT_OK