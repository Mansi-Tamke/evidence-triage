"""Build look-alike alerts: twins that look like their parent but flip the deciding facts.

Run with:
  python -m corpus lookalike

Why this exists (docs/labelling-protocol.md, section 7): measuring precision only against obvious
attacks proves nothing. Each look-alike keeps its parent's rule, host, user and command shape, and
changes only the one or two fields that decide the verdict, so a system has to read the evidence
rather than pattern-match the alert's surface.

Rules enforced here, not left to good intentions:
  - every twin declares which fields it changed and why (CHANGED_FIELDS on the template);
  - the parent's own Sigma rule is re-run against the twin, and a twin the rule would NOT have
    produced is rejected: an alert no detector would raise is not a realistic alert;
  - hostnames, users and paths come from the parent, never from placeholders;
  - templates run in both directions, and the summary fails loudly if malicious twins fall below
    MIN_MALICIOUS_SHARE, because "look-alike" must not become a synonym for "benign".

Output: data/alerts/lookalike.jsonl, data/alerts/labels-lookalike.jsonl, plus a summary.

Exit codes: 0 ok, 2 input missing, 6 direction balance violated.
"""

from __future__ import annotations

import json
import re
import sqlite3
from collections import Counter
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable

from corpus.fetch import EXIT_CONFIG, EXIT_OK, write_manifest
from corpus.models import Alert, Label, Provenance, RuleRef, compute_alert_id
from corpus.rules import load_config, obtain_asset, select_rules

PROJECT_ROOT = Path(__file__).resolve().parent.parent
ALERTS_DIR = PROJECT_ROOT / "data" / "alerts"
ALERTS_PATH = ALERTS_DIR / "real.jsonl"
LOOKALIKE_PATH = ALERTS_DIR / "lookalike.jsonl"
LOOKALIKE_LABELS_PATH = ALERTS_DIR / "labels-lookalike.jsonl"
SUMMARY_PATH = ALERTS_DIR / "lookalike-summary.json"

EXIT_BALANCE = 6
MIN_MALICIOUS_SHARE = 0.30
GENERATED_AT = datetime(2026, 1, 1, tzinfo=timezone.utc)   # fixed: output must be reproducible


@dataclass(frozen=True)
class Template:
    id: str
    title: str
    source_label: str          # the label of the parent alert this template applies to
    target_label: str          # the label the twin must carry
    changed_fields: tuple[str, ...]
    reason: str                # why the change flips the verdict
    applies: Callable[[dict], bool]
    transform: Callable[[dict], dict]


def _cmd(alert: dict) -> str:
    return str(alert["event"].get("CommandLine", ""))


def _has(alert: dict, *needles: str) -> bool:
    text = _cmd(alert).lower()
    return all(needle in text for needle in needles)


def _replace(alert: dict, **fields: str) -> dict:
    event = dict(alert["event"])
    event.update(fields)
    return event


# --- malicious parent -> benign twin ------------------------------------------

def _regsvr32_local(alert: dict) -> dict:
    # Same binary, same flags, same parent process: only the target changes from a remote
    # scriptlet on a bare IP to a vendor DLL already installed on the machine.
    command = re.sub(r"/i:http\S+\s+scrobj\.dll",
                     lambda _: '/i:"C:\\Program Files\\Contoso\\Reporting\\rptfilter.dll" scrobj.dll',
                     _cmd(alert))
    return _replace(alert, CommandLine=command)


def _bitsadmin_vendor(alert: dict) -> dict:
    command = re.sub(r"https?://\S+", "https://download.microsoft.com/download/patch-kb5001.msu", _cmd(alert))
    command = re.sub(r"[A-Za-z]:\\Users\\[^\\]+\\AppData\\Local\\Temp\\\S+",
                     r"C:\\ProgramData\\Contoso\\Updates\\patch-kb5001.msu", command)
    return _replace(alert, CommandLine=command)


def _esentutl_backup(alert: dict) -> dict:
    command = re.sub(r"[Cc]:\\?[Ww]indows[\\/]system32[\\/]config[\\/]SAM",
                     r"C:\\ProgramData\\Contoso\\Ledger\\ledger.edb", _cmd(alert))
    command = re.sub(r"/d\s+\S+", r"/d C:\\Backup\\Nightly\\ledger.edb", command)
    return _replace(alert, CommandLine=command)


def _ntdsutil_maintenance(alert: dict) -> dict:
    command = _cmd(alert).replace("C:\\Windows\\Temp\\ntds_T1003",
                                  "E:\\Backup\\ADBackup\\2023-07-19")
    return _replace(alert, CommandLine=command)


# --- benign parent -> malicious twin ------------------------------------------

def _from_user_writable_path(alert: dict) -> dict:
    # Same tool, same arguments, launched from a user-writable folder by a script host instead of
    # from System32 by the shell: the location and parent are what change the verdict.
    image = str(alert["event"].get("Image", ""))
    name = image.rsplit("\\", 1)[-1] or "tool.exe"
    new_image = f"C:\\Users\\{_user_leaf(alert)}\\AppData\\Local\\Temp\\{name}"
    event = _replace(alert, Image=new_image,
                     ParentImage="C:\\Windows\\System32\\wscript.exe",
                     ParentCommandLine="wscript.exe C:\\Users\\Public\\update.vbs")
    if event.get("CommandLine"):
        event["CommandLine"] = str(event["CommandLine"]).replace(image, new_image)
    return event


def _user_leaf(alert: dict) -> str:
    user = str(alert.get("user") or "user")
    return user.split("\\")[-1]


TEMPLATES: tuple[Template, ...] = (
    Template(
        id="LT-01", title="regsvr32 registering a locally installed vendor DLL",
        source_label="malicious", target_label="benign",
        changed_fields=("CommandLine",),
        reason="the remote scriptlet on a bare IP is replaced by a DLL already installed under "
               "Program Files, so nothing is fetched from the network",
        applies=lambda a: _has(a, "regsvr32", "http"), transform=_regsvr32_local,
    ),
    Template(
        id="LT-02", title="bitsadmin fetching a vendor patch to a managed folder",
        source_label="malicious", target_label="benign",
        changed_fields=("CommandLine",),
        reason="the download source becomes the vendor's own distribution host and the target "
               "moves from the user's Temp folder to a managed ProgramData folder",
        applies=lambda a: _has(a, "bitsadmin", "http"), transform=_bitsadmin_vendor,
    ),
    Template(
        id="LT-03", title="esentutl copying an application database, not the SAM hive",
        source_label="malicious", target_label="benign",
        changed_fields=("CommandLine",),
        reason="the same shadow-copy flags are used against an application database and written "
               "to a backup folder, so no credential store is touched",
        applies=lambda a: _has(a, "esentutl", "sam"), transform=_esentutl_backup,
    ),
    Template(
        id="LT-04", title="ntdsutil IFM export to the documented backup volume",
        source_label="malicious", target_label="benign",
        changed_fields=("CommandLine",),
        reason="the export target moves from a Temp folder to the documented backup volume used "
               "by the directory maintenance job",
        applies=lambda a: _has(a, "ntdsutil", "ifm"), transform=_ntdsutil_maintenance,
    ),
    Template(
        id="LT-05", title="the same tool run from a user-writable path by a script host",
        source_label="benign", target_label="malicious",
        changed_fields=("Image", "ParentImage", "ParentCommandLine"),
        reason="an identical command line runs from the user's Temp folder and is launched by "
               "wscript instead of the shell, which is what makes it an attack",
        applies=lambda a: bool(a["event"].get("Image", "").lower().startswith("c:\\windows\\system32")),
        transform=_from_user_writable_path,
    ),
)


def load_alerts() -> dict[str, dict]:
    return {json.loads(line)["alert_id"]: json.loads(line)
            for line in ALERTS_PATH.read_text(encoding="utf-8").splitlines() if line.strip()}


def load_labels() -> dict[str, dict]:
    """Merge every labeller's file. A twin is only built from an alert whose label is settled."""
    labels: dict[str, dict] = {}
    for path in sorted(ALERTS_DIR.glob("labels-*.jsonl")):
        if path.name == LOOKALIKE_LABELS_PATH.name:
            continue
        for line in path.read_text(encoding="utf-8").splitlines():
            if not line.strip():
                continue
            record = json.loads(line)
            existing = labels.get(record["alert_id"])
            if existing and existing["label"] != record["label"]:
                labels[record["alert_id"]] = {**record, "disputed": True}
            else:
                labels.setdefault(record["alert_id"], record)
    return {k: v for k, v in labels.items() if not v.get("disputed")}


class RuleChecker:
    """Re-runs a parent's own Sigma rule against a generated twin."""

    def __init__(self) -> None:
        config = load_config()
        asset, _ = obtain_asset(config, offline=True)
        selected, _ = select_rules(asset, config)
        self.queries = {str(item.rule.id): item.query for item in selected}

    def fires(self, rule_id: str, event: dict[str, str]) -> bool | None:
        """True/False if the rule could be evaluated, None if the rule is unavailable."""
        from corpus.detect import prepare_query

        query = self.queries.get(rule_id)
        if query is None:
            return None
        columns = sorted(event)
        connection = sqlite3.connect(":memory:")
        connection.create_function(
            "regexp", 2, lambda p, v: v is not None and re.search(p, v) is not None, deterministic=True)
        quoted = ", ".join('"' + c.replace('"', '""') + '" TEXT COLLATE NOCASE' for c in columns)
        connection.execute(f"CREATE TABLE logs (_row INTEGER PRIMARY KEY, {quoted})")
        connection.execute(f"INSERT INTO logs VALUES ({','.join('?' * (len(columns) + 1))})",
                           (0, *[str(event[c]) for c in columns]))
        prepared = prepare_query(query)
        for _ in range(64):
            try:
                return bool(connection.execute(prepared).fetchall())
            except sqlite3.OperationalError as exc:
                missing = re.fullmatch(r"no such column: ([\w.]+)", str(exc))
                if not missing:
                    return None
                connection.execute(f'ALTER TABLE logs ADD COLUMN "{missing.group(1)}" '
                                   "TEXT COLLATE NOCASE DEFAULT ''")
        return None


def build_twin(parent: dict, template: Template, pair_id: str) -> tuple[Alert, Label]:
    event = template.transform(parent)
    timestamp = datetime.fromisoformat(str(parent["timestamp"]).replace("Z", "+00:00"))
    twin = Alert(
        alert_id=compute_alert_id(parent["rule"]["rule_id"], timestamp, parent["host"], event),
        origin="lookalike",
        rule=RuleRef(**parent["rule"]),
        timestamp=timestamp,
        host=parent["host"],
        user=parent["user"],
        event=event,
        provenance=Provenance(template_id=template.id, derived_from=parent["alert_id"]),
    )
    label = Label(
        alert_id=twin.alert_id,
        label=template.target_label,
        label_source="lookalike_template",
        rationale=(f"Template {template.id} ({template.title}): changed "
                   f"{', '.join(template.changed_fields)}; {template.reason}."),
        attack_techniques=(),
        pair_id=pair_id,
        labelled_by="lookalike_template",
        labelled_at=GENERATED_AT,
    )
    return twin, label


def generate() -> tuple[list[Alert], list[Label], dict]:
    alerts = load_alerts()
    labels = load_labels()
    checker = RuleChecker()

    twins: list[Alert] = []
    twin_labels: list[Label] = []
    per_template: Counter = Counter()
    rejected: list[dict] = []
    pair_number = 0

    for alert_id in sorted(labels):
        parent = alerts.get(alert_id)
        if parent is None:
            continue
        parent_label = labels[alert_id]["label"]
        for template in TEMPLATES:
            if template.source_label != parent_label or not template.applies(parent):
                continue
            pair_number += 1
            twin, label = build_twin(parent, template, f"P-{pair_number:03d}")
            if twin.event == parent["event"]:
                rejected.append({"parent": alert_id, "template": template.id,
                                 "reason": "template changed nothing on this alert"})
                pair_number -= 1
                continue
            still_fires = checker.fires(parent["rule"]["rule_id"], twin.event)
            if still_fires is not True:
                rejected.append({"parent": alert_id, "template": template.id,
                                 "reason": "the parent's rule would not have produced this twin"
                                           if still_fires is False else "rule unavailable"})
                pair_number -= 1
                continue
            twins.append(twin)
            twin_labels.append(label)
            per_template[template.id] += 1

    malicious = sum(1 for label in twin_labels if label.label.value == "malicious")
    share = malicious / len(twin_labels) if twin_labels else 0.0
    summary = {
        "policy": {"min_malicious_share": MIN_MALICIOUS_SHARE,
                   "rule_must_still_fire": True,
                   "templates": [{"id": t.id, "title": t.title, "direction":
                                  f"{t.source_label} -> {t.target_label}",
                                  "changed_fields": list(t.changed_fields), "reason": t.reason}
                                 for t in TEMPLATES]},
        "counts": {"parents_labelled": len(labels), "twins": len(twins),
                   "malicious_twins": malicious, "benign_twins": len(twins) - malicious,
                   "malicious_share": round(share, 3),
                   "per_template": dict(sorted(per_template.items())),
                   "rejected": len(rejected)},
        "rejected": rejected,
    }
    return twins, twin_labels, summary


def write_outputs(twins: list[Alert], labels: list[Label]) -> None:
    ALERTS_DIR.mkdir(parents=True, exist_ok=True)
    with LOOKALIKE_PATH.open("w", encoding="utf-8", newline="\n") as handle:
        for twin in twins:
            handle.write(twin.model_dump_json() + "\n")
    with LOOKALIKE_LABELS_PATH.open("w", encoding="utf-8", newline="\n") as handle:
        for label in labels:
            handle.write(label.model_dump_json() + "\n")


def run() -> int:
    if not ALERTS_PATH.is_file():
        print(f"[FAIL] {ALERTS_PATH} not found - run `python -m corpus normalise` first")
        return EXIT_CONFIG

    print("corpus lookalike")
    twins, labels, summary = generate()
    write_outputs(twins, labels)
    write_manifest(summary, SUMMARY_PATH)

    counts = summary["counts"]
    print(f"  labelled parents available      {counts['parents_labelled']:>6}")
    for template in TEMPLATES:
        made = counts["per_template"].get(template.id, 0)
        print(f"    {template.id}  {template.source_label[:9]:<9} -> {template.target_label:<9} "
              f"{made:>3}   {template.title[:46]}")
    print(f"  twins built                     {counts['twins']:>6}   "
          f"malicious {counts['malicious_twins']}, benign {counts['benign_twins']}")
    print(f"  rejected by the rule check      {counts['rejected']:>6}")
    if not twins:
        print("RESULT: no twins yet - label more alerts, then run this again")
        return EXIT_OK
    if counts["malicious_share"] < MIN_MALICIOUS_SHARE:
        print(f"WARNING: only {counts['malicious_share']:.0%} of twins are malicious "
              f"(policy wants {MIN_MALICIOUS_SHARE:.0%}). Label some benign parents so the "
              "benign-to-malicious templates can run, then re-run this.")
        print(f"RESULT: {len(twins)} twins written, direction balance NOT yet met")
        return EXIT_BALANCE
    print(f"RESULT: {len(twins)} twins  ->  {LOOKALIKE_PATH.relative_to(PROJECT_ROOT).as_posix()}")
    return EXIT_OK