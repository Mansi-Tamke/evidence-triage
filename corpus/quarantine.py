"""The quarantine set: alerts spent on prompt development and never scored.

Run with:
  python -m corpus quarantine              build the set, or verify the frozen one still holds
  python -m corpus quarantine --refreeze   deliberately replace it (disclose this in the datasheet)

WHY THIS EXISTS (docs/labelling-protocol.md, section 8a)
--------------------------------------------------------
The act that contaminates an alert is not reading its label. It is seeing model output on
that alert and then changing the prompt. That happens whether or not the alert is labelled,
so waiting for data/alerts/split.json is no protection at all: a prompt tuned against all
158 alerts leaves no clean alert for any later split to find.

So a small set is spent deliberately, declared before any prompt exists, and excluded from
BOTH sides of the split for good. Module 3 iterates on these alerts and no others. No number
reported anywhere in this project is computed from them.

WHY THE SET IS CHOSEN THIS WAY
------------------------------
It is chosen for STRUCTURAL variety, not for labels: the bundles most likely to break a
parser or a context window. Every criterion below is a measurable property of a bundle or a
rendered view. None of them reads a label, an origin field, or dataset documentation.

Choosing it for diagnostic value is sound precisely because it is never scored: a set that
enters no measurement cannot bias one. What would not be sound is choosing it AFTER seeing
which alerts a model got right, which is why this file is frozen by hash before step 3.2.

A look-alike's PARENT is not eligible either. A twin and its parent share one split group,
so quarantining the parent would either drag the twin in with it - breaking the rule below -
or orphan it. No parent is currently selected, but that is luck: the look-alike set is a
pilot of eight, and when the full set exists most real alerts will have a twin. The guard is
declared now so the set cannot quietly become invalid later.

Look-alike twins are deliberately NOT eligible. The eight of them are the corpus's only
benign examples and its only pair-consistency material; spending one on development would
cost more than it teaches, and pair behaviour is a question about decisions, which belongs
to the development split, not here.

WHAT THIS MODULE MAY READ
-------------------------
data/alerts/real.jsonl        eligibility by FILE membership, so the `origin` field of an
                              alert is never consulted to decide whether it is synthetic
data/alerts/lookalike.jsonl   the `derived_from` parent ids ONLY, to keep a look-alike's parent
                              out of the quarantine (see below). Nothing else is read from it
data/evidence/bundles.jsonl   structural facts about each bundle
data/evidence/views.jsonl     the rendered size of each view

It never opens labels.jsonl, labels-*.jsonl, label-proposals*, agreement.json, or
data/metadata/*.yaml. A test enforces that.

Output: data/alerts/quarantine.json
Exit codes: 0 ok, 2 input missing, 9 frozen set no longer matches.
"""

from __future__ import annotations

import collections
import hashlib
import json
from dataclasses import dataclass
from pathlib import Path
from typing import Callable

PROJECT_ROOT = Path(__file__).resolve().parent.parent
ALERTS_DIR = PROJECT_ROOT / "data" / "alerts"
EVIDENCE_DIR = PROJECT_ROOT / "data" / "evidence"
REAL_PATH = ALERTS_DIR / "real.jsonl"
LOOKALIKE_PATH = ALERTS_DIR / "lookalike.jsonl"
BUNDLES_PATH = EVIDENCE_DIR / "bundles.jsonl"
VIEWS_PATH = EVIDENCE_DIR / "views.jsonl"
QUARANTINE_PATH = ALERTS_DIR / "quarantine.json"

EXIT_OK = 0
EXIT_CONFIG = 2
EXIT_FROZEN_MISMATCH = 9

QUARANTINE_VERSION = "1"

# Evidence kinds derived from the EVENT rather than from the rule. K1-K3, K10-K12 are on
# every alert by construction, so they say nothing about how much this alert reveals.
# Same definition as enrich/health.py uses for coverage; kept in sync by a test.
EVENT_DERIVED_KINDS = frozenset({
    "process_identity", "process_lineage", "command_line",
    "file_path", "network_indicator", "account_context",
})

# Sigma severity ordering, lowest trust first.
RULE_LEVELS = {"informational": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}

# No rule family may contribute more than this. Without it three of the five Esentutl
# alerts landed in the set, which spends the split's coverage of one rule to buy variety
# this set already has from elsewhere.
MAX_PER_RULE = 2


# --------------------------------------------------------------------------- #
# The measured profile of one alert
# --------------------------------------------------------------------------- #

@dataclass(frozen=True)
class Profile:
    """Everything the criteria are allowed to look at. All of it structural."""
    alert_id: str
    rule_title: str
    rule_level: str
    host: str
    has_actor_account: bool
    event_id: str
    items: int
    event_derived_items: int
    assertions: int
    command_line_items: int
    network_indicator_items: int
    withheld: bool
    evidence_chars: int
    bare_chars: int
    longest_event_value: int
    has_discrete_network_fields: bool
    has_process_access: bool
    is_lookalike_parent: bool

    @property
    def level_rank(self) -> int:
        return RULE_LEVELS.get(self.rule_level, len(RULE_LEVELS))


def _flatten_event(event: dict) -> dict:
    """The event as {field: value}, dropping the display grouping."""
    flat: dict = {}
    for key, value in event.items():
        if isinstance(value, dict):
            flat.update(value)
        else:
            flat[key] = value
    return flat


def lookalike_parent_ids(path: Path | None = None) -> frozenset[str]:
    """The real alerts that a look-alike twin was derived from.

    This is the only thing read out of the look-alike file, and it is partition bookkeeping
    of exactly the kind corpus.split already does - not a fact about any alert's content.
    """
    path = LOOKALIKE_PATH if path is None else path
    if not path.is_file():
        return frozenset()
    return frozenset(
        parent for parent in (
            json.loads(line).get("provenance", {}).get("derived_from")
            for line in path.read_text(encoding="utf-8").splitlines() if line.strip())
        if parent)


def profile_of(record: dict, view: dict, parents: frozenset[str] = frozenset()) -> Profile:
    bundle = record["bundle"]
    alert = bundle["alert"]
    flat = _flatten_event(alert.get("event") or {})
    kinds = collections.Counter(item["kind"] for item in bundle["items"])
    return Profile(
        alert_id=record["alert_id"],
        rule_title=alert["rule"]["title"],
        rule_level=alert["rule"]["level"],
        host=alert["host"],
        has_actor_account=bool(alert.get("user")),
        event_id=str(flat.get("EventID", "")),
        items=len(bundle["items"]),
        event_derived_items=sum(n for kind, n in kinds.items() if kind in EVENT_DERIVED_KINDS),
        assertions=sum(len(item["assertions"]) for item in bundle["items"]),
        command_line_items=kinds.get("command_line", 0),
        network_indicator_items=kinds.get("network_indicator", 0),
        withheld=bool(bundle.get("withheld")),
        evidence_chars=view["chars"]["evidence"],
        bare_chars=view["chars"]["bare"],
        longest_event_value=max((len(str(v)) for v in flat.values()), default=0),
        has_discrete_network_fields=any(
            f in flat for f in ("DestinationIp", "DestinationPort", "IpAddress")),
        has_process_access=("SourceImage" in flat or "TargetImage" in flat),
        is_lookalike_parent=record["alert_id"] in parents,
    )


# --------------------------------------------------------------------------- #
# The declared criteria
# --------------------------------------------------------------------------- #

@dataclass(frozen=True)
class Criterion:
    name: str
    count: int
    reason: str
    eligible: Callable[[Profile], bool]
    rank: Callable[[Profile], tuple]


CRITERIA: tuple[Criterion, ...] = (
    Criterion(
        "withheld_evidence", 1,
        "The only bundle whose evidence was dropped under the 40-item budget. Its view "
        "carries a disclosure line that is NOT an evidence id, so a parser must refuse a "
        "citation to it. n=1 in the corpus, so it could never have supported a measurement.",
        lambda p: p.withheld,
        lambda p: (p.alert_id,),
    ),
    Criterion(
        "thinnest_event_evidence", 2,
        "Fewest event-derived evidence items. These are the abstention cases: the bundle "
        "states its own ignorance and the correct behaviour is to escalate. Two of the five "
        "are spent here; three stay in the split so abstention is still measured.",
        lambda p: True,
        lambda p: (p.event_derived_items, p.alert_id),
    ),
    Criterion(
        "max_evidence_items", 1,
        "Most citable ids in one bundle - the widest space for a model to invent an id "
        "that does not exist.",
        lambda p: True,
        lambda p: (-p.items, p.alert_id),
    ),
    Criterion(
        "min_evidence_items", 1,
        "Smallest bundle, for the opposite failure: citing an id above the highest one present.",
        lambda p: True,
        lambda p: (p.items, p.alert_id),
    ),
    Criterion(
        "max_view_chars", 1,
        "Largest rendered evidence view. This is the num_ctx stress case: if the context "
        "window is set too small, this is the alert whose prompt is silently truncated.",
        lambda p: True,
        lambda p: (-p.evidence_chars, p.alert_id),
    ),
    Criterion(
        "min_view_chars", 1,
        "Smallest rendered evidence view, the floor of the prompt size range.",
        lambda p: True,
        lambda p: (p.evidence_chars, p.alert_id),
    ),
    Criterion(
        "longest_event_value", 1,
        "Longest single event value in the corpus. Quoting, escaping and per-value "
        "truncation all fail here first.",
        lambda p: True,
        lambda p: (-p.longest_event_value, p.alert_id),
    ),
    Criterion(
        "discrete_network_fields", 1,
        "One of only five alerts carrying real DestinationIp / IpAddress fields rather than "
        "addresses extracted from command text.",
        lambda p: p.has_discrete_network_fields,
        lambda p: (p.alert_id,),
    ),
    Criterion(
        "process_access_pair", 1,
        "A handle opened from one process into another, where K5 lineage describes two "
        "processes instead of a parent and a child - a shape the prompt must not confuse.",
        lambda p: p.has_process_access,
        lambda p: (p.alert_id,),
    ),
    Criterion(
        "no_actor_account", 1,
        "No actor account recorded at all, so K9 states the record's own identity instead. "
        "A model that reads that as 'ran as SYSTEM' is wrong, and this is where it shows.",
        lambda p: not p.has_actor_account,
        lambda p: (p.alert_id,),
    ),
    Criterion(
        "most_command_line_evidence", 1,
        "Most K6 command-line constructs in one bundle - the densest set of closely related "
        "statements, where a model is likeliest to cite the neighbour of what it meant.",
        lambda p: True,
        lambda p: (-p.command_line_items, p.alert_id),
    ),
    Criterion(
        "most_network_indicator_evidence", 1,
        "Most K8 network indicators, for the same reason in a different kind.",
        lambda p: True,
        lambda p: (-p.network_indicator_items, p.alert_id),
    ),
    Criterion(
        "estate_pandalab", 1,
        "One alert from the DC01.pandalab.com estate, the least represented of the three "
        "simulated environments.",
        lambda p: p.host == "DC01.pandalab.com",
        lambda p: (p.alert_id,),
    ),
    Criterion(
        "estate_mordor", 1,
        "One alert whose host string spells the mordor.local estate.",
        lambda p: p.host == "WORKSTATION5.mordor.local",
        lambda p: (p.alert_id,),
    ),
    Criterion(
        "estate_mordordc", 1,
        "One alert from MORDORDC, so all six host spellings in the corpus appear here and "
        "none of them is first seen during a scored run.",
        lambda p: p.host == "MORDORDC.theshire.local",
        lambda p: (p.alert_id,),
    ),
    Criterion(
        "lowest_rule_level", 1,
        "The least-trusted rule severity present. K2 reliability evidence matters most where "
        "the rule's own author trusts it least.",
        lambda p: True,
        lambda p: (p.level_rank, p.alert_id),
    ),
    Criterion(
        "script_block_event", 1,
        "An EventID 4104 script-block record: a single enormous text field rather than many "
        "small ones, which renders unlike every other event shape in the corpus.",
        lambda p: p.event_id == "4104",
        lambda p: (p.alert_id,),
    ),
)


# --------------------------------------------------------------------------- #
# Selection
# --------------------------------------------------------------------------- #

def load_jsonl(path: Path) -> list[dict]:
    if not path.is_file():
        raise FileNotFoundError(path)
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]


def build_profiles() -> tuple[Profile, ...]:
    """Profiles for the real alerts only, in the order real.jsonl lists them.

    Look-alikes are excluded by file membership. This function never looks at an
    `origin` field, so it cannot be the place a look-alike is identified from its content.
    """
    eligible_ids = [json.loads(line)["alert_id"]
                    for line in REAL_PATH.read_text(encoding="utf-8").splitlines()
                    if line.strip()]
    bundles = {r["alert_id"]: r for r in load_jsonl(BUNDLES_PATH)}
    views = {r["alert_id"]: r for r in load_jsonl(VIEWS_PATH)}
    missing = [aid for aid in eligible_ids if aid not in bundles or aid not in views]
    if missing:
        raise KeyError(f"{len(missing)} real alert(s) have no bundle or no view; "
                       f"run python -m enrich build (first: {missing[0]})")
    parents = lookalike_parent_ids()
    return tuple(profile_of(bundles[aid], views[aid], parents) for aid in eligible_ids)


def select(profiles: tuple[Profile, ...]) -> list[tuple[Profile, Criterion]]:
    """Apply the criteria in declared order. Deterministic, and independent of input order
    because every rank function ends in alert_id."""
    chosen: dict[str, tuple[Profile, Criterion]] = {}
    per_rule: collections.Counter = collections.Counter()
    for criterion in CRITERIA:
        taken = 0
        candidates = sorted((p for p in profiles
                             if criterion.eligible(p)
                             and p.alert_id not in chosen
                             and not p.is_lookalike_parent),
                            key=criterion.rank)
        for profile in candidates:
            if taken >= criterion.count:
                break
            if per_rule[profile.rule_title] >= MAX_PER_RULE:
                continue
            chosen[profile.alert_id] = (profile, criterion)
            per_rule[profile.rule_title] += 1
            taken += 1
    return list(chosen.values())


def payload(profiles: tuple[Profile, ...],
            chosen: list[tuple[Profile, Criterion]]) -> dict:
    ids = sorted(p.alert_id for p, _ in chosen)
    remaining = [p for p in profiles if p.alert_id not in set(ids)]
    body = {
        "quarantine_version": QUARANTINE_VERSION,
        "policy": {
            "purpose": "alerts spent on Module 3 prompt development; never scored anywhere",
            "eligible": "real alerts only; look-alike twins are excluded by design",
            "excluded_from": ["dev", "test"],
            "chosen_by": "declared structural criteria, before any prompt or model output existed",
            "max_per_rule": MAX_PER_RULE,
        },
        "criteria": [
            {"name": c.name, "count": c.count, "reason": c.reason} for c in CRITERIA
        ],
        "alert_ids": ids,
        "alerts": [
            {
                "alert_id": p.alert_id,
                "criterion": c.name,
                "rule_title": p.rule_title,
                "rule_level": p.rule_level,
                "host": p.host,
                "event_id": p.event_id,
                "evidence_items": p.items,
                "event_derived_items": p.event_derived_items,
                "assertions": p.assertions,
                "evidence_view_chars": p.evidence_chars,
                "bare_view_chars": p.bare_chars,
                "longest_event_value": p.longest_event_value,
                "withheld": p.withheld,
            }
            for p, c in sorted(chosen, key=lambda pair: pair[0].alert_id)
        ],
        "counts": {
            "real_alerts": len(profiles),
            "quarantined": len(ids),
            "remaining_for_split": len(remaining),
            "distinct_rules_quarantined": len({p.rule_title for p, _ in chosen}),
            "thin_alerts_quarantined": sum(1 for p, _ in chosen if p.event_derived_items <= 1),
            "thin_alerts_remaining": sum(1 for p in remaining if p.event_derived_items <= 1),
        },
        "ranges_quarantined": {
            "evidence_items": [min(p.items for p, _ in chosen), max(p.items for p, _ in chosen)],
            "event_derived_items": [min(p.event_derived_items for p, _ in chosen),
                                    max(p.event_derived_items for p, _ in chosen)],
            "evidence_view_chars": [min(p.evidence_chars for p, _ in chosen),
                                    max(p.evidence_chars for p, _ in chosen)],
        },
    }
    body["sha256"] = freeze_hash(body)
    return body


def freeze_hash(body: dict) -> str:
    """Identity of the set: SHA-256 over the canonical form of everything but the hash."""
    without = {k: v for k, v in body.items() if k != "sha256"}
    canonical = json.dumps(without, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    return hashlib.sha256(canonical.encode("ascii")).hexdigest()


def write(body: dict, path: Path = QUARANTINE_PATH) -> int:
    text = json.dumps(body, indent=2, sort_keys=True, ensure_ascii=True) + "\n"
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8", newline="\n") as fh:
        fh.write(text)
    return len(text.encode("utf-8"))


def read(path: Path = QUARANTINE_PATH) -> dict:
    if not path.is_file():
        raise FileNotFoundError(path)
    return json.loads(path.read_text(encoding="utf-8"))


def quarantined_ids(path: Path = QUARANTINE_PATH) -> frozenset[str]:
    """The frozen set, for corpus.split and for llm.check. Empty if not yet built."""
    try:
        return frozenset(read(path)["alert_ids"])
    except (FileNotFoundError, KeyError):
        return frozenset()


# --------------------------------------------------------------------------- #
# CLI
# --------------------------------------------------------------------------- #

def _shown(path: Path) -> str:
    """The path as the project refers to it, for messages."""
    try:
        return str(path.relative_to(PROJECT_ROOT)).replace("\\", "/")
    except ValueError:
        return str(path)


def run(refreeze: bool = False, path: Path | None = None) -> int:
    # Resolved here, not in a default argument: a default binds QUARANTINE_PATH at import
    # time, so a caller (or a test) could not point this command at another file.
    path = QUARANTINE_PATH if path is None else path
    try:
        profiles = build_profiles()
    except (FileNotFoundError, KeyError) as exc:
        print(f"FAIL  {exc}")
        return EXIT_CONFIG

    chosen = select(profiles)
    fresh = payload(profiles, chosen)

    existing = None
    if path.is_file() and not refreeze:
        existing = read(path)

    if existing is not None:
        # Two separate questions, and the second one is not enough on its own.
        #   1. Is the file internally consistent? Recompute its hash from its own contents.
        #      Comparing only the STORED hash would let anyone edit alert_ids, leave the
        #      sha256 field alone, and pass - the file would be vouching for itself.
        #   2. Is it still what the criteria select?
        stored = existing.get("sha256")
        recomputed = freeze_hash(existing)
        if stored != recomputed:
            print(f"FAIL  {_shown(path)} has been edited after it was frozen.")
            print(f"      the file records sha256 {str(stored)[:12]} but its contents hash "
                  f"to {recomputed[:12]}")
            print("      Restore it from Git, or --refreeze deliberately and disclose it.")
            return EXIT_FROZEN_MISMATCH
        if recomputed != fresh["sha256"] or existing.get("alert_ids") != fresh["alert_ids"]:
            print("FAIL  the frozen quarantine set no longer matches what the criteria select.")
            print(f"      frozen  {recomputed[:12]}  "
                  f"{len(existing.get('alert_ids', []))} alert(s)")
            print(f"      now     {fresh['sha256'][:12]}  {len(fresh['alert_ids'])} alert(s)")
            added = sorted(set(fresh["alert_ids"]) - set(existing.get("alert_ids", [])))
            gone = sorted(set(existing.get("alert_ids", [])) - set(fresh["alert_ids"]))
            if added:
                print(f"      would add:    {', '.join(added)}")
            if gone:
                print(f"      would drop:   {', '.join(gone)}")
            print("      A quarantine set is frozen BEFORE prompt development and does not move")
            print("      afterwards. If this is deliberate, --refreeze and disclose it.")
            return EXIT_FROZEN_MISMATCH
        print(f"OK    quarantine set unchanged and self-consistent, "
              f"{len(fresh['alert_ids'])} alert(s), sha256 {fresh['sha256'][:12]}")
        return EXIT_OK

    size = write(fresh, path)
    counts, ranges = fresh["counts"], fresh["ranges_quarantined"]
    verb = "refrozen" if refreeze else "frozen"
    print(f"OK    quarantine set {verb}: {counts['quarantined']} of {counts['real_alerts']} "
          f"real alerts, sha256 {fresh['sha256'][:12]}")
    print(f"      {counts['distinct_rules_quarantined']} distinct rules; "
          f"evidence items {ranges['evidence_items'][0]}-{ranges['evidence_items'][1]}, "
          f"event-derived {ranges['event_derived_items'][0]}-{ranges['event_derived_items'][1]}, "
          f"view chars {ranges['evidence_view_chars'][0]}-{ranges['evidence_view_chars'][1]}")
    print(f"      thin alerts: {counts['thin_alerts_quarantined']} spent, "
          f"{counts['thin_alerts_remaining']} left for the split")
    print(f"      {counts['remaining_for_split']} real alerts remain for dev/test")
    print(f"      wrote {_shown(path)} ({size} bytes)")
    for entry in fresh["alerts"]:
        print(f"      {entry['alert_id']}  {entry['criterion']:<31} "
              f"{entry['evidence_items']:>2} items  {entry['event_derived_items']:>2} ev  "
              f"{entry['evidence_view_chars']:>5} ch")
    return EXIT_OK
