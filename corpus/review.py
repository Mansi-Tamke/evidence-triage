"""Interactive label review: a human decides every alert the proposer could not settle.

Run with:
  python -m corpus review --labeller mansi
  python -m corpus review --labeller pratiksha --only needs-review --limit 25

How it works:
  - each labeller writes their OWN file, data/alerts/labels-<name>.jsonl, and the tool never shows
    one labeller what another decided, so the second labelling stays independent (protocol S10);
  - each decision is appended immediately, so quitting or a crash never loses finished work, and
    re-running continues where you stopped;
  - an R1 proposal can be accepted with Enter, but it is still a human confirming it;
  - every manual decision records which protocol rule was applied and a rationale in your words;
  - excluded alerts (protocol S6) go to data/alerts/exclusions-<name>.jsonl with their reason,
    and are never silently dropped;
  - quarantined alerts (protocol S8a) are never shown: they need no label and must not get one.

Keys:  m = malicious   b = benign   x = exclude   s = skip for now   q = save and quit
       Enter on a proposed alert = accept the R1 proposal

Exit codes: 0 ok, 2 input missing.
"""

from __future__ import annotations

import json
import re
from datetime import datetime, timezone
from pathlib import Path

from corpus.fetch import EXIT_CONFIG, EXIT_OK
from corpus.models import Label

PROJECT_ROOT = Path(__file__).resolve().parent.parent
ALERTS_DIR = PROJECT_ROOT / "data" / "alerts"
PROPOSALS_PATH = ALERTS_DIR / "label-proposals.jsonl"

# A rule can only be offered for the label it supports. R3 is the malicious rule; R2 and R4 are
# the benign ones. Offering all three let a reviewer save "benign, because R3", a contradiction.
MALICIOUS_RULES = ("R3",)
BENIGN_RULES = ("R2", "R4")
EXCLUSION_RULES = ("R5", "R6")
RULE_HELP = {
    "R2": "documented legitimate activity - the dataset or template says this is normal",
    "R3": "deciding facts make it malicious - suspicious path, parent, obfuscation, credential access",
    "R4": "a legitimate explanation covers it - signed agent, documented service account, maintenance",
    "R5": "conflict: suspicious and legitimate explanations both fit, nothing settles it",
    "R6": "undecidable from what the system can ever see",
}
MIN_RATIONALE_CHARS = 20
PREVIEW_CHARS = 300


def labels_path(labeller: str) -> Path:
    return ALERTS_DIR / f"labels-{labeller}.jsonl"


def exclusions_path(labeller: str) -> Path:
    return ALERTS_DIR / f"exclusions-{labeller}.jsonl"


def load_jsonl(path: Path) -> list[dict]:
    if not path.is_file():
        return []
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]


def append_jsonl(path: Path, record: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("a", encoding="utf-8", newline="\n") as handle:
        handle.write(json.dumps(record, sort_keys=True, ensure_ascii=True) + "\n")


def pending(proposals: list[dict], done_ids: set[str], only: str) -> list[dict]:
    wanted = {"all": {"proposed", "needs_review"},
              "proposed": {"proposed"},
              "needs-review": {"needs_review"}}[only]
    return [p for p in proposals if p["status"] in wanted and p["alert_id"] not in done_ids]


def make_label(proposal: dict, decision: str, rationale: str, techniques: list[str],
               labeller: str, now: datetime, from_proposal: bool) -> Label:
    return Label(
        alert_id=proposal["alert_id"],
        label=decision,
        label_source="dataset_metadata" if from_proposal else "manual_review",
        rationale=rationale,
        attack_techniques=techniques,
        labelled_by=labeller,
        labelled_at=now,
    )


def format_alert(proposal: dict, position: int, total: int) -> str:
    lines = [
        "=" * 78,
        f"[{position}/{total}]  {proposal['alert_id']}   status: {proposal['status']}",
        f"  rule      {proposal['rule_title']}  ({proposal['rule_level']})",
        f"  dataset   {proposal['dataset']}  \"{proposal['dataset_title']}\"  "
        f"documents {', '.join(proposal['documented_technique']) or 'nothing'}",
        f"  host      {proposal['host']}    user: {proposal['user']}    at {proposal['timestamp']}",
    ]
    if proposal["signals"]["technique_near_match"]:
        lines.append(f"  NOTE      rule and dataset share only the parent technique "
                     f"{', '.join(proposal['signals']['technique_near_match'])} - not proof of the documented step")
    lines.append("  evidence:")
    for field, value in proposal["evidence_fields"].items():
        text = value if len(value) <= PREVIEW_CHARS else value[:PREVIEW_CHARS] + "..."
        lines.append(f"    {field:<18} {text}")
    if proposal["status"] == "proposed":
        lines.append("  PROPOSED  malicious (protocol R1)")
        lines.append(f"    {proposal['proposed_rationale']}")
        lines.append("  [Enter] accept   m malicious   b benign   x exclude   s skip   q quit")
    else:
        lines.append("  no label proposed - decide from the evidence above")
        lines.append("  m malicious   b benign   x exclude   s skip   q quit")
    return "\n".join(lines)


def ask_rule(ask, say, rules: tuple[str, ...]) -> str | None:
    """Ask which rule applies. With only one possible rule, it is used without asking."""
    if len(rules) == 1:
        say(f"  rule {rules[0]}: {RULE_HELP[rules[0]]}")
        return rules[0]
    while True:
        for rule in rules:
            say(f"    {rule}  {RULE_HELP[rule]}")
        answer = ask(f"  rule [{'/'.join(rules)}], or Enter to go back: ").strip().upper()
        if answer in ("", "BACK", "S", "SKIP"):
            return None
        if answer not in rules:
            say(f"  not one of {', '.join(rules)} - type just the code, e.g. {rules[-1]}")
            continue
        return answer


def ask_techniques(ask, say) -> list[str]:
    """Ask for ATT&CK ids until they are valid or the reviewer leaves it blank."""
    while True:
        raw = ask("  ATT&CK techniques, comma separated, or blank: ").strip()
        techniques = [t.strip().upper() for t in raw.split(",") if t.strip()]
        bad = [t for t in techniques if not re.fullmatch(r"T\d{4}(\.\d{3})?", t)]
        if not bad:
            return techniques
        say(f"  not ATT&CK ids: {', '.join(bad)} - use the form T1059.001, or leave blank")


def ask_rationale(ask, say, rules: tuple[str, ...]) -> tuple[str, str] | None:
    """Return (rule, full rationale), or None if the reviewer backs out to the key prompt."""
    while True:
        rule = ask_rule(ask, say, rules)
        if rule is None:
            return None
        while True:
            text = ask("  why? name the field values that decided it: ").strip()
            if text.lower() == "back":
                break
            if text.upper() in rules:
                say("  that is the rule code again - write the reason in words")
                continue
            rationale = f"Protocol {rule}: {text}"
            if len(rationale) < MIN_RATIONALE_CHARS or len(text) < 10:
                say("  too short - name the field values that decided it")
                continue
            return rule, rationale


def review(proposals: list[dict], labeller: str, only: str, limit: int | None,
           ask=input, say=print, now=None) -> dict:
    done = {record["alert_id"] for record in load_jsonl(labels_path(labeller))}
    done |= {record["alert_id"] for record in load_jsonl(exclusions_path(labeller))}
    queue = pending(proposals, done, only)
    if limit is not None:
        queue = queue[:limit]

    counts = {"malicious": 0, "benign": 0, "excluded": 0, "skipped": 0,
              "accepted_proposals": 0, "already_done": len(done)}
    total = len(queue)

    for position, proposal in enumerate(queue, start=1):
        say(format_alert(proposal, position, total))
        while True:
            try:
                key = ask("  > ").strip().lower()
            except (KeyboardInterrupt, EOFError):
                # Ctrl+C means "stop now". Everything decided so far is already on disk.
                say("")
                counts["skipped"] += total - position + 1
                return counts
            if key == "q":
                counts["skipped"] += total - position + 1
                return counts
            if key == "s":
                counts["skipped"] += 1
                break
            if key == "" and proposal["status"] == "proposed":
                label = make_label(proposal, "malicious", proposal["proposed_rationale"],
                                   proposal["proposed_attack_techniques"], labeller,
                                   now or datetime.now(timezone.utc), from_proposal=True)
                append_jsonl(labels_path(labeller), json.loads(label.model_dump_json()))
                counts["malicious"] += 1
                counts["accepted_proposals"] += 1
                say("  saved: malicious (R1 proposal accepted)")
                break
            if key in ("m", "b"):
                answer = ask_rationale(ask, say, MALICIOUS_RULES if key == "m" else BENIGN_RULES)
                if answer is None:
                    continue
                _, rationale = answer
                techniques = ask_techniques(ask, say) if key == "m" else []
                try:
                    label = make_label(proposal, "malicious" if key == "m" else "benign", rationale,
                                       techniques, labeller, now or datetime.now(timezone.utc),
                                       from_proposal=False)
                except Exception as exc:                      # invalid technique id, short rationale
                    say(f"  rejected: {exc}")
                    continue
                append_jsonl(labels_path(labeller), json.loads(label.model_dump_json()))
                counts["malicious" if key == "m" else "benign"] += 1
                say(f"  saved: {'malicious' if key == 'm' else 'benign'}")
                break
            if key == "x":
                answer = ask_rationale(ask, say, EXCLUSION_RULES)
                if answer is None:
                    continue
                rule, rationale = answer
                append_jsonl(exclusions_path(labeller), {
                    "alert_id": proposal["alert_id"], "rule": rule, "reason": rationale,
                    "excluded_by": labeller,
                    "excluded_at": (now or datetime.now(timezone.utc)).isoformat(),
                })
                counts["excluded"] += 1
                say(f"  saved: excluded ({rule})")
                break
            say("  keys: m malicious, b benign, x exclude, s skip, q quit"
                + (", Enter accept proposal" if proposal["status"] == "proposed" else ""))
    return counts


def run(labeller: str, only: str = "all", limit: int | None = None) -> int:
    if not PROPOSALS_PATH.is_file():
        print(f"[FAIL] {PROPOSALS_PATH} not found - run `python -m corpus propose` first")
        return EXIT_CONFIG

    # Quarantined alerts are never shown. They are scored nowhere and need no label
    # (labelling protocol 8a.8), and their model output has been seen, so a label made on
    # one would not be independent. Hiding them here is simpler than asking a person to
    # recognise twelve ids on sight.
    from corpus.quarantine import quarantined_ids
    held = quarantined_ids()
    proposals = [p for p in load_jsonl(PROPOSALS_PATH) if p["alert_id"] not in held]
    if held:
        print(f"corpus review - {len(held)} quarantined alert(s) held out: never shown, never labelled")
    counts = review(proposals, labeller, only, limit)

    print("=" * 78)
    print(f"labeller: {labeller}")
    print(f"  malicious  {counts['malicious']:>4}   (accepted R1 proposals: {counts['accepted_proposals']})")
    print(f"  benign     {counts['benign']:>4}")
    print(f"  excluded   {counts['excluded']:>4}")
    print(f"  skipped    {counts['skipped']:>4}")
    print(f"  labelled before this session: {counts['already_done']}")
    print(f"RESULT: labels -> {labels_path(labeller).relative_to(PROJECT_ROOT).as_posix()}")
    return EXIT_OK