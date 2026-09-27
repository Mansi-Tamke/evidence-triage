"""Development tooling for Module 4. The ONLY code in verifier/ allowed to open the quarantine.

Implements docs/verifier-spec.md rules T1 and T2.

T1 - DEVELOPMENT HAPPENS ON THE QUARANTINE ONLY
-----------------------------------------------
The full-corpus batch appends to the same records.jsonl as the quarantine pass. Every function
here selects the 18 quarantined alerts' `evidence` verdicts and discards every other line the
moment its alert id is known. Nothing about a discarded record is kept, counted by content,
or printed.

T2 - THE HUMAN REFERENCE JUDGEMENT
----------------------------------
Before the verifier is run on any verdict, both authors independently judge every quarantine
claim. This module writes one judging sheet per author and reads the filled sheet back into
data/verifier/reference-<author>.jsonl.

What a judge is shown, and what is withheld, is a design decision:

  SHOWN     the claim's statement, which way it points (`supports`), and the statement and
            kind of each item it cites - exactly the basis rule R5 says the claim rests on.
  WITHHELD  the model's decision, confidence, abstain reason and notes, and the claim's other
            evidence. A judge who can see that the model abstained, or what it wrote in its
            notes, is judging the model rather than the claim.

The sheet is CSV so it opens in Excel with nothing installed. The import refuses a sheet whose
claim or evidence columns were edited, a blank or unrecognised judgement, and a missing or
duplicated row: the reference is only worth having if it is a judgement of exactly these 99
claims.

Since specification revision 1.2 the reference is ONE annotator's (REFERENCE_AUTHORS). A sheet
issued to a second author is kept but not required.

THE T2 LOCK
-----------
`python -m verifier dev run` is the first time the verifier sees a real claim. It refuses to
start unless every required reference file exists, holds one valid judgement per issued claim,
and names the sheet digest of the claims issued today. The rule is enforced by the code, not by
remembering it. The first time the run succeeds, its UTC time is written to dev-run.json and
never overwritten: that is the date a later second judgement is compared against (rule T2).
"""

from __future__ import annotations

import csv
import io
import json
from dataclasses import dataclass
from pathlib import Path

from enrich.canon import canonical_json, digest
from llm.models import Configuration, RunRecord

from verifier import paths

AUTHORS: tuple[str, ...] = ("mansi", "pratiksha")      # sheets issued at step 4.4
REFERENCE_AUTHORS: tuple[str, ...] = ("mansi",)         # required by T2 since revision 1.2

JUDGEMENTS: dict[str, str] = {
    "supported": "supported", "s": "supported",
    "unsupported": "unsupported", "u": "unsupported",
}

COLUMNS: tuple[str, ...] = ("row", "alert_id", "claim_id", "supports", "claim",
                            "cited_evidence", "judgement", "comment")
FIXED_COLUMNS: tuple[str, ...] = COLUMNS[:6]     # a judge must not edit these

QUESTION = ("Is everything this statement asserts either stated in the cited items, or a "
            "direction the cited items can bear?")


class DevError(RuntimeError):
    """A development input is not what T1 or T2 requires. The message says what to do."""


# --------------------------------------------------------------------------- #
# T1 - selecting the quarantine verdicts
# --------------------------------------------------------------------------- #

def quarantine_ids() -> frozenset[str]:
    from corpus import quarantine
    body = quarantine.read(paths.QUARANTINE)
    if body.get("sha256") != quarantine.freeze_hash(body):
        raise DevError(f"{paths.relative(paths.QUARANTINE)} was edited after freezing; "
                       "run python -m verifier check")
    return frozenset(body["alert_ids"])


def frozen_run_dir() -> Path:
    from verifier.check import frozen_runs
    runs = frozen_runs()
    if len(runs) != 1:
        raise DevError(f"expected exactly one run under prompt {paths.FROZEN_PROMPT_VERSION}, "
                       f"found {len(runs)}: {[name for name, _ in runs]}")
    return paths.RUNS / runs[0][0]


def quarantine_records(run_dir: Path | None = None) -> list[RunRecord]:
    """The quarantine's `evidence` records, run index 0, one per alert, sorted by alert id.

    A final line without a newline is skipped: the batch may be half-way through writing it,
    and it cannot be a quarantine record anyway, because those were all written first.
    """
    wanted = quarantine_ids()
    run_dir = run_dir or frozen_run_dir()
    found: dict[str, RunRecord] = {}
    with (run_dir / "records.jsonl").open("r", encoding="utf-8", newline="") as handle:
        for line in handle:
            if not line.endswith("\n"):
                continue
            raw = json.loads(line)
            if raw.get("alert_id") not in wanted:
                continue                       # T1: discarded the moment its id is known
            if raw.get("configuration") != Configuration.EVIDENCE.value or raw.get("run_index"):
                continue
            record = RunRecord.model_validate(raw)
            if record.alert_id in found:
                raise DevError(f"{record.alert_id} has two evidence records at run index 0")
            found[record.alert_id] = record
    missing = sorted(wanted - set(found))
    if missing:
        raise DevError(f"{len(missing)} quarantine alert(s) have no evidence record: {missing[:3]}")
    failed = sorted(a for a, r in found.items() if r.verdict is None)
    if failed:
        raise DevError(f"{len(failed)} quarantine record(s) have no verdict: {failed[:3]}")
    return [found[alert_id] for alert_id in sorted(found)]


def bundles_for(alert_ids: frozenset[str]) -> dict[str, dict]:
    """The bundle of each named alert, from the pinned bundles.jsonl."""
    out: dict[str, dict] = {}
    with paths.BUNDLES.open("r", encoding="ascii") as handle:
        for line in handle:
            record = json.loads(line)
            alert_id = record["alert_id"]
            if alert_id in alert_ids:
                out[alert_id] = record
    missing = alert_ids - set(out)
    if missing:
        raise DevError(f"no bundle for {sorted(missing)[:3]}")
    return out


# --------------------------------------------------------------------------- #
# T2 - the judging sheet
# --------------------------------------------------------------------------- #

def cited_text(bundle_record: dict, cites: tuple[str, ...]) -> str:
    items = {item["evidence_id"]: item for item in bundle_record["bundle"]["items"]}
    return "\n".join(f"{eid} [{items[eid]['kind']}] {items[eid]['statement']}" for eid in cites)


def sheet_rows(records: list[RunRecord] | None = None) -> list[dict[str, str]]:
    """One row per claim, in alert-id order then claim order. Judgement columns blank."""
    records = records if records is not None else quarantine_records()
    bundles = bundles_for(frozenset(r.alert_id for r in records))
    rows: list[dict[str, str]] = []
    for record in records:
        assert record.verdict is not None
        for claim in record.verdict.claims:
            rows.append({
                "row": str(len(rows) + 1),
                "alert_id": record.alert_id,
                "claim_id": claim.claim_id,
                "supports": claim.supports.value,
                "claim": claim.statement,
                "cited_evidence": cited_text(bundles[record.alert_id], claim.cites),
                "judgement": "",
                "comment": "",
            })
    return rows


def sheet_sha256(rows: list[dict[str, str]]) -> str:
    """Identity of WHAT was judged: the fixed columns only, so filling a sheet leaves it equal."""
    return digest([[row[c] for c in FIXED_COLUMNS] for row in rows])


def sheet_path(author: str) -> Path:
    return paths.VERIFIER_DATA / f"sheet-{author}.csv"


def reference_path(author: str) -> Path:
    return paths.VERIFIER_DATA / f"reference-{author}.jsonl"


def render_sheet(rows: list[dict[str, str]]) -> str:
    buffer = io.StringIO()
    writer = csv.DictWriter(buffer, fieldnames=COLUMNS, lineterminator="\n")
    writer.writeheader()
    writer.writerows(rows)
    return buffer.getvalue()


def _has_judgements(path: Path) -> bool:
    if not path.is_file():
        return False
    with path.open("r", encoding="utf-8-sig", newline="") as handle:
        return any((row.get("judgement") or "").strip() for row in csv.DictReader(handle))


def write_sheets(force: bool = False) -> list[tuple[Path, int, int]]:
    """Write one blank sheet per author. Refuses to overwrite a sheet that has judgements."""
    rows = sheet_rows()
    text = render_sheet(rows)
    written: list[tuple[Path, int, int]] = []
    paths.VERIFIER_DATA.mkdir(parents=True, exist_ok=True)
    for author in AUTHORS:
        path = sheet_path(author)
        if _has_judgements(path) and not force:
            raise DevError(f"{paths.relative(path)} already contains judgements; "
                           "refusing to overwrite it")
        data = text.encode("utf-8-sig")        # the BOM makes Excel read it as UTF-8
        path.write_bytes(data)
        written.append((path, len(rows), len(data)))
    return written


def _norm(text: str) -> str:
    """Excel may re-wrap line endings or trim a cell; neither changes what was judged."""
    return " ".join(text.split())


@dataclass(frozen=True)
class Imported:
    author: str
    path: Path
    rows: int
    supported: int
    unsupported: int
    sheet_sha256: str


def import_sheet(author: str) -> Imported:
    """Read a filled sheet, check it is the sheet that was issued, write the reference file."""
    if author not in AUTHORS:
        raise DevError(f"author must be one of {AUTHORS}")
    path = sheet_path(author)
    if not path.is_file():
        raise DevError(f"{paths.relative(path)} not found; run python -m verifier dev sheets")
    expected = sheet_rows()
    try:
        with path.open("r", encoding="utf-8-sig", newline="") as handle:
            reader = csv.DictReader(handle)
            header = tuple(reader.fieldnames or ())
            filled = list(reader)
    except UnicodeDecodeError:
        raise DevError(f"{paths.relative(path)} is not UTF-8; in Excel use "
                       "File > Save As > 'CSV UTF-8 (Comma delimited)'") from None
    if header[:len(COLUMNS)] != COLUMNS:
        raise DevError(f"columns are {header}; expected {COLUMNS}")
    if len(filled) != len(expected):
        raise DevError(f"sheet has {len(filled)} rows; the issued sheet has {len(expected)}")

    problems: list[str] = []
    out: list[dict] = []
    for issued, row in zip(expected, filled):
        where = f"row {issued['row']}"
        for column in FIXED_COLUMNS:
            if _norm(row.get(column) or "") != _norm(issued[column]):
                problems.append(f"{where}: column {column!r} was edited")
                break
        answer = JUDGEMENTS.get((row.get("judgement") or "").strip().lower())
        if answer is None:
            problems.append(f"{where}: judgement {row.get('judgement')!r} is not "
                            "supported / unsupported (or S / U)")
            continue
        out.append({"author": author, "row": int(issued["row"]),
                    "alert_id": issued["alert_id"], "claim_id": issued["claim_id"],
                    "judgement": answer, "comment": (row.get("comment") or "").strip()})
    if problems:
        shown = "; ".join(problems[:5])
        raise DevError(f"{len(problems)} problem(s) in {paths.relative(path)}: {shown}")

    identity = sheet_sha256(expected)
    for record in out:
        record["sheet_sha256"] = identity
    target = reference_path(author)
    # write_bytes, not write_text: on Windows write_text turns every "\n" into "\r\n", and a
    # canonical record file must be byte-identical on every platform.
    target.write_bytes("".join(canonical_json(r) + "\n" for r in out).encode("ascii"))
    supported = sum(r["judgement"] == "supported" for r in out)
    return Imported(author, target, len(out), supported, len(out) - supported, identity)


# --------------------------------------------------------------------------- #
# The T2 lock, and the first verifier run on the quarantine
# --------------------------------------------------------------------------- #

def dev_decisions_path() -> Path:
    return paths.VERIFIER_DATA / "dev-decisions.jsonl"


def dev_run_path() -> Path:
    return paths.VERIFIER_DATA / "dev-run.json"


def check_reference_ready(rows: list[dict[str, str]] | None = None) -> None:
    """Raise unless every required reference exists and judges exactly the issued claims.
    Reads only the structure of the file - counts, ids, digests - never reports a judgement."""
    rows = rows if rows is not None else sheet_rows()
    identity = sheet_sha256(rows)
    issued = [(r["alert_id"], r["claim_id"]) for r in rows]
    for author in REFERENCE_AUTHORS:
        path = reference_path(author)
        if not path.is_file():
            raise DevError(f"T2 lock: {paths.relative(path)} does not exist; the verifier may not "
                           f"run on any claim before it does. Run python -m verifier dev import "
                           f"--author {author}")
        lines = [json.loads(line) for line in path.read_text(encoding="ascii").splitlines()]
        if [(l.get("alert_id"), l.get("claim_id")) for l in lines] != issued:
            raise DevError(f"T2 lock: {paths.relative(path)} does not judge exactly the "
                           f"{len(issued)} issued claims in order; re-import it")
        if {l.get("sheet_sha256") for l in lines} != {identity}:
            raise DevError(f"T2 lock: {paths.relative(path)} was made from a different sheet "
                           f"than the one issued; re-import it")
        if any(l.get("judgement") not in ("supported", "unsupported") for l in lines):
            raise DevError(f"T2 lock: {paths.relative(path)} has an invalid judgement")


@dataclass(frozen=True)
class DevRun:
    path: Path
    size: int
    decisions: list[dict]
    first_run_utc: str


def run_dev() -> DevRun:
    """Rule T2's lock, then every quarantine evidence verdict through the verifier, written as
    decision records for the three configurations that share the evidence view (rule P8)."""
    from datetime import datetime, timezone

    from enrich.refs import Store

    from verifier.claims import BundleFault, BundleIndex
    from verifier.records import EVIDENCE_VIEW_CONFIGURATIONS, decision_records

    records = quarantine_records()
    check_reference_ready(sheet_rows(records))

    bundles = bundles_for(frozenset(r.alert_id for r in records))
    refs = Store()
    decisions: list[dict] = []
    for record in records:
        index = BundleIndex(bundles[record.alert_id], refs)
        if index.hash != record.bundle_hash:
            raise BundleFault(f"{record.alert_id}: run record names bundle "
                              f"{record.bundle_hash[:12]}, pinned bundle is {index.hash[:12]}")
        decisions.extend(decision_records(record, index, EVIDENCE_VIEW_CONFIGURATIONS))

    target = dev_decisions_path()
    data = "".join(canonical_json(d) + "\n" for d in decisions).encode("ascii")
    target.write_bytes(data)

    stamp = dev_run_path()
    if stamp.is_file():
        first = json.loads(stamp.read_text(encoding="ascii"))["first_run_utc"]
    else:
        first = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        stamp.write_bytes((canonical_json({"first_run_utc": first,
                                           "spec_version": decisions[0]["verifier_spec_version"],
                                           "tables_sha256": decisions[0]["tables_sha256"]})
                           + "\n").encode("ascii"))
    return DevRun(target, len(data), decisions, first)


def summarise(decisions: list[dict]) -> list[str]:
    """Counts only: what was checked and what the policy decided. No claim text."""
    from collections import Counter

    from verifier import policy

    lines: list[str] = []
    verified = [d for d in decisions if d["configuration"] == "verified"]
    claims = [c for d in verified for c in d["claims"]]
    lines.append(f"  verdicts {len(verified)}, claims checked {len(claims)}")
    status = Counter(c["status"] for c in claims)
    lines.append(f"  supported {status['supported']}, rejected {status['rejected']}")
    for rule in ("V1", "V2", "V3", "V4"):
        any_ = sum(rule in c["reasons"] for c in claims)
        primary = sum(c["primary_reason"] == rule for c in claims)
        lines.append(f"    {rule}: fails {any_:3d} claim(s), primary reason for {primary:3d}")
    lines.append(f"  unanchored claims {sum(not c['anchored'] for c in claims)}")
    lenient = sum(not any(r in policy.VARIANTS["lenient"] for r in c["reasons"]) for c in claims)
    lines.append(f"  supported under the T6 lenient variant {lenient}")
    for configuration in ("evidence", "verified", "full"):
        finals = Counter(d["final_decision"] for d in decisions
                         if d["configuration"] == configuration)
        reasons = Counter(d["policy_reason"] for d in decisions
                          if d["configuration"] == configuration and d["policy_reason"])
        lines.append(f"  {configuration:9s} final {dict(sorted(finals.items()))}"
                     + (f"  reasons {dict(sorted(reasons.items()))}" if reasons else ""))
    agree = Counter(d["reason_agrees"] for d in verified)
    lines.append(f"  model abstain_reason vs derived (Q3): {dict(sorted((str(k), v) for k, v in agree.items()))}")
    return lines


# --------------------------------------------------------------------------- #
# T3 - the verifier measured against the reference
# --------------------------------------------------------------------------- #

def compare_paths() -> tuple[Path, Path]:
    return (paths.VERIFIER_DATA / "dev-compare.json",
            paths.VERIFIER_DATA / "dev-disagreements.csv")


def _confusion(pairs: list[tuple[str, bool]]) -> dict[str, int | str]:
    """pairs of (human judgement, verifier supported?). Counts only; ratios given as n/d."""
    both_s = sum(h == "supported" and v for h, v in pairs)
    both_u = sum(h == "unsupported" and not v for h, v in pairs)
    human_s_ver_rej = sum(h == "supported" and not v for h, v in pairs)
    human_u_ver_sup = sum(h == "unsupported" and v for h, v in pairs)
    human_u = both_u + human_u_ver_sup
    rejected = both_u + human_s_ver_rej
    return {
        "claims": len(pairs),
        "agree": both_s + both_u,
        "human_supported_verifier_supported": both_s,
        "human_unsupported_verifier_rejected": both_u,
        "human_supported_verifier_rejected": human_s_ver_rej,
        "human_unsupported_verifier_supported": human_u_ver_sup,
        "unsupported_caught": f"{both_u}/{human_u}",
        "rejections_the_human_agrees_with": f"{both_u}/{rejected}",
    }


T3_WITHDRAWN = "1.4"      # the specification revision that withdrew T3


def compare(allow_withdrawn: bool = False) -> dict:
    """Rule T3. Reads the dev decision records and the reference; never changes either.

    Withdrawn by specification revision 1.4: the reference is not a valid yardstick and no blind
    replacement exists. The function is kept, and its tests, so that the withdrawn figures in
    dev-compare.json stay reproducible from the files that produced them - but the command
    refuses to run unless `allow_withdrawn` is passed, so no new figure is made by accident.
    """
    from collections import Counter

    from verifier import policy

    if not allow_withdrawn:
        raise DevError(f"T3 was withdrawn by specification revision {T3_WITHDRAWN}: the reference "
                       "is not a valid yardstick, so no agreement figure is computed. The "
                       "withdrawn figures stay in dev-compare.json as a record.")
    decisions_file = dev_decisions_path()
    if not decisions_file.is_file():
        raise DevError("no dev decisions yet; run python -m verifier dev run")
    rows = sheet_rows()
    check_reference_ready(rows)
    by_key = {(r["alert_id"], r["claim_id"]): r for r in rows}
    human: dict[tuple[str, str], dict] = {}
    for author in REFERENCE_AUTHORS:
        for line in reference_path(author).read_text(encoding="ascii").splitlines():
            ref = json.loads(line)
            human[(ref["alert_id"], ref["claim_id"])] = ref

    verified = [json.loads(l) for l in decisions_file.read_text(encoding="ascii").splitlines()]
    verified = [d for d in verified if d["configuration"] == "verified"]
    claims = [(d["alert_id"], c) for d in verified for c in d["claims"]]
    if len(claims) != len(rows):
        raise DevError(f"{len(claims)} checked claims but {len(rows)} issued")

    lenient_rules = policy.VARIANTS["lenient"]
    strict_pairs, lenient_pairs = [], []
    per_rule: Counter = Counter()
    per_direction: Counter = Counter()
    false_rejection_families: Counter = Counter()
    disagreements: list[dict[str, str]] = []
    for alert_id, c in claims:
        ref = human[(alert_id, c["claim_id"])]
        h = ref["judgement"]
        strict_ok = c["status"] == "supported"
        lenient_ok = not any(r in lenient_rules for r in c["reasons"])
        strict_pairs.append((h, strict_ok))
        lenient_pairs.append((h, lenient_ok))
        for rule in c["reasons"]:
            per_rule[f"{rule} fires | human {h}"] += 1
        per_direction[f"{c['supports']} | human {h} | verifier {c['status']}"] += 1
        if h == "supported" and not strict_ok:
            for t in c["judgement_terms"]:
                if not t["exempt"]:
                    false_rejection_families[t["family"]] += 1
        if (h == "supported") != strict_ok:
            row = by_key[(alert_id, c["claim_id"])]
            disagreements.append({
                "row": row["row"], "alert_id": alert_id, "claim_id": c["claim_id"],
                "supports": c["supports"], "human": h, "verifier": c["status"],
                "reasons": " ".join(c["reasons"]),
                "judgement_terms": " ".join(t["form"] for t in c["judgement_terms"]
                                            if not t["exempt"]),
                "ungrounded_anchors": " | ".join(a["text"] for a in c["anchors"]
                                                 if not a["grounded"]),
                "human_comment": ref.get("comment", ""),
                "claim": row["claim"], "cited_evidence": row["cited_evidence"],
            })

    report = {
        "spec_version": verified[0]["verifier_spec_version"],
        "tables_sha256": verified[0]["tables_sha256"],
        "reference_authors": list(REFERENCE_AUTHORS),
        "strict": _confusion(strict_pairs),
        "lenient": _confusion(lenient_pairs),
        "rule_by_human": dict(sorted(per_rule.items())),
        "direction_by_human_by_verifier": dict(sorted(per_direction.items())),
        "false_rejection_judgement_families": dict(false_rejection_families.most_common()),
        "disagreements": len(disagreements),
    }
    json_path, csv_path = compare_paths()
    json_path.write_bytes((json.dumps(report, indent=2, sort_keys=False) + "\n").encode("ascii"))
    buffer = io.StringIO()
    writer = csv.DictWriter(buffer, fieldnames=list(disagreements[0]) if disagreements
                            else ["row"], lineterminator="\n")
    writer.writeheader()
    writer.writerows(disagreements)
    csv_path.write_bytes(buffer.getvalue().encode("utf-8-sig"))
    return report


# --------------------------------------------------------------------------- #
# Command line:  python -m verifier dev <sheets|import|run|compare>
# --------------------------------------------------------------------------- #

def run(action: str, author: str | None = None, force: bool = False) -> int:
    try:
        if action == "sheets":
            written = write_sheets(force=force)
            print("judging sheets written (rule T2); judge alone, do not compare until both "
                  "are imported")
            for path, rows, size in written:
                print(f"  {paths.relative(path)}  {rows} claims, {size:,} bytes")
            print(f"  sheet sha256 {sheet_sha256(sheet_rows())}")
            print(f"  question: {QUESTION}")
            return 0
        if action == "import":
            if author is None:
                raise DevError("--author is required")
            result = import_sheet(author)
            print(f"imported {result.rows} judgements from {author}: "
                  f"{result.supported} supported, {result.unsupported} unsupported")
            print(f"  wrote {paths.relative(result.path)}")
            print(f"  sheet sha256 {result.sheet_sha256}")
            return 0
        if action == "run":
            result = run_dev()
            print("verifier run on the quarantine (rule T1), after the T2 lock passed")
            print(f"  wrote {paths.relative(result.path)}  {len(result.decisions)} decision "
                  f"records, {result.size:,} bytes")
            print(f"  first run {result.first_run_utc}")
            for line in summarise(result.decisions):
                print(line)
            return 0
        if action == "compare":
            report = compare()
            json_path, csv_path = compare_paths()
            print(f"verifier against the reference (rule T3), spec {report['spec_version']}")
            for variant in ("strict", "lenient"):
                m = report[variant]
                print(f"  {variant:8s} agree {m['agree']}/{m['claims']}, unsupported caught "
                      f"{m['unsupported_caught']}, rejections the human agrees with "
                      f"{m['rejections_the_human_agrees_with']}")
            for key, value in report["rule_by_human"].items():
                print(f"    {key}: {value}")
            print(f"  judgement families behind false rejections: "
                  f"{report['false_rejection_judgement_families']}")
            print(f"  wrote {paths.relative(json_path)} and {paths.relative(csv_path)} "
                  f"({report['disagreements']} disagreements)")
            return 0
    except DevError as exc:
        print(f"ERROR: {exc}")
        return 1
    print(f"ERROR: unknown dev action {action!r}")
    return 2
