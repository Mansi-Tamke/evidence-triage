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

AUTHORS: tuple[str, ...] = ("mansi", "pratiksha")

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
    target.write_text("".join(canonical_json(r) + "\n" for r in out), encoding="ascii")
    supported = sum(r["judgement"] == "supported" for r in out)
    return Imported(author, target, len(out), supported, len(out) - supported, identity)


# --------------------------------------------------------------------------- #
# Command line:  python -m verifier dev <sheets|import>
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
    except DevError as exc:
        print(f"ERROR: {exc}")
        return 1
    print(f"ERROR: unknown dev action {action!r}")
    return 2
