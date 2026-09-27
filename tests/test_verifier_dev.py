"""Tests for verifier.dev - rules T1 (quarantine only) and T2 (the human reference judgement).

Most tests use synthetic claims, so they say nothing about the model. The last group runs on
the real quarantine records, and is skipped where those are not present.
"""

from __future__ import annotations

import csv
import io
import json
from types import SimpleNamespace

import pytest

from verifier import dev, paths


# --------------------------------------------------------------------------- #
# Synthetic fixtures
# --------------------------------------------------------------------------- #

def _claim(cid, supports, statement, cites):
    return SimpleNamespace(claim_id=cid, supports=SimpleNamespace(value=supports),
                           statement=statement, cites=tuple(cites))


def _record(alert_id, claims):
    verdict = SimpleNamespace(claims=tuple(claims), model_decision="abstain", confidence=0.123,
                              notes="SECRET-NOTES-TEXT")
    return SimpleNamespace(alert_id=alert_id, verdict=verdict)


def _bundle(alert_id, items):
    return {"alert_id": alert_id,
            "bundle": {"items": [{"evidence_id": e, "kind": k, "statement": s}
                                 for e, k, s in items]}}


RECORDS = [
    _record("A-000000000001", [
        _claim("C1", "context", "The binary is named tool.exe.", ["E1"]),
        _claim("C2", "benign", "It ran from the system directory.", ["E1", "E2"]),
    ]),
    _record("A-000000000002", [_claim("C1", "malicious", 'Uses "-enc".', ["E1"])]),
]
BUNDLES = {
    "A-000000000001": _bundle("A-000000000001", [("E1", "process_identity", "Named tool.exe."),
                                                 ("E2", "file_path", "In System32.")]),
    "A-000000000002": _bundle("A-000000000002", [("E1", "command_line", 'Contains "-enc".')]),
}


@pytest.fixture
def synthetic(monkeypatch, tmp_path):
    monkeypatch.setattr(paths, "VERIFIER_DATA", tmp_path)
    monkeypatch.setattr(dev, "quarantine_records", lambda run_dir=None: list(RECORDS))
    monkeypatch.setattr(dev, "bundles_for", lambda ids: {i: BUNDLES[i] for i in ids})
    return tmp_path


def _fill(path, answers, edit=None):
    text = path.read_text(encoding="utf-8-sig")
    rows = list(csv.DictReader(io.StringIO(text)))
    for row, answer in zip(rows, answers):
        row["judgement"] = answer
    if edit:
        edit(rows)
    buffer = io.StringIO()
    writer = csv.DictWriter(buffer, fieldnames=dev.COLUMNS, lineterminator="\r\n")
    writer.writeheader()
    writer.writerows(rows)
    path.write_bytes(buffer.getvalue().encode("utf-8-sig"))


# --------------------------------------------------------------------------- #
# What a judge sees
# --------------------------------------------------------------------------- #

def test_one_row_per_claim_in_order(synthetic):
    rows = dev.sheet_rows()
    assert [(r["row"], r["alert_id"], r["claim_id"]) for r in rows] == [
        ("1", "A-000000000001", "C1"), ("2", "A-000000000001", "C2"),
        ("3", "A-000000000002", "C1")]


def test_only_the_cited_items_are_shown(synthetic):
    rows = dev.sheet_rows()
    assert rows[0]["cited_evidence"] == "E1 [process_identity] Named tool.exe."
    assert "E2 [file_path] In System32." in rows[1]["cited_evidence"]


def test_the_model_decision_confidence_and_notes_are_withheld(synthetic):
    text = dev.render_sheet(dev.sheet_rows())
    assert "SECRET-NOTES-TEXT" not in text
    assert "0.123" not in text
    assert "abstain" not in text


# --------------------------------------------------------------------------- #
# Writing and importing
# --------------------------------------------------------------------------- #

def test_round_trip(synthetic):
    dev.write_sheets()
    _fill(dev.sheet_path("mansi"), ["S", "unsupported", "Supported"])
    result = dev.import_sheet("mansi")
    assert (result.rows, result.supported, result.unsupported) == (3, 2, 1)
    lines = [json.loads(l) for l in result.path.read_text(encoding="ascii").splitlines()]
    assert [l["judgement"] for l in lines] == ["supported", "unsupported", "supported"]
    assert {l["sheet_sha256"] for l in lines} == {dev.sheet_sha256(dev.sheet_rows())}


def test_a_blank_judgement_is_refused(synthetic):
    dev.write_sheets()
    _fill(dev.sheet_path("mansi"), ["S", "", "U"])
    with pytest.raises(dev.DevError, match="row 2"):
        dev.import_sheet("mansi")


def test_an_unrecognised_judgement_is_refused(synthetic):
    dev.write_sheets()
    _fill(dev.sheet_path("mansi"), ["S", "maybe", "U"])
    with pytest.raises(dev.DevError, match="maybe"):
        dev.import_sheet("mansi")


def test_an_edited_claim_is_refused(synthetic):
    dev.write_sheets()

    def edit(rows):
        rows[0]["claim"] = "Something the model never said."
    _fill(dev.sheet_path("mansi"), ["S", "S", "S"], edit=edit)
    with pytest.raises(dev.DevError, match="claim"):
        dev.import_sheet("mansi")


def test_excel_rewrapping_a_cell_is_not_an_edit(synthetic):
    dev.write_sheets()

    def edit(rows):
        rows[1]["cited_evidence"] = rows[1]["cited_evidence"].replace("\n", "\r\n") + "  "
    _fill(dev.sheet_path("mansi"), ["S", "S", "U"], edit=edit)
    assert dev.import_sheet("mansi").rows == 3


def test_a_missing_row_is_refused(synthetic):
    dev.write_sheets()
    _fill(dev.sheet_path("mansi"), ["S", "S", "S"], edit=lambda rows: rows.pop())
    with pytest.raises(dev.DevError, match="rows"):
        dev.import_sheet("mansi")


def test_a_judged_sheet_is_never_overwritten(synthetic):
    dev.write_sheets()
    _fill(dev.sheet_path("pratiksha"), ["S", "S", "S"])
    with pytest.raises(dev.DevError, match="already contains judgements"):
        dev.write_sheets()


def test_an_unknown_author_is_refused(synthetic):
    with pytest.raises(dev.DevError, match="author"):
        dev.import_sheet("someone")


def test_filling_a_sheet_does_not_change_its_identity(synthetic):
    rows = dev.sheet_rows()
    filled = [dict(r, judgement="S", comment="x") for r in rows]
    assert dev.sheet_sha256(rows) == dev.sheet_sha256(filled)


# --------------------------------------------------------------------------- #
# T1: other alerts are discarded unread
# --------------------------------------------------------------------------- #

def test_non_quarantine_lines_are_never_validated(monkeypatch, tmp_path):
    """A line for another alert is dropped on its id alone - even one that is not a valid
    record - and a half-written final line is skipped."""
    (tmp_path / "records.jsonl").write_text(
        '{"alert_id": "A-ffffffffffff", "not": "a record"}\n{"alert_id": "A-0000', encoding="utf-8")
    monkeypatch.setattr(dev, "quarantine_ids", lambda: frozenset({"A-000000000001"}))
    with pytest.raises(dev.DevError, match="no evidence record"):
        dev.quarantine_records(tmp_path)


# --------------------------------------------------------------------------- #
# The real quarantine
# --------------------------------------------------------------------------- #

def _real_available() -> bool:
    try:
        dev.frozen_run_dir()
        return paths.QUARANTINE.is_file() and paths.BUNDLES.is_file()
    except dev.DevError:
        return False


real = pytest.mark.skipif(not _real_available(), reason="no frozen run on disk")


@real
def test_real_quarantine_has_18_verdicts_and_99_claims():
    records = dev.quarantine_records()
    assert len(records) == 18
    assert sum(len(r.verdict.claims) for r in records) == 99


@real
def test_real_quarantine_records_are_all_quarantined():
    ids = dev.quarantine_ids()
    assert {r.alert_id for r in dev.quarantine_records()} == ids


# --------------------------------------------------------------------------- #
# The T2 lock (synthetic reference files only - never the real one)
# --------------------------------------------------------------------------- #

def _reference(tmp_path, rows, *, sheet=None, judgement="supported", order=None):
    sheet = sheet or dev.sheet_sha256(rows)
    chosen = order or rows
    lines = [json.dumps({"author": "mansi", "row": int(r["row"]), "alert_id": r["alert_id"],
                         "claim_id": r["claim_id"], "judgement": judgement, "comment": "",
                         "sheet_sha256": sheet}) for r in chosen]
    (tmp_path / "reference-mansi.jsonl").write_text("\n".join(lines) + "\n", encoding="ascii")


def test_the_lock_refuses_when_the_reference_is_missing(synthetic):
    with pytest.raises(dev.DevError, match="T2 lock"):
        dev.check_reference_ready()


def test_the_lock_passes_on_a_complete_reference(synthetic):
    _reference(synthetic, dev.sheet_rows())
    dev.check_reference_ready()


def test_the_lock_refuses_a_reference_made_from_another_sheet(synthetic):
    _reference(synthetic, dev.sheet_rows(), sheet="0" * 64)
    with pytest.raises(dev.DevError, match="different sheet"):
        dev.check_reference_ready()


def test_the_lock_refuses_a_reference_missing_a_claim(synthetic):
    rows = dev.sheet_rows()
    _reference(synthetic, rows, order=rows[:-1])
    with pytest.raises(dev.DevError, match="exactly"):
        dev.check_reference_ready()


def test_the_lock_refuses_an_invalid_judgement(synthetic):
    _reference(synthetic, dev.sheet_rows(), judgement="maybe")
    with pytest.raises(dev.DevError, match="invalid judgement"):
        dev.check_reference_ready()


def test_only_one_reference_is_required_since_revision_1_2():
    assert dev.REFERENCE_AUTHORS == ("mansi",)


# --------------------------------------------------------------------------- #
# T3: the confusion counts
# --------------------------------------------------------------------------- #

def test_confusion_counts_each_cell_once():
    pairs = [("supported", True), ("supported", False), ("unsupported", False),
             ("unsupported", True), ("unsupported", False)]
    m = dev._confusion(pairs)
    assert (m["human_supported_verifier_supported"], m["human_supported_verifier_rejected"],
            m["human_unsupported_verifier_rejected"],
            m["human_unsupported_verifier_supported"]) == (1, 1, 2, 1)
    assert m["agree"] == 3 and m["claims"] == 5
    assert m["unsupported_caught"] == "2/3"
    assert m["rejections_the_human_agrees_with"] == "2/3"


def test_compare_refuses_before_any_run(synthetic):
    with pytest.raises(dev.DevError, match="no dev decisions"):
        dev.compare(allow_withdrawn=True)


def test_compare_refuses_since_t3_was_withdrawn(synthetic):
    """Revision 1.4: no new agreement figure may be produced by accident."""
    with pytest.raises(dev.DevError, match="withdrawn"):
        dev.compare()
