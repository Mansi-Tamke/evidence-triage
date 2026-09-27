"""Tests for verifier.tables - docs/verifier-spec.md Tables A, A-ext, J, K and rule X3.

Three kinds of test:
  1. The code's tables equal the tables printed in the specification, read from the file.
  2. The tables hash to the digest pinned for the current specification version (X3).
  3. Each anchor pattern and the judgement pattern behave as the spec's wording says, on
     SYNTHETIC sentences only. No model output is used here: these tests define the
     patterns, and defining them against real claims would be fitting them to the model.
"""

from __future__ import annotations

import re

import pytest

from enrich.models import EvidenceKind
from verifier import paths, tables

SPEC = paths.VERIFIER_SPEC.read_text(encoding="utf-8")


def spec_version() -> str:
    line = next(l for l in SPEC.splitlines() if l.startswith("**Version:**"))
    return line.split("**Version:**", 1)[1].split()[0]


# --------------------------------------------------------------------------- #
# 1. Code equals specification
# --------------------------------------------------------------------------- #

def test_table_a_order_and_names_match_the_spec():
    rows = re.findall(r"^\| (A\d+) \| `(\w+)` \|", SPEC, re.MULTILINE)
    assert rows == [(order, name) for order, name, _ in tables.ANCHOR_CLASSES]


def test_table_a_ext_matches_the_spec():
    start = SPEC.index("**Table A-ext")
    block = SPEC[start:SPEC.index("\n\n", start)]
    listed = " ".join(re.findall(r"`([^`]+)`", block.split(":**", 1)[1]))
    assert tuple(listed.split()) == tables.FILE_EXTENSIONS


def test_table_j_matches_the_spec():
    start = SPEC.index("**Table J")
    block = SPEC[start:SPEC.index("**What the table deliberately omits", start)]
    rows = re.findall(r"^\| `(\w+)` \| ([^|]+) \|", block, re.MULTILINE)
    parsed = {family: tuple(f.strip() for f in forms.split(",")) for family, forms in rows}
    assert parsed == tables.JUDGEMENT_TERMS


def test_table_k_matches_the_spec():
    rows = re.findall(r"^\| K\d+ `(\w+)` \| (\*\*no\*\*|yes) \|", SPEC, re.MULTILINE)
    parsed = {kind: verdict == "yes" for kind, verdict in rows}
    assert parsed == tables.LICENSES_DIRECTION


def test_table_k_covers_every_evidence_kind_exactly():
    assert set(tables.LICENSES_DIRECTION) == {kind.value for kind in EvidenceKind}


def test_the_four_circular_or_non_directional_kinds_do_not_license():
    refused = {k for k, v in tables.LICENSES_DIRECTION.items() if not v}
    assert refused == {"rule_intent", "technique", "prevalence", "absence"}


def test_no_judgement_form_is_in_two_families():
    forms = [f for family in tables.JUDGEMENT_TERMS.values() for f in family]
    assert len(forms) == len(set(forms))


# --------------------------------------------------------------------------- #
# 2. Rule X3: pinned digest
# --------------------------------------------------------------------------- #

def test_tables_version_is_the_spec_version():
    assert tables.TABLES_VERSION == spec_version()


def test_tables_hash_to_the_digest_pinned_for_this_version():
    """Fails when a table is edited without a new specification version being declared."""
    assert tables.PINNED_TABLES_SHA256.get(tables.TABLES_VERSION) == tables.tables_sha256()


def test_editing_a_table_moves_the_digest(monkeypatch):
    before = tables.tables_sha256()
    monkeypatch.setitem(tables.JUDGEMENT_TERMS, "normal",
                        tables.JUDGEMENT_TERMS["normal"] + ("usual",))
    assert tables.tables_sha256() != before


def test_editing_a_pattern_moves_the_digest(monkeypatch):
    before = tables.tables_sha256()
    edited = list(tables.ANCHOR_CLASSES)
    edited[-1] = ("A12", "number", r"\d+")
    monkeypatch.setattr(tables, "ANCHOR_CLASSES", tuple(edited))
    assert tables.tables_sha256() != before


# --------------------------------------------------------------------------- #
# 3. Pattern behaviour, on synthetic sentences
# --------------------------------------------------------------------------- #

def pattern(name: str) -> re.Pattern[str]:
    return next(p for _, n, p in tables.COMPILED_ANCHORS if n == name)


def found(name: str, text: str) -> list[str]:
    return [m.group(0) for m in pattern(name).finditer(text)]


def quoted(text: str) -> list[str]:
    return [next(g for g in m.groups() if g is not None)
            for m in pattern("quoted").finditer(text)]


@pytest.mark.parametrize("text, expected", [
    ('the value "alpha beta" was set', ["alpha beta"]),
    ("the rule's 'test' status", ["test"]),
    ("it's the users' own files", []),
    ("a `tick` here", ["tick"]),
    ("curly \u201cvalue\u201d here", ["value"]),
    ("(\u0027inner\u0027)", ["inner"]),
])
def test_quoted(text, expected):
    assert quoted(text) == expected


@pytest.mark.parametrize("name, text, expected", [
    ("url", "fetched https://example.org/a?b=1 then", ["https://example.org/a?b=1"]),
    ("path", r"ran C:\Temp\tool.exe from", [r"C:\Temp\tool.exe"]),
    ("path", r"opened \\srv\share\f.txt later", [r"\\srv\share\f.txt"]),
    ("account", r"as CORP\alice today", [r"CORP\alice"]),
    ("sid", "the SID S-1-5-21-100-200 here", ["S-1-5-21-100-200"]),
    ("ipv4", "to 10.0.0.5 on", ["10.0.0.5"]),
    ("ipv4", "version 1.2.3.4.5", []),
    ("hex", "access 0x1FFFFF granted", ["0x1FFFFF"]),
    ("attack_id", "tagged T1234.567 and TA0001", ["T1234.567", "TA0001"]),
    ("attack_id", "not T12345", []),
    ("filename", "loaded helper.dll and ran tool.exe", ["helper.dll", "tool.exe"]),
    ("filename", "a report.docx, not file.exec", ["report.docx"]),
    ("switch", "used -Foo and --bar-baz", ["-Foo", "--bar"]),
    ("switch", "a non-interactive, base64-encoded run", []),
    ("evidence_id", "see E12 but not E12a", ["E12"]),
    ("number", "4,559 events in session 0.", ["4,559", "0"]),
    ("number", "ratio 1.5 of 10", ["1.5", "10"]),
    ("number", "base64 and Win32 and v1.0", []),
])
def test_anchor_class_shapes(name, text, expected):
    assert found(name, text) == expected


@pytest.mark.parametrize("text, expected", [
    ("this looks legitimate", ["legitimate"]),
    ("Normally this is Harmless", ["Normally", "Harmless"]),
    ("a non-malicious process", ["malicious"]),
    ("commonplace and threatening words", []),
    ("the window was hidden and the payload encoded", []),
])
def test_judgement_pattern(text, expected):
    assert [m.group(1) for m in tables.JUDGEMENT_PATTERN.finditer(text)] == expected


def test_every_judgement_form_is_matched_by_the_pattern():
    for form in tables.TERM_FAMILY:
        assert tables.JUDGEMENT_PATTERN.fullmatch(form), form


@pytest.mark.parametrize("name, text, expected", [
    ("url", "to https://ex.org/p.", "https://ex.org/p."),
    ("path", "ran C:\\x\\y.exe.", "C:\\x\\y.exe."),
    ("account", "as CORP\\bob.", "CORP\\bob."),
    ("sid", "sid S-1-5-18.", "S-1-5-18"),
    ("ipv4", "to 10.1.2.3.", "10.1.2.3"),
    ("hex", "hex 0x1F.", "0x1F"),
    ("attack_id", "tagged T1003.", "T1003"),
    ("attack_id", "tagged T1003.001.", "T1003.001"),
    ("filename", "ran run.bat.", "run.bat"),
    ("switch", "used -Flag.", "-Flag"),
    ("evidence_id", "see E7.", "E7"),
    ("number", "saw 12.", "12"),
])
def test_a_value_that_ends_a_sentence_is_still_found(name, text, expected):
    """Revision 1.1: A6 and A8 missed a value followed by a sentence's full stop. Checked for
    every class. Trailing punctuation that the pattern keeps is removed later by N5."""
    assert found(name, text) == [expected]
