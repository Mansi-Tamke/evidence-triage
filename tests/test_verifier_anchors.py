"""Tests for verifier.anchors - rules V2 and V6. Synthetic sentences only: these tests define
what grounding means, and defining it against real model claims would be fitting it to them."""

from __future__ import annotations

from verifier import anchors


def classes(statement: str) -> list[tuple[str, str]]:
    return [(a.cls, a.text) for a in anchors.extract(statement)]


# --------------------------------------------------------------------------- #
# Extraction and masking
# --------------------------------------------------------------------------- #

def test_a_path_is_one_anchor_not_three():
    """Masking: the filename and switch-like parts of a path are not found again."""
    assert classes(r"It ran C:\Tools\x-y\helper.exe today.") == [
        ("path", r"C:\Tools\x-y\helper.exe")]


def test_quoted_value_is_the_inside_and_the_quotes_are_masked():
    assert classes('The field reads "Tool 2.0 -q".') == [("quoted", "Tool 2.0 -q")]


def test_trailing_sentence_punctuation_is_stripped():
    assert classes(r"It ran as CORP\alice.") == [("account", r"CORP\alice")]


def test_every_class_in_one_sentence():
    found = dict((c, t) for c, t in classes(
        r'Rule "Alpha" saw https://ex.org/p from \\srv\s on CORP\bob with S-1-5-32-544, '
        r"10.1.2.3, 0x1F, T1003.001, run.bat, -Flag, E7 and 12 events."))
    assert found == {"quoted": "Alpha", "url": "https://ex.org/p", "path": r"\\srv\s",
                     "account": r"CORP\bob", "sid": "S-1-5-32-544", "ipv4": "10.1.2.3",
                     "hex": "0x1F", "attack_id": "T1003.001", "filename": "run.bat",
                     "switch": "-Flag", "evidence_id": "E7", "number": "12"}


def test_plain_prose_has_no_anchors():
    assert classes("The process ran with high privileges in an interactive session.") == []


def test_quoted_spans_are_reported_for_v3():
    result = anchors.check('It is called "Suspicious Thing".', [("E1", 'Named "Suspicious Thing".')])
    assert result.quoted_spans == ((13, 31),)


# --------------------------------------------------------------------------- #
# Grounding
# --------------------------------------------------------------------------- #

def test_value_found_in_the_cited_item_is_grounded():
    result = anchors.check("The binary is tool.exe.", [("E1", 'The file is named "tool.exe".')])
    assert result.ok and result.anchored


def test_matching_is_case_and_backslash_insensitive():
    result = anchors.check(r"Path c:\\windows\\SYSTEM32\\x.exe was used.",
                           [("E1", r"It ran C:\Windows\System32\x.exe from disk.")])
    assert result.ok


def test_value_only_in_an_uncited_item_is_not_grounded():
    """Rule R5: another item holding the value does not help if the claim did not cite it."""
    result = anchors.check(r"The account CORP\alice is widespread.",
                           [("E30", 'The account "alice" is widespread.')])
    assert not result.ok
    assert result.anchors == (anchors.AnchorCheck("account", r"CORP\alice", False),)


def test_invented_value_is_not_grounded():
    result = anchors.check("It connected to 10.9.9.9.", [("E1", "No address appears.")])
    assert not result.ok


def test_numbers_compare_as_numbers_not_substrings():
    cited = [("E1", "The host logged 4,559 events in 12 recordings.")]
    assert anchors.check("There were 4559 events.", cited).ok
    assert not anchors.check("It appeared in 1 recording.", cited).ok
    assert not anchors.check("It appeared in 2 recordings.", cited).ok


def test_a_number_inside_an_identifier_does_not_ground_a_number():
    """`1003` inside T1003 is masked as an attack id in the statement, so it is no number."""
    assert not anchors.check("It happened 1003 times.", [("E1", "Tagged T1003.")]).ok


def test_evidence_id_in_a_claim_must_be_one_it_cites():
    cited = [("E3", "Something.")]
    assert anchors.check("As E3 shows.", cited).ok
    assert not anchors.check("As E9 shows.", cited).ok


def test_a_claim_with_no_anchors_passes_vacuously_and_says_so():
    result = anchors.check("It ran with high privileges.", [("E1", "Integrity level High.")])
    assert result.ok and not result.anchored


def test_a_quoted_misquote_is_not_grounded():
    result = anchors.check("The status is 'stable'.", [("E5", 'The status is "test".')])
    assert not result.ok


# --------------------------------------------------------------------------- #
# V6: unengaged citations are recorded, never a failure
# --------------------------------------------------------------------------- #

def test_an_item_no_anchor_landed_in_is_unengaged():
    result = anchors.check("The binary is tool.exe.",
                           [("E1", "Named tool.exe."), ("E2", "In the system directory.")])
    assert result.ok
    assert result.unengaged == ("E2",)


def test_an_unanchored_claim_leaves_every_item_unengaged():
    result = anchors.check("It looks fine.", [("E1", "a"), ("E2", "b")])
    assert result.ok and result.unengaged == ("E1", "E2")
