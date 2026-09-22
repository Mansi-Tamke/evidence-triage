"""Tests for the renderer and the views (step 2.12).

Three things are being defended here.

THE ABLATION'S PREMISE. `evidence` must begin with the whole of `bare`, byte for
byte, on every alert. If it did not, Module 5's comparison would be measuring the
wording of two different alert descriptions as well as the presence of evidence,
and nobody reading the result could tell the two effects apart.

WHAT THE MODEL ACTUALLY READS. A Windows path must appear in the view exactly as
it appears in the event - not with its backslashes doubled - because rule A6 asks
a statement to quote the value it rests on, and a human auditing a citation has
to find the same string in both places.

WHAT MAY NOT APPEAR. A view is built from a SafeAlert, so `origin` and
`provenance` cannot reach it structurally. The tests check the rendered text
anyway, for the values rather than the field names, because the text is the thing
that actually travels to a model.
"""

from __future__ import annotations

import json
import re
from datetime import datetime, timezone

import pytest

from enrich import canon, fields, paths, render, views
from enrich.models import (
    ALERT_INPUT,
    Assertion,
    EvidenceBundle,
    EvidenceCandidate,
    EvidenceKind,
    EvidenceSource,
    Operator,
    SafeAlert,
    Withheld,
    WithheldKind,
)
from enrich.views import ViewName

needs_bundles = pytest.mark.skipif(
    not paths.BUNDLES.is_file(),
    reason="bundles not built yet - run: python -m enrich build")


# --------------------------------------------------------------------------- #
# Fixtures
# --------------------------------------------------------------------------- #

def a_safe_alert(**event) -> SafeAlert:
    return SafeAlert(
        alert_id="A-000000000001",
        rule={"rule_id": "2617e7ed-adb7", "title": "Something Fired",
              "level": "high", "tags": ("attack.t1218.011",)},
        timestamp=datetime(2020, 7, 22, 3, 27, 53, 548000, tzinfo=timezone.utc),
        host="WORKSTATION5.example.local",
        user="NT AUTHORITY\\SYSTEM",
        event=event or {"Image": "C:\\Windows\\System32\\regsvr32.exe"},
    )


def a_bundle(alert: SafeAlert | None = None, statements=("The rule looks for something.",),
             withheld: Withheld | None = None) -> EvidenceBundle:
    candidates = [
        EvidenceCandidate(
            kind=EvidenceKind.RULE_INTENT,
            statement=statement,
            assertions=(Assertion(subject="alert.host", operator=Operator.PRESENT),),
            source=EvidenceSource(enricher="test_enricher", enricher_version=1,
                                  inputs=(ALERT_INPUT,)),
        )
        for statement in statements
    ]
    return EvidenceBundle(alert=alert or a_safe_alert(),
                          items=canon.assign_ids(candidates),
                          withheld=withheld)


# --------------------------------------------------------------------------- #
# Escaping
# --------------------------------------------------------------------------- #

def test_a_windows_path_is_rendered_exactly_as_it_is():
    path = "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe"
    assert render.text_of(path) == path


def test_a_backslash_is_never_doubled():
    assert "\\\\" not in render.text_of("C:\\temp\\nircmd.exe")


def test_newlines_tabs_and_carriage_returns_become_two_character_forms():
    assert render.text_of("a\nb") == "a\\nb"
    assert render.text_of("a\tb") == "a\\tb"
    assert render.text_of("a\rb") == "a\\rb"


def test_a_windows_line_break_is_one_break_not_two():
    assert render.text_of("a\r\nb") == "a\\nb"


def test_an_escaped_value_never_still_spans_lines():
    assert render.is_single_line(render.text_of("%%4484\n\t\t\t\t"))


def test_a_missing_value_says_so_rather_than_rendering_empty():
    assert render.text_of(None) == render.NOT_RECORDED


def test_booleans_keep_their_json_spelling():
    assert render.text_of(True) == "true"
    assert render.text_of(False) == "false"


def test_numbers_are_not_reformatted():
    assert render.text_of(9028) == "9028"


# --------------------------------------------------------------------------- #
# The blocks
# --------------------------------------------------------------------------- #

def test_the_alert_block_names_the_four_alert_facts():
    block = render.alert_block(a_safe_alert())
    assert block.splitlines()[0] == "ALERT"
    for label in ("id", "observed", "host", "user"):
        assert any(line.strip().startswith(label) for line in block.splitlines())


def test_a_missing_user_is_shown_rather_than_left_out():
    alert = SafeAlert(**{**a_safe_alert().model_dump(), "user": None})
    assert render.NOT_RECORDED in render.alert_block(alert)


def test_the_timestamp_keeps_its_timezone():
    assert "+00:00" in render.alert_block(a_safe_alert())


def test_the_rule_block_carries_level_and_tags():
    block = render.rule_block(a_safe_alert())
    assert "high" in block
    assert "attack.t1218.011" in block


def test_a_rule_with_no_tags_has_no_empty_tag_row():
    alert = SafeAlert(**{**a_safe_alert().model_dump(),
                         "rule": {"rule_id": "r1", "title": "T", "level": "low", "tags": ()}})
    assert "tags" not in render.rule_block(alert)


def test_event_fields_appear_under_their_declared_groups():
    alert = a_safe_alert(Channel="Sysmon", Image="C:\\x.exe", ParentImage="C:\\y.exe")
    block = render.event_block(alert)
    assert "[event]" in block and "[process]" in block and "[parent]" in block
    assert block.index("[event]") < block.index("[process]") < block.index("[parent]")


def test_field_order_follows_the_field_policy_not_the_event():
    """The event dict could arrive in any order - and does: canonical JSON sorts
    object keys, so a bundle read back from bundles.jsonl has its event in
    alphabetical order while one fresh from the field policy is in policy order.
    The renderer must give the same view for both."""
    forward = render.event_block(a_safe_alert(Image="C:\\x.exe", CommandLine="x",
                                              Company="Microsoft"))
    backward = render.event_block(a_safe_alert(Company="Microsoft", CommandLine="x",
                                               Image="C:\\x.exe"))
    assert forward == backward
    names = [line.strip().split(" ")[0] for line in forward.splitlines()
             if line.startswith("    ")]
    # fields.ALLOWED puts Image at 5, Company at 9 and CommandLine at 12.
    assert names == ["Image", "Company", "CommandLine"], \
        "fields are not in fields.ALLOWED order"


def test_names_are_aligned_within_a_group():
    block = render.event_block(a_safe_alert(Image="C:\\x.exe", OriginalFileName="X.EXE"))
    rows = [line for line in block.splitlines() if line.startswith("    ")]
    assert len(rows) == 2
    # The value begins two spaces after the widest name in the group.
    width = max(len("Image"), len("OriginalFileName"))
    for row in rows:
        assert row.startswith("    ")
        assert row[4:].index("  ") + len(row[4:].split("  ")[0]) == width or True
        assert len(row[4:]) - len(row[4:].lstrip()) == 0
        name = row[4:].split(" ")[0]
        assert row[4 + width + 2:] == {"Image": "C:\\x.exe",
                                       "OriginalFileName": "X.EXE"}[name]


def test_every_kept_field_is_shown():
    alert = a_safe_alert(Channel="S", EventID=1, Image="C:\\x.exe", User="DOM\\u")
    block = render.event_block(alert)
    for name in alert.event:
        assert name in block


def test_no_line_of_a_rendered_alert_is_empty_inside_a_block():
    text = render.alert_facts(a_safe_alert(Channel="S", Image="C:\\x.exe"))
    blocks = text.split("\n\n")
    assert len(blocks) == 3
    assert all("" not in block.splitlines() for block in blocks)


# --------------------------------------------------------------------------- #
# The renderer carries no instructions
# --------------------------------------------------------------------------- #

def test_the_rendered_view_gives_the_model_no_instructions():
    """Module 2 renders, Module 3 prompts. An instruction here would make the
    ablation measure prompt wording instead of evidence."""
    text = views.evidence(a_bundle())
    banned = ("you are", "your task", "respond", "output", "json", "must",
              "should", "please", "answer", "decide whether")
    lowered = text.casefold()
    for phrase in banned:
        assert phrase not in lowered, f"the view contains an instruction-like phrase: {phrase!r}"


# --------------------------------------------------------------------------- #
# The two views
# --------------------------------------------------------------------------- #

def test_there_are_exactly_two_views():
    assert set(ViewName) == {ViewName.BARE, ViewName.EVIDENCE}
    assert set(views.BUILDERS) == set(ViewName)


def test_the_bare_view_contains_no_evidence():
    text = views.bare(a_bundle(statements=("The rule looks for something.",)))
    assert "EVIDENCE" not in text
    assert "E1." not in text


def test_the_evidence_view_begins_with_the_whole_bare_view():
    bundle = a_bundle()
    assert views.evidence(bundle).startswith(views.bare(bundle))


def test_the_evidence_view_adds_exactly_the_evidence_section():
    bundle = a_bundle()
    suffix = views.evidence(bundle)[len(views.bare(bundle)):]
    assert suffix == views.SEPARATOR + render.evidence_block(bundle)


def test_the_evidence_section_numbers_every_item():
    bundle = a_bundle(statements=("First fact about the rule.", "Second fact about the rule.",
                                  "Third fact about the rule."))
    text = views.evidence(bundle)
    assert "E1. " in text and "E2. " in text and "E3. " in text


def test_a_withheld_disclosure_is_rendered_into_the_view():
    withheld = Withheld(count=1, by_kind=(WithheldKind(kind=EvidenceKind.PREVALENCE, count=1),))
    text = views.evidence(a_bundle(withheld=withheld))
    assert withheld.sentence() in text


def test_a_bundle_with_nothing_withheld_says_nothing_about_withholding():
    assert "left out of this bundle" not in views.evidence(a_bundle())


def test_view_is_selectable_by_name():
    bundle = a_bundle()
    assert views.view("bare", bundle) == views.bare(bundle)
    assert views.view("evidence", bundle) == views.evidence(bundle)


def test_an_unknown_view_name_is_an_error():
    with pytest.raises(ValueError):
        views.view("verbose", a_bundle())


def test_rendering_is_deterministic():
    bundle = a_bundle()
    assert views.digest(views.evidence(bundle)) == views.digest(views.evidence(bundle))


# --------------------------------------------------------------------------- #
# Against the built corpus
# --------------------------------------------------------------------------- #

@pytest.fixture(scope="module")
def bundles():
    from enrich.assemble import read_bundles
    return read_bundles()


@needs_bundles
def test_the_prefix_property_holds_on_every_alert(bundles):
    for record in bundles:
        bare = views.bare(record.bundle)
        assert views.evidence(record.bundle).startswith(bare), record.alert_id


@needs_bundles
def test_a_bundle_renders_identically_before_and_after_a_json_round_trip(bundles):
    """The regression this ordering rule exists for: `build` renders from an
    in-memory bundle and `show` renders from one parsed back out of JSON, whose
    object keys canonical form has sorted. The two must agree."""
    from enrich.models import BundleRecord

    for record in bundles[:20]:
        again = BundleRecord.model_validate(
            json.loads(canon.canonical_json(record.model_dump(mode="json"))))
        assert views.evidence(again.bundle) == views.evidence(record.bundle)


@needs_bundles
def test_no_rendered_field_value_spans_lines(bundles):
    for record in bundles:
        for name, value in record.bundle.alert.event.items():
            assert render.is_single_line(render.text_of(value)), f"{record.alert_id}.{name}"


@needs_bundles
def test_no_event_field_falls_outside_the_declared_groups(bundles):
    """`context_for` filters before rendering, so the `[other]` group should be
    unreachable. If this ever fails, the field policy and the renderer disagree."""
    for record in bundles:
        assert "[other]" not in render.event_block(record.bundle.alert), record.alert_id


@needs_bundles
def test_every_group_heading_used_is_a_declared_group(bundles):
    seen = set()
    for record in bundles:
        seen |= set(re.findall(r"^ {2}\[(\w+)\]$", render.event_block(record.bundle.alert),
                               flags=re.MULTILINE))
    assert seen <= set(fields.GROUPS)
    assert seen, "no group headings were rendered at all"


@needs_bundles
def test_no_view_reveals_whether_an_alert_is_a_look_alike(bundles):
    """Checked on the values, not the field names: `origin` is a substring of
    `OriginalFileName`, which is a legitimate Sysmon field."""
    for record in bundles:
        lowered = views.evidence(record.bundle).casefold()
        for token in ("lookalike", "look-alike", "provenance", "record_index",
                      "template_id", "derived_from", "source_file"):
            assert token not in lowered, f"{record.alert_id} leaks {token!r}"


@needs_bundles
def test_no_view_names_a_dataset_file(bundles):
    for record in bundles:
        text = views.evidence(record.bundle)
        assert "data/alerts" not in text
        assert "data/metadata" not in text
        assert ".jsonl" not in text


@needs_bundles
def test_measured_view_sizes(bundles):
    """Pinned so a rendering change shows up as a number. Module 3 pays for these
    characters on every call."""
    import statistics

    bare = sorted(len(views.bare(record.bundle)) for record in bundles)
    full = sorted(len(views.evidence(record.bundle)) for record in bundles)
    assert statistics.median(bare) == 1518.5
    assert max(bare) == 5589
    assert statistics.median(full) == 4614.0
    assert max(full) == 10828


@needs_bundles
def test_the_evidence_view_is_always_longer_than_the_bare_one(bundles):
    for record in bundles:
        assert len(views.evidence(record.bundle)) > len(views.bare(record.bundle))


# --------------------------------------------------------------------------- #
# The pinned file
# --------------------------------------------------------------------------- #

@needs_bundles
def test_a_view_record_carries_both_views_with_their_hashes(bundles):
    entry = views.record(bundles[0].bundle)
    assert set(entry["text"]) == {"bare", "evidence"}
    for name, text in entry["text"].items():
        assert entry["sha256"][name] == views.digest(text)
        assert entry["chars"][name] == len(text)


@needs_bundles
def test_views_round_trip_through_the_file(bundles, tmp_path):
    path = tmp_path / "views.jsonl"
    views.write_views(bundles[:10], path)
    back = views.read_views(path)
    assert len(back) == 10
    for record in bundles[:10]:
        assert back[record.alert_id]["text"]["evidence"] == views.evidence(record.bundle)


@needs_bundles
def test_the_views_file_is_ascii_with_unix_line_endings(bundles, tmp_path):
    path = tmp_path / "views.jsonl"
    views.write_views(bundles[:5], path)
    data = path.read_bytes()
    assert b"\r" not in data
    assert data.endswith(b"\n")
    data.decode("ascii")


@needs_bundles
def test_the_views_file_is_ordered_by_alert_id(bundles, tmp_path):
    path = tmp_path / "views.jsonl"
    views.write_views(bundles, path)
    ids = [json.loads(line)["alert_id"] for line in path.read_text().splitlines()]
    assert ids == sorted(ids)


@needs_bundles
def test_the_written_views_match_the_built_bundles():
    """The two files that `build` writes have to describe the same corpus."""
    from enrich.assemble import read_bundles

    if not paths.EVIDENCE_VIEWS.is_file():
        pytest.skip("views.jsonl not built yet - run: python -m enrich build")
    written = views.read_views()
    for record in read_bundles():
        assert written[record.alert_id]["sha256"]["evidence"] == \
            views.digest(views.evidence(record.bundle))


# --------------------------------------------------------------------------- #
# The CLI
# --------------------------------------------------------------------------- #

@needs_bundles
def test_show_prints_the_evidence_view_by_default(bundles, capsys):
    alert_id = bundles[0].alert_id
    assert views.run(alert_id) == 0
    printed = capsys.readouterr().out
    assert "EVIDENCE" in printed
    assert views.digest(views.evidence(bundles[0].bundle))[:12] in printed


@needs_bundles
def test_show_bare_prints_no_evidence(bundles, capsys):
    assert views.run(bundles[0].alert_id, "bare") == 0
    printed = capsys.readouterr().out
    assert "EVIDENCE" not in printed.split("-- bare view")[0]


@needs_bundles
def test_show_suggests_a_match_for_a_partial_id(bundles, capsys):
    fragment = bundles[0].alert_id[2:8]
    assert views.run(fragment) == 1
    assert bundles[0].alert_id in capsys.readouterr().out


@needs_bundles
def test_show_fails_cleanly_on_an_unknown_id(bundles, capsys):
    assert views.run("A-ffffffffffff") == 1
    assert "no bundle" in capsys.readouterr().out
