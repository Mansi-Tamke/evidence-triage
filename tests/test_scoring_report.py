"""Tests for scoring/report.py: the report and figures say exactly what results.json says, in
the formats scoring spec Section 5 fixes, and carry the Section 7 notes."""

from __future__ import annotations

import json
import xml.etree.ElementTree as ET

import pytest
from scoring_fixtures import RUN_ID, World

from scoring import report
from scoring.__main__ import rerender
from scoring.run import EXIT_FAILED, EXIT_OK, score_split

OK = lambda root: (0, "RESULT: all checks passed")             # noqa: E731
SVG = "{http://www.w3.org/2000/svg}"


@pytest.fixture
def scored(tmp_path) -> World:
    w = World(tmp_path)
    everyone = {n: "abstain" for n in w.alerts}
    w.write_run(everyone | {"r3": "malicious", "t0": "malicious", "r4": "benign", "r6": "benign",
                            "r5": None})
    rest = {n: "abstain" for n in w.alerts if n != "r5"}
    w.write_predictions("full", rest)                          # full covers nothing
    assert score_split("test", w.paths, validator=OK, echo=lambda _: None) == EXIT_OK
    return w


def out(world):
    return world.paths.results / RUN_ID / "test"


def test_score_writes_the_report_and_both_figures(scored):
    for name in ("report.md", "figure1.svg", "figure2.svg"):
        assert (out(scored) / name).is_file()


def test_rates_carry_numerator_and_denominator(scored):
    text = (out(scored) / "report.md").read_text()
    assert "| evidence | 0.6667 (4 / 6) |" in text                      # M3
    assert "undefined (0 / 0)" in text and "not estimable" in text      # M4, M5


def test_lenient_rows_sit_beside_what_they_vary_and_are_marked(scored):
    lines = [l for l in (out(scored) / "report.md").read_text().splitlines()
             if l.startswith("| ") and "(" in l and "/" in l]
    first_table = [l.split(" | ")[0][2:] for l in lines[:6]]
    assert first_table == ["bare", "evidence", "verified", "verified-lenient *(secondary)*",
                           "full", "full-lenient *(secondary)*"]


def test_the_section7_notes_travel_with_the_tables(scored):
    text = (out(scored) / "report.md").read_text()
    for note in ("citation requirement together", "one model response per alert",
                 "agreement with human judgement was not measured",
                 "not a calibrated probability", "Malicious share of this split: 4 / 6"):
        assert note in text
    assert "calibrated probability" not in text.replace("not a calibrated probability", "")


def test_figure1_draws_every_configuration_variant_and_baseline(scored):
    root = ET.fromstring((out(scored) / "figure1.svg").read_text())
    titles = [t.text for t in root.iter(f"{SVG}title")]
    for name in ("bare", "evidence", "verified", "full", "verified-lenient", "full-lenient",
                 "all-malicious", "all-benign", "always-abstain", "random", "rule-severity"):
        assert any(t and t.startswith(f"{name}:") for t in titles), name


def test_figure1_marks_undefined_precision_rather_than_dropping_it(scored):
    root = ET.fromstring((out(scored) / "figure1.svg").read_text())
    titles = [t.text for t in root.iter(f"{SVG}title")]
    assert "full: coverage 0, precision undefined" in titles


def test_figure2_is_valid_svg_with_one_bar_per_rule(scored):
    root = ET.fromstring((out(scored) / "figure2.svg").read_text())
    titles = [t.text for t in root.iter(f"{SVG}title")]
    assert [t.split(":")[0] for t in titles[1:]] == ["V1", "V2", "V3", "V4"]


def test_rendering_is_deterministic_and_changes_no_number(scored):
    before = {p.name: p.read_bytes() for p in out(scored).iterdir()}
    assert rerender("test", RUN_ID, paths=scored.paths, echo=lambda _: None) == EXIT_OK
    assert {p.name: p.read_bytes() for p in out(scored).iterdir()} == before


def test_rerender_needs_a_scored_split(scored):
    assert rerender("dev", RUN_ID, paths=scored.paths, echo=lambda _: None) == EXIT_FAILED


def test_rate_formatting():
    assert report.rate({"value": 0.5, "numerator": 1, "denominator": 2}) == "0.5 (1 / 2)"
    assert report.rate({"value": None, "numerator": 0, "denominator": 0}) == "undefined (0 / 0)"
    assert report.interval(None) == "not estimable"
    assert report.interval({"low": 0.25, "high": 1.0}) == "[0.25, 1]"
