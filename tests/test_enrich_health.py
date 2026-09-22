"""Tests for the coverage report and the datasheet (step 2.15).

Two kinds of test. The first pin the coverage measure itself, because the whole
point of computing it before any model runs is that it cannot later be redefined
to suit a result: `EVENT_DERIVED` is exactly the six kinds derived from the
event, the thin threshold is one item, and five alerts are thin. The second read
`docs/evidence-datasheet.md` and check that the figures it quotes are the figures
the code produces - a datasheet that has drifted from its data is worse than none.
"""

from __future__ import annotations

import json

import pytest

from enrich import health, paths
from enrich.assemble import read_bundles
from enrich.models import EvidenceKind

needs_bundles = pytest.mark.skipif(
    not paths.BUNDLES.is_file(),
    reason="bundles not built yet - run: python -m enrich build")


@pytest.fixture(scope="module")
def records():
    return read_bundles()


@pytest.fixture(scope="module")
def report(records):
    return health.build_report(records)


# --------------------------------------------------------------------------- #
# The coverage measure
# --------------------------------------------------------------------------- #

def test_event_derived_is_exactly_the_kinds_derived_from_the_event():
    """Not the kinds that happen to be common. If this set ever grows to include
    K1-K3, K10, K11 or K12, every alert becomes well covered by definition."""
    assert health.EVENT_DERIVED == {
        EvidenceKind.PROCESS_IDENTITY.value, EvidenceKind.PROCESS_LINEAGE.value,
        EvidenceKind.COMMAND_LINE.value, EvidenceKind.FILE_PATH.value,
        EvidenceKind.NETWORK_INDICATOR.value, EvidenceKind.ACCOUNT_CONTEXT.value,
    }


def test_the_rule_derived_kinds_are_not_counted_as_coverage():
    for kind in (EvidenceKind.RULE_INTENT, EvidenceKind.RULE_RELIABILITY,
                 EvidenceKind.TECHNIQUE, EvidenceKind.HOST_CONTEXT,
                 EvidenceKind.PREVALENCE, EvidenceKind.ABSENCE):
        assert kind.value not in health.EVENT_DERIVED


def test_the_thin_threshold_is_declared_not_derived():
    assert health.THIN_AT_OR_BELOW == 1


# --------------------------------------------------------------------------- #
# What the corpus measures
# --------------------------------------------------------------------------- #

@needs_bundles
def test_every_alert_gets_a_bundle_and_the_rule_derived_kinds(report):
    carrying = report["coverage"]["alerts_carrying_each_kind"]
    assert report["bundles"] == 158
    for kind in ("rule_intent", "rule_reliability", "technique",
                 "host_context", "prevalence", "absence"):
        assert carrying[kind] == 158, kind


@needs_bundles
def test_the_thin_alerts_are_pinned(report):
    """Five alerts have one event-derived item, all of them the same rule on
    EventID 4103. Module 3's abstention should be firing here."""
    thin = report["coverage"]["thin"]
    assert thin["count"] == 5
    assert thin["share"] == pytest.approx(0.0316, abs=0.001)
    assert list(thin["by_rule"]) == ["Alternate PowerShell Hosts - PowerShell Module"]


@needs_bundles
def test_the_thin_alerts_say_in_their_own_evidence_that_they_are_thin(records, report):
    """The claim made in the datasheet: these bundles are not silently empty,
    they state their own ignorance as K12 absence evidence."""
    thin = set(report["coverage"]["thin"]["alerts"])
    for record in records:
        if record.alert_id not in thin:
            continue
        absence = [item.statement for item in record.bundle.items
                   if item.kind is EvidenceKind.ABSENCE]
        assert any("names no executable" in statement for statement in absence), record.alert_id


@needs_bundles
def test_event_derived_coverage_is_pinned(report):
    derived = report["coverage"]["event_derived_items"]
    assert derived["min"] == 1
    assert derived["median"] == 8.0
    assert derived["max"] == 19


@needs_bundles
def test_the_field_policy_accounts_for_every_name_in_the_corpus(report):
    policy = report["field_policy"]
    assert policy["unknown_names"] == {}
    assert policy["names_seen_kept"] == policy["allowed_names"] == 89
    assert policy["names_seen_dropped"] == policy["dropped_names"] == 22
    assert policy["never_seen"] == []


@needs_bundles
def test_upstream_truncation_is_counted(report):
    truncated = report["field_policy"]["truncated_upstream"]
    assert sum(truncated.values()) == 46
    assert truncated["CommandLine"] == 20


@needs_bundles
def test_every_enricher_contributed(report):
    contributions = report["enrichers"]
    assert len(contributions) == 12
    for name, entry in contributions.items():
        assert entry["items"] > 0, f"{name} produced nothing"


@needs_bundles
def test_assertions_rest_on_both_the_alert_and_the_references(report):
    assertions = report["assertions"]
    assert assertions["total"] == 8130
    assert assertions["by_root"]["alert"] == 5292
    assert assertions["by_root"]["ref"] == 2838
    assert set(assertions["by_reference_namespace"]) == {"attack", "baseline", "rules"}


@needs_bundles
def test_the_budget_has_headroom_in_characters_and_none_in_items(report):
    spend = report["budget"]
    assert spend["bundles_at_the_item_ceiling"] == 1
    assert spend["items_withheld"] == 1
    assert spend["headroom_chars"] == 18_772


# --------------------------------------------------------------------------- #
# The report file
# --------------------------------------------------------------------------- #

@needs_bundles
def test_the_report_is_ascii_json_with_unix_line_endings(report, tmp_path):
    path = tmp_path / "health-report.json"
    health.write_report(report, path)
    data = path.read_bytes()
    assert b"\r" not in data
    data.decode("ascii")
    assert json.loads(path.read_text())["bundles"] == 158


@needs_bundles
def test_the_cli_writes_the_report(capsys):
    assert health.run() == 0
    printed = capsys.readouterr().out
    assert "RESULT: ok" in printed
    assert "event-derived evidence per alert" in printed
    assert paths.HEALTH_REPORT.is_file()


# --------------------------------------------------------------------------- #
# The datasheet
# --------------------------------------------------------------------------- #

@pytest.fixture(scope="module")
def datasheet():
    if not paths.EVIDENCE_DATASHEET.is_file():
        pytest.skip("datasheet not written yet")
    return paths.EVIDENCE_DATASHEET.read_text(encoding="utf-8")


def test_the_datasheet_exists_and_names_its_companion(datasheet):
    assert "docs/evidence-spec.md" in datasheet


@needs_bundles
def test_the_datasheet_quotes_the_numbers_the_code_produces(datasheet, report):
    """A datasheet that has drifted from its data is worse than no datasheet."""
    coverage = report["coverage"]
    assert str(report["bundles"]) in datasheet
    assert f"{report['evidence_items']:,}" in datasheet
    assert str(coverage["thin"]["count"]) in datasheet
    for kind, count in coverage["alerts_carrying_each_kind"].items():
        assert f"| {count} |" in datasheet, f"{kind} count {count} is not in the datasheet"


@needs_bundles
def test_the_datasheet_quotes_the_output_hashes(datasheet):
    manifest = json.loads(paths.EVIDENCE_MANIFEST.read_text(encoding="utf-8"))
    for entry in manifest["outputs"].values():
        assert entry["sha256"][:12] in datasheet


@needs_bundles
def test_the_datasheet_reports_the_separability_result(datasheet):
    leak = json.loads(paths.LEAKAGE_REPORT.read_text(encoding="utf-8"))
    binary = leak["separability"]["binary"]
    assert str(binary["features_tested"]) in datasheet
    assert "0 perfect separators" in datasheet


def test_the_datasheet_states_what_the_evidence_does_not_support(datasheet):
    lowered = datasheet.casefold()
    for phrase in ("not supported", "limitation", "provisional"):
        assert phrase in lowered


def test_the_datasheet_records_the_abstention_consequence(datasheet):
    """The thin alerts are the reason Module 5 reports coverage next to precision.
    If that sentence ever leaves this document, the number loses its meaning."""
    assert "abstaining" in datasheet
    assert "coverage separately from precision" in datasheet
