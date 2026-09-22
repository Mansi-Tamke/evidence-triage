"""Tests for K12 absence and the not_matches operator (step 2.10b).

K12 is the kind whose whole job is negative claims, so it is the kind most able to
assert something vacuous. Two rules keep it honest, and both are tested here:

  `absent` says a field does not resolve. `not_matches` says a field DOES resolve
  and holds none of something. Neither may be used about a field that was never
  looked at - an assertion on a missing subject is false for every operator except
  `absent`, which is what stops "no URL in the command line" from being trivially
  true on an event with no command line.

  K12 may never say that something is rare or unseen in the baseline. K11 explains
  why no such claim is supportable on this corpus, and routing it through K12 would
  be the same unsupportable claim in different clothes.
"""

from __future__ import annotations

import collections

import pytest

from corpus.models import Alert
from enrich import base, paths
from enrich.enrichers.absence import (
    ADDRESS_IN_TEXT,
    IMAGE_FIELDS,
    NETWORK_FIELDS,
    SIGNATURE_FIELDS,
    AbsenceEnricher,
)
from enrich.evaluate import EmptyReferenceStore, evaluate
from enrich.fields import UPSTREAM_TRUNCATION_MARKER, FieldReport
from enrich.models import Assertion, Operator, SafeAlert

SYSTEM32 = "C:\\Windows\\System32"


def a_context(report: FieldReport | None = None, **event):
    alert = SafeAlert(
        alert_id="A-000000000001",
        rule={"rule_id": "r1", "title": "Something Fired", "level": "medium", "tags": ()},
        timestamp="2020-07-22T03:27:53Z",
        host="WORKSTATION5.example.local",
        user=None,
        event=event or {"Channel": "Security"},
    )
    return base.EnricherContext(
        alert=alert,
        field_report=report or FieldReport((), (), (), (), (), ()))


def items(ctx):
    result = base.run_one(AbsenceEnricher(), ctx)
    assert result.ok, result.problems
    return list(result.candidates)


def said(ctx):
    return [candidate.statement for candidate in items(ctx)]


# --------------------------------------------------------------------------- #
# The not_matches operator
# --------------------------------------------------------------------------- #

def an_alert(**event):
    return SafeAlert(
        alert_id="A-000000000001",
        rule={"rule_id": "r", "title": "t", "level": "medium", "tags": ("attack.stealth",)},
        timestamp="2020-01-01T00:00:00Z", host="h", user=None,
        event=event or {"CommandLine": "cmd /c echo hi"})


def check(subject, operator, value, alert):
    return evaluate(Assertion(subject=subject, operator=operator, value=value),
                    alert, EmptyReferenceStore())


def test_not_matches_holds_when_the_field_contains_nothing_matching():
    assert check("alert.event.CommandLine", Operator.NOT_MATCHES, r"https?://",
                 an_alert(CommandLine="cmd /c echo hi")).ok


def test_not_matches_fails_when_the_field_does_contain_a_match():
    verdict = check("alert.event.CommandLine", Operator.NOT_MATCHES, r"https?://",
                    an_alert(CommandLine="iwr http://x/y"))
    assert not verdict.ok
    assert "http://" in verdict.detail


def test_not_matches_on_a_missing_field_is_false_not_vacuously_true():
    """The rule that keeps K12 honest. "This field contains no URL" must not be
    provable about a field that is not there - that is what `absent` is for."""
    verdict = check("alert.event.NoSuchField", Operator.NOT_MATCHES, r"https?://", an_alert())
    assert not verdict.ok
    assert "absent operator" in verdict.detail


def test_not_matches_works_on_a_list_valued_field():
    assert check("alert.rule.tags", Operator.NOT_MATCHES, r"^attack\.t\d", an_alert()).ok
    assert not check("alert.rule.tags", Operator.NOT_MATCHES, r"^attack\.", an_alert()).ok


def test_not_matches_requires_a_valid_regular_expression():
    from pydantic import ValidationError

    with pytest.raises(ValidationError):
        Assertion(subject="alert.host", operator=Operator.NOT_MATCHES, value="(unclosed")
    with pytest.raises(ValidationError):
        Assertion(subject="alert.host", operator=Operator.NOT_MATCHES, value=5)


# --------------------------------------------------------------------------- #
# Truncation
# --------------------------------------------------------------------------- #

def test_an_upstream_truncated_field_is_disclosed():
    report = FieldReport(("CommandLine",), (), (), (), (), ("CommandLine",))
    ctx = a_context(report, Image=f"{SYSTEM32}\\x.exe", Signed="true",
                    CommandLine="powershell " + "A" * 100 + UPSTREAM_TRUNCATION_MARKER)
    statements = said(ctx)
    assert any("The command line was shortened before it reached this system" in s
               for s in statements)


def test_nothing_is_disclosed_when_nothing_was_truncated():
    ctx = a_context(None, Image=f"{SYSTEM32}\\x.exe", Signed="true",
                    CommandLine="powershell -c x")
    assert not any("shortened before it reached" in s for s in said(ctx))


# --------------------------------------------------------------------------- #
# What the event does not describe
# --------------------------------------------------------------------------- #

def test_an_event_naming_no_executable_says_so():
    ctx = a_context(None, Channel="Security", EventID="4624", TargetUserName="x")
    statements = said(ctx)
    assert any("names no executable" in s for s in statements)


def test_an_event_that_does_name_an_executable_makes_no_such_claim():
    ctx = a_context(None, Image=f"{SYSTEM32}\\x.exe", Signed="true", CommandLine="x")
    assert not any("names no executable" in s for s in said(ctx))


def test_a_parent_command_line_alone_counts_as_lineage_information():
    """An event can carry ParentCommandLine without ParentImage. Claiming "how the
    activity was started is not available" would over-claim, and asserting that command
    line absent would be false - which would discard every absence item for the alert."""
    ctx = a_context(None, Image=f"{SYSTEM32}\\x.exe", Signed="true",
                    CommandLine="x", ParentCommandLine="cmd.exe")
    statements = said(ctx)
    assert not any("names no parent process" in s for s in statements)
    assert statements, "the other absence checks should still run"


def test_a_missing_parent_is_disclosed_only_when_there_is_a_process_to_parent():
    with_process = a_context(None, Image=f"{SYSTEM32}\\x.exe", Signed="true", CommandLine="x")
    assert any("names no parent process and no host application" in s for s in said(with_process))

    # An event naming no executable at all is covered by the other check; saying both
    # would be two items for one gap.
    without_process = a_context(None, Channel="Security", EventID="4624", TargetUserName="x")
    assert not any("no parent process" in s for s in said(without_process))


def test_a_powershell_host_application_counts_as_parentage():
    ctx = a_context(None, Image=f"{SYSTEM32}\\x.exe", Signed="true",
                    ContextInfo="Host Application = C:\\windows\\x.exe")
    assert not any("no parent process" in s for s in said(ctx))


def test_context_info_without_a_host_application_is_asserted_precisely():
    """The field is present, so `absent` would be false; `not_contains` is the honest
    assertion and it is checkable."""
    ctx = a_context(None, Image=f"{SYSTEM32}\\x.exe", Signed="true",
                    ContextInfo="Severity = Informational")
    parent = [c for c in items(ctx) if "no parent process" in c.statement]
    assert len(parent) == 1
    subjects = {(a.subject, a.operator) for a in parent[0].assertions}
    assert ("alert.event.ContextInfo", Operator.NOT_CONTAINS) in subjects


def test_an_event_with_no_command_text_says_so():
    ctx = a_context(None, Channel="Security", EventID="4624", TargetUserName="x")
    assert any("no command line and no script text" in s for s in said(ctx))


def test_missing_signature_information_is_disclosed():
    ctx = a_context(None, Image=f"{SYSTEM32}\\x.exe", CommandLine="x")
    assert any("no signature information" in s for s in said(ctx))


def test_present_signature_information_is_not_reported_as_missing():
    ctx = a_context(None, Image=f"{SYSTEM32}\\x.exe", SignatureStatus="Valid", CommandLine="x")
    assert not any("no signature information" in s for s in said(ctx))


# --------------------------------------------------------------------------- #
# No network indicator
# --------------------------------------------------------------------------- #

def test_no_address_anywhere_is_disclosed():
    ctx = a_context(None, Image=f"{SYSTEM32}\\x.exe", Signed="true",
                    CommandLine="cmd /c echo hello")
    statements = said(ctx)
    assert any("No address, port or URL appears anywhere" in s for s in statements)


def test_a_url_in_the_text_suppresses_the_claim():
    ctx = a_context(None, Image=f"{SYSTEM32}\\x.exe", Signed="true",
                    CommandLine="iwr http://10.10.10.5/x")
    assert not any("No address, port or URL" in s for s in said(ctx))


def test_a_bare_address_in_the_text_suppresses_the_claim():
    ctx = a_context(None, Image=f"{SYSTEM32}\\x.exe", Signed="true",
                    CommandLine="ping 10.10.10.5")
    assert not any("No address, port or URL" in s for s in said(ctx))


def test_a_discrete_network_field_suppresses_the_claim():
    ctx = a_context(None, Image=f"{SYSTEM32}\\x.exe", Signed="true",
                    CommandLine="x", DestinationIp="10.10.10.5")
    assert not any("No address, port or URL" in s for s in said(ctx))


def test_the_no_address_claim_asserts_over_the_text_that_is_present():
    """It must not merely assert that the network FIELDS are absent: the statement
    claims nothing is in the command text either, so the text has to be checked."""
    ctx = a_context(None, Image=f"{SYSTEM32}\\x.exe", Signed="true",
                    CommandLine="cmd /c echo hello", ParentCommandLine="cmd.exe")
    claim = [c for c in items(ctx) if "No address, port or URL" in c.statement][0]
    negatives = {a.subject for a in claim.assertions if a.operator is Operator.NOT_MATCHES}
    assert negatives == {"alert.event.CommandLine", "alert.event.ParentCommandLine"}
    absent = {a.subject for a in claim.assertions if a.operator is Operator.ABSENT}
    assert {f"alert.event.{f}" for f in NETWORK_FIELDS} <= absent


# --------------------------------------------------------------------------- #
# The thing K12 may never say
# --------------------------------------------------------------------------- #

def corpus_alerts():
    return [Alert.model_validate_json(line)
            for path in (paths.ALERTS_REAL, paths.ALERTS_LOOKALIKE)
            for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]


def test_no_absence_item_ever_mentions_baseline_rarity():
    """Spec K11 and K12: rarity is not a claim this project can support on this
    corpus, and K12 is the obvious place it would leak back in."""
    banned = ("rare", "rarely", "unseen", "never seen", "unusual", "uncommon",
              "baseline", "prevalence", "first time", "not widespread")
    for alert in corpus_alerts():
        for candidate in items(base.context_for(alert)):
            lowered = candidate.statement.lower()
            for word in banned:
                assert word not in lowered, f"{alert.alert_id}: {candidate.statement}"


def test_every_alert_in_the_corpus_gets_at_least_one_absence_item():
    """Every event in this corpus is missing something a triage decision could turn
    on. If one were not, that would be worth knowing."""
    for alert in corpus_alerts():
        assert items(base.context_for(alert)), alert.alert_id


def test_the_absence_shapes_across_the_corpus_are_as_measured():
    shapes = collections.Counter()
    for alert in corpus_alerts():
        for candidate in items(base.context_for(alert)):
            for key, fragment in (
                    ("truncated", "was shortened before it reached"),
                    ("no executable", "names no executable"),
                    ("no parent", "names no parent process and no host application"),
                    ("no command text", "no command line and no script text"),
                    ("no signature", "no signature information"),
                    ("no network", "No address, port or URL appears")):
                if fragment in candidate.statement:
                    shapes[key] += 1
    assert shapes["no network"] == 138
    assert shapes["no signature"] == 111
    assert shapes["no parent"] == 52
    assert shapes["no command text"] == 52
    assert shapes["truncated"] == 46
    assert shapes["no executable"] == 36


def test_absence_items_are_accepted_for_every_alert():
    failures = []
    for alert in corpus_alerts():
        report = base.run_one(AbsenceEnricher(), base.context_for(alert))
        if not report.ok:
            failures.append((alert.alert_id, report.problems[:2]))
    assert not failures, failures[:3]


def test_the_declared_field_groups_are_not_empty():
    assert IMAGE_FIELDS and SIGNATURE_FIELDS and NETWORK_FIELDS
    assert ADDRESS_IN_TEXT.startswith("(?i)")
