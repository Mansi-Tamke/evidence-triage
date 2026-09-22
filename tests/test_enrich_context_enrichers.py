"""Tests for the identity, host and prevalence enrichers (step 2.10a): K9, K10, K11.

The most important test here is
test_account_name_is_never_presented_as_the_account_the_activity_ran_as.

`AccountName`, `Domain` and `UserID` are the identity the event RECORD was written
under - on Sysmon records, the logging service - while `User` is the account the
activity itself ran as. Measured on this corpus: 34 alerts where the two disagree
(always `NT AUTHORITY\\SYSTEM` / `S-1-5-18`), and 52 more with an `AccountName` and
no `User` at all. Reading `AccountName` as the actor would have told the model
"this ran as SYSTEM" on 86 of 158 alerts, including every PowerShell script block.

K10 and K11 are exercised against a store holding the real figures this corpus
produces, taken from a build of the pinned baseline, so the statements and their
assertions are checked against numbers that actually occur rather than invented ones.
"""

from __future__ import annotations

import collections

import pytest

from corpus.models import Alert
from enrich import base, paths
from enrich.enrichers.context import (
    LOGON_TYPES,
    WELL_KNOWN_RIDS,
    WELL_KNOWN_SIDS,
    AccountContextEnricher,
    HostContextEnricher,
    PrevalenceEnricher,
    describe_sid,
)
from enrich.evaluate import NOT_FOUND, Resolution
from enrich.fields import FieldReport
from enrich.models import SafeAlert

# Real figures from a build of the pinned baseline (builder v3).
BASELINE = {
    "policy": {
        "widespread_min_recordings": 5,
        "baseline_events": 83966,
        "baseline_recordings": 15,
        "statement": "prevalence is reported only when something appears in at least 5 "
                     "recordings other than this alert's own; rarity is never reported, "
                     "because in this corpus it would measure which scenario was recorded",
    },
    "per_alert": {
        # powershell.exe widespread, account wardog not
        "A-000000000001": {
            "account": "wardog", "account_events": 214, "account_recordings": 4,
            "account_widespread": False, "baseline_events": 82839, "baseline_recordings": 14,
            "host": "workstation5", "host_channels": 3, "host_distinct_accounts": 4,
            "host_distinct_images": 23, "host_events": 5016, "host_recordings": 5,
            "image": "powershell.exe", "image_events": 3050, "image_recordings": 9,
            "image_widespread": True},
        # neither widespread: mshta.exe occurs only in this alert's own recording
        "A-000000000002": {
            "account": "wardog", "account_events": 214, "account_recordings": 4,
            "account_widespread": False, "baseline_events": 82839, "baseline_recordings": 14,
            "host": "workstation5", "host_channels": 3, "host_distinct_accounts": 4,
            "host_distinct_images": 23, "host_events": 5016, "host_recordings": 5,
            "image": "mshta.exe", "image_events": 0, "image_recordings": 0,
            "image_widespread": False},
        # both widespread
        "A-000000000003": {
            "account": "pgustavo", "account_events": 4559, "account_recordings": 8,
            "account_widespread": True, "baseline_events": 79827, "baseline_recordings": 14,
            "host": "workstation5.theshire.local", "host_channels": 12,
            "host_distinct_accounts": 11, "host_distinct_images": 97, "host_events": 47426,
            "host_recordings": 8, "image": "powershell.exe", "image_events": 2725,
            "image_recordings": 9, "image_widespread": True},
    },
}


class Store:
    def __init__(self, data=None):
        self.data = BASELINE if data is None else data

    def lookup(self, namespace, path):
        current = self.data if namespace == "baseline" else None
        for segment in path:
            if isinstance(current, dict) and segment in current:
                current = current[segment]
            else:
                return NOT_FOUND
        return Resolution(current, True)

    def input_path(self, namespace):
        return "data/reference/baseline.json"

    def namespaces(self):
        return ("baseline",)


def a_context(alert_id="A-000000000001", host="WORKSTATION5", refs=None, **event):
    alert = SafeAlert(
        alert_id=alert_id,
        rule={"rule_id": "r1", "title": "Something Fired", "level": "medium", "tags": ()},
        timestamp="2020-07-22T03:27:53Z",
        host=host,
        user=None,
        event=event or {"Image": "C:\\Windows\\System32\\regsvr32.exe"},
    )
    return base.EnricherContext(alert=alert, field_report=FieldReport((), (), (), (), (), ()),
                                refs=Store() if refs is None else refs)


def said(enricher, ctx):
    result = base.run_one(enricher, ctx)
    assert result.ok, result.problems
    return [candidate.statement for candidate in result.candidates]


# --------------------------------------------------------------------------- #
# Published Windows tables
# --------------------------------------------------------------------------- #

@pytest.mark.parametrize("sid,fragment", [
    ("S-1-5-18", "Local System"),
    ("S-1-5-19", "Local Service"),
    ("S-1-5-20", "Network Service"),
    ("S-1-0-0", "Nobody"),
    ("S-1-5-21-3940915590-64593676-1414006259-500", "Administrator"),
    ("S-1-5-21-1-2-3-502", "krbtgt"),
    ("s-1-5-18", "Local System"),
])
def test_well_known_sids_are_named(sid, fragment):
    described = describe_sid(sid)
    assert described and fragment in described


@pytest.mark.parametrize("sid", [
    "S-1-5-21-3125456671-949036322-3048627137-1104",  # an ordinary user
    "not-a-sid",
    "",
])
def test_an_unremarkable_sid_is_not_described(sid):
    assert describe_sid(sid) is None


def test_the_published_tables_are_not_empty_and_have_no_blank_entries():
    for table in (WELL_KNOWN_SIDS, WELL_KNOWN_RIDS, LOGON_TYPES):
        assert table
        for key, value in table.items():
            assert key.strip() and value.strip()


# --------------------------------------------------------------------------- #
# K9 the identity distinction that matters
# --------------------------------------------------------------------------- #

def test_the_actor_account_is_stated_from_user():
    ctx = a_context(User="MORDOR\\pgustavo", Image="C:\\x.exe")
    assert any('The activity ran as the account "MORDOR\\pgustavo".' in s
               for s in said(AccountContextEnricher(), ctx))


def test_account_name_is_never_presented_as_the_account_the_activity_ran_as():
    """The 86-of-158 bug. AccountName is the record's identity, not the actor's."""
    # Case 1: the two disagree.
    ctx = a_context(User="MORDOR\\pgustavo", AccountName="SYSTEM", Domain="NT AUTHORITY",
                    UserID="S-1-5-18", Image="C:\\x.exe")
    statements = said(AccountContextEnricher(), ctx)
    record = [s for s in statements if "record was written under" in s]
    assert len(record) == 1
    assert "logging provider's own identity and not the account the activity ran as" in record[0]
    assert "Local System account" in record[0]
    assert not any("ran as the account \"NT AUTHORITY\\SYSTEM\"" in s for s in statements)

    # Case 2: no actor account is recorded at all.
    ctx = a_context(AccountName="SYSTEM", Domain="NT AUTHORITY", UserID="S-1-5-18",
                    ScriptBlockText="IEX $x")
    statements = said(AccountContextEnricher(), ctx)
    only = [s for s in statements if "only account identity on this event" in s]
    assert len(only) == 1
    assert "does not record which account the activity itself ran as" in only[0]
    assert not any("The activity ran as" in s for s in statements)


def test_the_record_identity_is_not_restated_when_it_equals_the_actor():
    ctx = a_context(User="NT AUTHORITY\\SYSTEM", AccountName="SYSTEM", Domain="NT AUTHORITY",
                    UserID="S-1-5-18", Image="C:\\x.exe")
    statements = said(AccountContextEnricher(), ctx)
    assert any("The activity ran as" in s for s in statements)
    assert not any("record was written under" in s for s in statements)


def test_no_claim_is_made_about_elevated_token_or_account_type():
    """Both are excluded on purpose: ElevatedToken holds a raw Windows message id
    (%%1842) that this project pins no table to resolve, and AccountType states no
    fact the account identity does not already give."""
    ctx = a_context(User="LAB\\alice", AccountType="User", ElevatedToken="%%1842",
                   Image="C:\\x.exe")
    statements = said(AccountContextEnricher(), ctx)
    assert not any("%%1842" in s or "AccountType" in s or "elevated" in s.lower()
                   for s in statements)


def test_audited_subject_and_target_accounts_are_distinguished():
    ctx = a_context(SubjectUserName="wardog", SubjectUserSid="S-1-5-18",
                    TargetUserName="pgustavo",
                    TargetUserSid="S-1-5-21-3940915590-64593676-1414006259-500",
                    ObjectName="\\\\?\\C:\\x")
    statements = said(AccountContextEnricher(), ctx)
    assert any('performed the audited action was "wardog"' in s for s in statements)
    assert any('was acted upon was "pgustavo"' in s for s in statements)
    assert any("performed the audited action, S-1-5-18, is the built-in Local System" in s
               for s in statements)
    assert any("acted upon" in s and "Administrator account" in s for s in statements)


def test_a_computer_account_is_named_as_one():
    ctx = a_context(SubjectUserName="WORKSTATION5$", ObjectName="x")
    statements = said(AccountContextEnricher(), ctx)
    assert any('ends in "$"' in s and "computer account" in s for s in statements)


def test_only_one_computer_account_statement_is_made():
    ctx = a_context(SubjectUserName="DC01$", TargetUserName="WORKSTATION5$", ObjectName="x")
    statements = said(AccountContextEnricher(), ctx)
    assert sum(1 for s in statements if 'ends in "$"' in s) == 1


@pytest.mark.parametrize("logon_type,fragment", [
    ("3", "network logon"), ("10", "Remote Desktop"), ("2", "own console"), ("5", "service logon"),
])
def test_logon_types_are_named_from_the_published_table(logon_type, fragment):
    ctx = a_context(LogonType=logon_type, TargetUserName="x")
    assert any(fragment in s for s in said(AccountContextEnricher(), ctx))


def test_an_undocumented_logon_type_produces_no_claim():
    ctx = a_context(LogonType="99", TargetUserName="x")
    assert not any("logon type" in s for s in said(AccountContextEnricher(), ctx))


def test_authentication_package_and_source_workstation_are_stated():
    ctx = a_context(AuthenticationPackageName="NTLM", WorkstationName="WORKSTATION5",
                    TargetUserName="x")
    statements = said(AccountContextEnricher(), ctx)
    assert any('"NTLM" package' in s for s in statements)
    assert any('"WORKSTATION5" as the machine it came from' in s for s in statements)


def test_exercised_privileges_are_named():
    ctx = a_context(PrivilegeList="SeTakeOwnershipPrivilege", SubjectUserName="x")
    assert any("SeTakeOwnershipPrivilege" in s and "privileges" in s
               for s in said(AccountContextEnricher(), ctx))


# --------------------------------------------------------------------------- #
# K10 host context
# --------------------------------------------------------------------------- #

def test_the_host_and_its_baseline_profile_are_stated():
    statements = said(HostContextEnricher(), a_context())
    assert any('recorded on the host "WORKSTATION5"' in s for s in statements)
    assert any("accounts for 5,016 events in 5 of 15 recordings" in s for s in statements)
    assert any("3 distinct providers" in s and "23 distinct executables" in s
               and "4 distinct accounts" in s for s in statements)


def test_host_statements_say_they_use_the_whole_baseline():
    """K10 uses the full baseline and K11 leaves one recording out. If a statement did
    not say which, the two figures would look inconsistent."""
    statements = said(HostContextEnricher(), a_context())
    profile = [s for s in statements if "5,016" in s]
    assert profile and "whole pinned baseline" in profile[0]


def test_a_host_absent_from_the_baseline_produces_only_the_host_name():
    empty = {"policy": BASELINE["policy"],
             "per_alert": {"A-000000000001": {**BASELINE["per_alert"]["A-000000000001"],
                                              "host_events": 0, "host_channels": 0}}}
    statements = said(HostContextEnricher(), a_context(refs=Store(empty)))
    assert len(statements) == 1
    assert "recorded on the host" in statements[0]


def test_host_context_refuses_to_run_without_the_baseline():
    from enrich.evaluate import EmptyReferenceStore

    result = base.run_one(HostContextEnricher(), a_context(refs=EmptyReferenceStore()))
    assert not result.ok and "requires reference namespace" in result.problems[0]


# --------------------------------------------------------------------------- #
# K11 prevalence
# --------------------------------------------------------------------------- #

def test_a_widespread_executable_is_reported_with_its_figures():
    statements = said(PrevalenceEnricher(), a_context())
    assert any('The executable "powershell.exe" is widespread' in s
               and "3,050 events across 9 of the 14 recordings" in s for s in statements)


def test_a_widespread_account_is_reported_too():
    statements = said(PrevalenceEnricher(), a_context(alert_id="A-000000000003"))
    assert any('The account "pgustavo" is widespread' in s for s in statements)


def test_nothing_is_said_when_the_threshold_is_not_met():
    """Not "rare", not "absent", not a K12 item in its place - nothing."""
    statements = said(PrevalenceEnricher(), a_context(alert_id="A-000000000002"))
    figures = [s for s in statements if "widespread in the pinned baseline" in s]
    assert figures == []
    for word in ("rare", "unusual", "never seen", "absent", "unseen", "only"):
        assert not any(word in s.lower() for s in figures)


def test_the_policy_is_disclosed_even_when_no_figure_was_produced():
    """The alert with no prevalence figure is exactly where a model most needs to be
    told that the silence is a rule of this project rather than a finding."""
    for alert_id in ("A-000000000001", "A-000000000002", "A-000000000003"):
        statements = said(PrevalenceEnricher(), a_context(alert_id=alert_id))
        policy = [s for s in statements if "absence of a prevalence figure" in s]
        assert len(policy) == 1, alert_id
        assert "never reports that anything is rare or unseen" in policy[0]


def test_prevalence_refuses_to_run_without_the_baseline():
    from enrich.evaluate import EmptyReferenceStore

    result = base.run_one(PrevalenceEnricher(), a_context(refs=EmptyReferenceStore()))
    assert not result.ok and "requires reference namespace" in result.problems[0]


def test_no_recording_identifier_appears_in_any_statement():
    for enricher in (HostContextEnricher(), PrevalenceEnricher()):
        for alert_id in BASELINE["per_alert"]:
            for statement in said(enricher, a_context(alert_id=alert_id)):
                assert "SDWIN-" not in statement


# --------------------------------------------------------------------------- #
# K9 against the real corpus
# --------------------------------------------------------------------------- #

def corpus_alerts():
    return [Alert.model_validate_json(line)
            for path in (paths.ALERTS_REAL, paths.ALERTS_LOOKALIKE)
            for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]


def test_k9_accepts_every_alert_in_the_corpus():
    failures = []
    for alert in corpus_alerts():
        report = base.run_all([AccountContextEnricher()], base.context_for(alert))
        if not report.ok:
            failures.append((alert.alert_id, report.problems[:2]))
    assert not failures, failures[:3]


def test_the_identity_shapes_across_the_corpus_are_as_measured():
    """Pinned because the split is the evidence for the record-identity rule: 74 alerts
    state an actor, 34 state a record identity that differs from it, and 52 state that
    no actor account is recorded at all."""
    shapes = collections.Counter()
    for alert in corpus_alerts():
        for candidate in base.run_all([AccountContextEnricher()],
                                      base.context_for(alert)).candidates:
            if "ran as the account" in candidate.statement:
                shapes["actor"] += 1
            elif "only account identity on this event" in candidate.statement:
                shapes["no actor recorded"] += 1
            elif "logging provider's own identity" in candidate.statement:
                shapes["record identity differs"] += 1
    assert shapes["actor"] == 74
    assert shapes["record identity differs"] == 34
    assert shapes["no actor recorded"] == 52
