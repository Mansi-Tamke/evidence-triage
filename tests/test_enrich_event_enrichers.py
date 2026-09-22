"""Tests for the event-derived enrichers (step 2.9a): K4, K5, K7.

The test that matters most is test_the_compiled_name_is_compared_against_the_right_file.
Without it, `OriginalFileName` gets compared to `Image` on image-load events - where
it describes the DLL that was loaded, not the process that loaded it - and this
corpus produces eleven confident, wrong claims that a binary has been renamed.
"""

from __future__ import annotations

import collections

import pytest

from corpus.models import Alert
from enrich import base, canon, paths, refs
from enrich.enrichers.event import (
    FilePathEnricher,
    ProcessIdentityEnricher,
    ProcessLineageEnricher,
    basename,
    classify,
    same_file_name,
)
from enrich.fields import FieldReport
from enrich.models import SafeAlert

SYSTEM32 = "C:\\Windows\\System32"


def a_context(**event):
    alert = SafeAlert(
        alert_id="A-000000000001",
        rule={"rule_id": "r1", "title": "Something Fired", "level": "medium", "tags": ()},
        timestamp="2020-07-22T03:27:53Z",
        host="WORKSTATION5.example.local",
        user="EXAMPLE\\someone",
        event=event or {"Image": f"{SYSTEM32}\\regsvr32.exe"},
    )
    return base.EnricherContext(alert=alert, field_report=FieldReport((), (), (), (), (), ()))


def said(enricher, ctx):
    result = base.run_one(enricher, ctx)
    assert result.ok, result.problems
    return [candidate.statement for candidate in result.candidates]


# --------------------------------------------------------------------------- #
# Helpers
# --------------------------------------------------------------------------- #

@pytest.mark.parametrize("raw,expected", [
    (f"{SYSTEM32}\\regsvr32.exe", "regsvr32.exe"),
    ("C:/Windows/System32/cmd.exe", "cmd.exe"),
    ('"C:\\Program Files\\x\\Tool.exe"', "Tool.exe"),
    ("plain.exe", "plain.exe"),
])
def test_basename(raw, expected):
    assert basename(raw) == expected


@pytest.mark.parametrize("path,expected_class", [
    (f"{SYSTEM32}\\regsvr32.exe", "the Windows system directory"),
    ("C:\\Windows\\SysWOW64\\cmd.exe", "the Windows system directory"),
    ("C:\\Windows\\Temp\\x.exe", "the Windows temporary directory"),
    ("C:\\Windows\\assembly\\NativeImages\\a.ni.dll", "the .NET assembly cache"),
    ("C:\\Windows\\notepad.exe", "the Windows directory"),
    ("C:\\Program Files\\App\\app.exe", "an installed-software directory"),
    ("C:\\Users\\alice\\AppData\\Local\\Temp\\x.exe", "a user profile directory"),
    ("C:\\ProgramData\\vendor\\x.exe", "the shared application-data directory"),
    ("\\\\fileserver\\share\\x.exe", "a network share"),
    ("C:\\x.exe", "the root of a drive"),
    ("D:\\odd\\place\\x.exe", "a location this project's path table does not classify"),
])
def test_classify_uses_the_declared_prefix_table(path, expected_class):
    name, gloss, prefix = classify(path)
    assert name == expected_class
    assert gloss.strip()


def test_classification_is_case_insensitive():
    assert classify("c:\\WINDOWS\\system32\\x.exe")[0] == "the Windows system directory"


def test_the_most_specific_prefix_wins():
    """system32 must not be swallowed by the broader Windows directory entry."""
    assert classify(f"{SYSTEM32}\\x.exe")[0] == "the Windows system directory"
    assert classify("C:\\Windows\\Temp\\x.exe")[0] == "the Windows temporary directory"


@pytest.mark.parametrize("on_disk,compiled,expected", [
    ("regsvr32.exe", "REGSVR32.EXE", True),
    ("vss_ps.dll", "VSS_PS.DLL", True),
    ("System.Management.Automation.ni.dll", "System.Management.Automation.dll", True),
    ("svchost.exe", "mimikatz.exe", False),
    ("x.ni.dll", "y.dll", False),
])
def test_same_file_name(on_disk, compiled, expected):
    matched, why = same_file_name(on_disk, compiled)
    assert matched is expected
    assert why.strip()


# --------------------------------------------------------------------------- #
# K4 process identity
# --------------------------------------------------------------------------- #

def test_the_executed_file_is_stated():
    statements = said(ProcessIdentityEnricher(), a_context(Image=f"{SYSTEM32}\\regsvr32.exe"))
    assert any(f'ran the file "{SYSTEM32}\\regsvr32.exe"' in s for s in statements)


def test_the_security_channel_spelling_is_used_when_there_is_no_image():
    statements = said(ProcessIdentityEnricher(),
                      a_context(ProcessName=f"{SYSTEM32}\\net.exe"))
    assert any("ran the file" in s for s in statements)


def test_the_compiled_name_is_compared_against_the_right_file():
    """The eleven-false-claims bug. On an image-load event OriginalFileName belongs
    to ImageLoaded, not to Image."""
    ctx = a_context(Image=f"{SYSTEM32}\\wbem\\WmiPrvSE.exe",
                    ImageLoaded="C:\\Windows\\assembly\\NI\\System.Management.Automation.ni.dll",
                    OriginalFileName="System.Management.Automation.dll")
    statements = said(ProcessIdentityEnricher(), ctx)
    comparison = [s for s in statements if "compiled-in" in s]
    assert len(comparison) == 1
    assert "loaded module on disk" in comparison[0]
    assert "WmiPrvSE" not in comparison[0]
    assert "the two differ" not in comparison[0]
    assert '".ni" marker' in comparison[0]


def test_a_matching_compiled_name_is_stated_as_matching():
    ctx = a_context(Image=f"{SYSTEM32}\\regsvr32.exe", OriginalFileName="REGSVR32.EXE")
    comparison = [s for s in said(ProcessIdentityEnricher(), ctx) if "compiled-in" in s]
    assert len(comparison) == 1
    assert "the same name" in comparison[0] and "the two differ" not in comparison[0]


def test_a_genuine_rename_is_reported_as_a_difference():
    ctx = a_context(Image=f"{SYSTEM32}\\svchost.exe", OriginalFileName="mimikatz.exe")
    comparison = [s for s in said(ProcessIdentityEnricher(), ctx) if "compiled-in" in s]
    assert len(comparison) == 1
    assert "the two differ" in comparison[0]
    assert "mimikatz.exe" in comparison[0]


def test_no_comparison_without_a_compiled_name():
    ctx = a_context(Image=f"{SYSTEM32}\\regsvr32.exe")
    assert not [s for s in said(ProcessIdentityEnricher(), ctx) if "compiled-in" in s]


def test_the_publisher_string_is_not_presented_as_a_signature():
    ctx = a_context(Image=f"{SYSTEM32}\\x.exe", Company="Microsoft Corporation")
    statements = said(ProcessIdentityEnricher(), ctx)
    publisher = [s for s in statements if "publisher" in s]
    assert len(publisher) == 1
    assert "not a verified signature" in publisher[0]


def test_signature_status_is_preferred_over_the_bare_signed_flag():
    ctx = a_context(Image=f"{SYSTEM32}\\x.exe", ImageLoaded=f"{SYSTEM32}\\y.dll",
                    Signed="true", SignatureStatus="Valid")
    statements = said(ProcessIdentityEnricher(), ctx)
    assert any('signature status as "Valid"' in s for s in statements)
    assert not any("reports the loaded module as signed" in s for s in statements)


def test_the_signed_flag_is_used_when_there_is_no_status():
    ctx = a_context(Image=f"{SYSTEM32}\\x.exe", Signed="false")
    assert any('as signed: "false"' in s for s in said(ProcessIdentityEnricher(), ctx))


def test_integrity_level_and_session_are_stated():
    ctx = a_context(Image=f"{SYSTEM32}\\x.exe", IntegrityLevel="High", TerminalSessionId="0")
    statements = said(ProcessIdentityEnricher(), ctx)
    assert any('integrity level "High"' in s for s in statements)
    assert any("terminal session 0" in s for s in statements)


def test_no_hash_evidence_is_produced():
    """Deliberate: with no reputation source pinned, a hash is something a model
    could invent a reputation for rather than reason from."""
    ctx = a_context(Image=f"{SYSTEM32}\\x.exe", Hashes="SHA256=ABC,MD5=DEF")
    assert not any("SHA256" in s or "hash" in s.lower()
                   for s in said(ProcessIdentityEnricher(), ctx))


# --------------------------------------------------------------------------- #
# K5 process lineage
# --------------------------------------------------------------------------- #

def test_the_parent_and_the_relationship_are_both_stated():
    ctx = a_context(Image=f"{SYSTEM32}\\regsvr32.exe",
                    ParentImage=f"{SYSTEM32}\\WindowsPowerShell\\v1.0\\powershell.exe")
    statements = said(ProcessLineageEnricher(), ctx)
    assert any("was started by" in s for s in statements)
    assert any('A "powershell.exe" process started a "regsvr32.exe" process.' in s
               for s in statements)


def test_the_parent_command_line_is_quoted():
    ctx = a_context(Image=f"{SYSTEM32}\\x.exe", ParentImage=f"{SYSTEM32}\\cmd.exe",
                    ParentCommandLine='cmd.exe /c "echo hello"')
    assert any('invoked as: cmd.exe /c "echo hello"' in s
               for s in said(ProcessLineageEnricher(), ctx))


def test_the_parent_account_is_stated_when_present():
    ctx = a_context(Image=f"{SYSTEM32}\\x.exe", ParentImage=f"{SYSTEM32}\\cmd.exe",
                    ParentUser="LAB\\alice")
    assert any('parent process ran as the account "LAB\\alice"' in s
               for s in said(ProcessLineageEnricher(), ctx))


def test_nothing_is_claimed_when_the_event_has_no_parent():
    ctx = a_context(Image=f"{SYSTEM32}\\x.exe")
    assert base.run_one(ProcessLineageEnricher(), ctx).candidates == ()


def test_powershell_lineage_comes_from_context_info():
    ctx = a_context(ContextInfo="        Severity = Informational\r\n"
                                "        Host Application = C:\\windows\\system32\\wbem\\"
                                "wmiprvse.exe\r\n        Engine Version = 5.1")
    statements = said(ProcessLineageEnricher(), ctx)
    assert any("hosted by" in s and "wmiprvse.exe" in s for s in statements)
    assert any("only parentage recorded" in s for s in statements)


def test_a_very_long_host_application_is_truncated_not_dropped():
    """One in this corpus is 1,826 characters of encoded PowerShell, which blew the
    statement limit before the fitting was applied."""
    ctx = a_context(ContextInfo="Host Application = powershell.exe -enc " + "A" * 2000)
    statements = said(ProcessLineageEnricher(), ctx)
    hosted = [s for s in statements if "hosted by" in s]
    assert len(hosted) == 1
    assert len(hosted[0]) <= 300
    assert "..." in hosted[0]


# --------------------------------------------------------------------------- #
# K7 file path
# --------------------------------------------------------------------------- #

def test_one_item_per_distinct_path():
    ctx = a_context(Image=f"{SYSTEM32}\\regsvr32.exe",
                    ParentImage=f"{SYSTEM32}\\cmd.exe",
                    TargetFilename="C:\\Users\\alice\\AppData\\Local\\Temp\\x.dll")
    statements = said(FilePathEnricher(), ctx)
    assert len(statements) == 3
    assert any("user profile directory" in s for s in statements)


def test_a_path_repeated_across_fields_is_only_classified_once():
    ctx = a_context(Image=f"{SYSTEM32}\\cmd.exe", ParentImage=f"{SYSTEM32}\\cmd.exe")
    assert len(said(FilePathEnricher(), ctx)) == 1


def test_an_unclassified_location_says_so_rather_than_guessing():
    ctx = a_context(Image="C:\\Packages\\Plugins\\Vendor\\1.0\\agent.exe")
    statements = said(FilePathEnricher(), ctx)
    assert any("does not classify" in s and "no conclusion should be drawn" in s
               for s in statements)


# --------------------------------------------------------------------------- #
# Against the real corpus
# --------------------------------------------------------------------------- #

def references_built() -> bool:
    return all((paths.REFERENCE / f"{n}.json").is_file() for n in ("rules", "attack"))


needs_references = pytest.mark.skipif(
    not references_built(), reason="reference data not built - run: python -m enrich refs")


def all_namespaces_built() -> bool:
    """The whole registry needs the baseline index too. A missing namespace makes the
    build FAIL rather than quietly drop K10 and K11, which is the intended behaviour -
    so these tests need every namespace present, not just the ones they use."""
    return all((paths.REFERENCE / f"{n}.json").is_file()
               for n in ("rules", "attack", "baseline"))


needs_all_namespaces = pytest.mark.skipif(
    not all_namespaces_built(),
    reason="not every reference namespace is built - run: python -m enrich refs")


def corpus_alerts():
    return [Alert.model_validate_json(line)
            for path in (paths.ALERTS_REAL, paths.ALERTS_LOOKALIKE)
            for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]


def registered():
    return [ProcessIdentityEnricher(), ProcessLineageEnricher(), FilePathEnricher()]


def test_every_alert_produces_accepted_event_evidence():
    failures = []
    for alert in corpus_alerts():
        report = base.run_all(registered(), base.context_for(alert))
        if not report.ok:
            failures.append((alert.alert_id, report.problems[:2]))
    assert not failures, failures[:3]


def test_the_alerts_this_step_cannot_describe_are_the_ones_with_no_process_fields():
    """20 of 158 alerts name no process at all: PowerShell script-block and
    module-logging records (4103/4104), a logon (4624) and a service install (4697).
    K4, K5 and K7 have nothing to say about them, and saying nothing is correct - K6
    covers the script text in 2.9b and K9 the accounts in 2.10. Pinned so that a
    silent widening of the gap shows up here."""
    silent = []
    for alert in corpus_alerts():
        if not base.run_all(registered(), base.context_for(alert)).candidates:
            silent.append(alert)
    assert len(silent) == 20, [a.alert_id for a in silent[:5]]
    for alert in silent:
        assert str(alert.event.get("EventID")) in {"4103", "4104", "4624", "4697"}, alert.alert_id


# --------------------------------------------------------------------------- #
# Process access (Sysmon EventID 10)
# --------------------------------------------------------------------------- #

def an_access_context(source, target, granted="0x1fffff", call_trace=None):
    event = {"SourceImage": source, "TargetImage": target, "GrantedAccess": granted}
    if call_trace:
        event["CallTrace"] = call_trace
    return a_context(**event)


def test_call_stack_modules_keeps_names_in_order_and_drops_offsets():
    from enrich.enrichers.event import call_stack_modules

    trace = (f"{SYSTEM32}\\ntdll.dll+9c584|{SYSTEM32}\\KERNELBASE.dll+305fe|"
             f"{SYSTEM32}\\comsvcs.dll+3f9a|{SYSTEM32}\\ntdll.dll+74bf7")
    assert call_stack_modules(trace) == ["ntdll.dll", "KERNELBASE.dll", "comsvcs.dll"]


def test_call_stack_modules_handles_an_empty_or_odd_trace():
    from enrich.enrichers.event import call_stack_modules

    assert call_stack_modules("") == []
    assert call_stack_modules("no offsets here") == []


def test_both_processes_in_an_access_are_named():
    ctx = an_access_context(f"{SYSTEM32}\\rundll32.exe", f"{SYSTEM32}\\lsass.exe")
    statements = said(ProcessIdentityEnricher(), ctx)
    assert any("requested access to another process" in s and "rundll32.exe" in s
               for s in statements)
    assert any("was accessed" in s and "lsass.exe" in s for s in statements)
    assert any('access mask "0x1fffff"' in s for s in statements)


def test_the_access_relationship_is_stated_as_a_relationship():
    ctx = an_access_context(f"{SYSTEM32}\\rundll32.exe", f"{SYSTEM32}\\lsass.exe")
    assert any('A "rundll32.exe" process opened a handle into a "lsass.exe" process.' in s
               for s in said(ProcessLineageEnricher(), ctx))


def test_the_call_stack_modules_become_citable_evidence():
    """The discrimination this corpus needs: wininit.exe reaching into lsass.exe with
    an all-OS call stack, versus rundll32.exe doing it through comsvcs.dll."""
    benign = an_access_context(
        f"{SYSTEM32}\\wininit.exe", f"{SYSTEM32}\\lsass.exe",
        call_trace=f"{SYSTEM32}\\ntdll.dll+9d8e4|{SYSTEM32}\\KERNEL32.DLL+17bd4|"
                   f"{SYSTEM32}\\wininit.exe+3676")
    dumping = an_access_context(
        f"{SYSTEM32}\\rundll32.exe", f"{SYSTEM32}\\lsass.exe", granted="0x1410",
        call_trace=f"{SYSTEM32}\\ntdll.dll+9c584|{SYSTEM32}\\comsvcs.dll+3f9a|"
                   f"{SYSTEM32}\\rundll32.exe+1234")
    benign_stack = [s for s in said(ProcessIdentityEnricher(), benign) if "call stack" in s]
    dumping_stack = [s for s in said(ProcessIdentityEnricher(), dumping) if "call stack" in s]
    assert len(benign_stack) == 1 and len(dumping_stack) == 1
    assert "comsvcs.dll" not in benign_stack[0]
    assert "comsvcs.dll" in dumping_stack[0]


def test_a_very_long_call_stack_is_fitted_and_only_named_modules_are_asserted():
    modules = "|".join(f"{SYSTEM32}\\module{n:03d}.dll+1234" for n in range(60))
    ctx = an_access_context(f"{SYSTEM32}\\a.exe", f"{SYSTEM32}\\b.exe", call_trace=modules)
    result = base.run_one(ProcessIdentityEnricher(), ctx)
    assert result.ok, result.problems
    stack = [c for c in result.candidates if "call stack" in c.statement][0]
    assert len(stack.statement) <= 300
    # Every asserted module must be one the statement actually names.
    for assertion in stack.assertions:
        assert assertion.value in stack.statement


def test_the_corpus_contains_no_genuine_name_mismatch():
    """Measured, and worth pinning: once case and the .NET native-image marker are
    accounted for, no binary in this corpus is running under a different name than
    it was compiled with. A future dataset that does will change this count."""
    mismatched = []
    for alert in corpus_alerts():
        report = base.run_all(registered(), base.context_for(alert))
        for candidate in report.candidates:
            if "the two differ" in candidate.statement:
                mismatched.append(alert.alert_id)
    assert mismatched == [], mismatched


def test_almost_every_path_in_the_corpus_is_classified():
    unclassified = collections.Counter()
    for alert in corpus_alerts():
        report = base.run_all(registered(), base.context_for(alert))
        for candidate in report.candidates:
            if "does not classify" in candidate.statement:
                unclassified[alert.alert_id] += 1
    # One: an Azure VM extension agent under C:\Packages\Plugins. Left unclassified
    # on purpose rather than adding a prefix fitted to a single corpus path.
    assert sum(unclassified.values()) <= 2, dict(unclassified)


@needs_all_namespaces
def test_statements_never_exceed_the_limit_and_stay_on_one_line():
    from enrich import enrichers

    store = refs.Store()
    for alert in corpus_alerts():
        report = base.run_all(enrichers.all_enrichers(),
                              base.context_for(alert, refs=store))
        for candidate in report.candidates:
            assert len(candidate.statement) <= 300
            assert "\n" not in candidate.statement and "\r" not in candidate.statement


@needs_all_namespaces
def test_the_whole_registry_still_produces_reproducible_distinct_bundles():
    from enrich import enrichers

    store = refs.Store()
    hashes = {}
    for alert in corpus_alerts():
        ctx = base.context_for(alert, refs=store)
        report = base.run_all(enrichers.all_enrichers(), ctx)
        assert report.ok, (alert.alert_id, report.problems[:2])
        first = canon.bundle_hash(canon.build_bundle(ctx.alert, report.candidates))
        second = canon.bundle_hash(canon.build_bundle(ctx.alert, report.candidates))
        assert first == second
        hashes[alert.alert_id] = first
    assert len(set(hashes.values())) == len(hashes)
