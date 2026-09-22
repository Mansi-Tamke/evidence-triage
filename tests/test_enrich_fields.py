"""Tests for the event field policy (step 2.4).

The policy's whole value is that it is closed and declared, so the tests are
mostly about closure: every field name in the corpus is accounted for, no name
is in two places, and nothing that was dropped can sneak back in through the
value of something that was kept.
"""

from __future__ import annotations

import json

import pytest

from corpus.models import Alert
from enrich import canon, fields, paths

# Identifiers dropped on purpose. If one of their values ever appears inside the
# kept view, some other field is quoting it and the drop has been undone.
DROPPED_IDENTIFIERS = (
    "ProcessGuid", "ParentProcessGuid", "LogonGuid", "ScriptBlockId",
    "SourceProcessGUID", "TargetProcessGUID", "ProviderGuid", "ActivityID",
)


def read_alerts(path):
    return [Alert.model_validate_json(line) for line in
            path.read_text(encoding="utf-8").splitlines() if line.strip()]


def corpus_alerts():
    return read_alerts(paths.ALERTS_REAL) + read_alerts(paths.ALERTS_LOOKALIKE)


# --------------------------------------------------------------------------- #
# The policy is closed and consistent
# --------------------------------------------------------------------------- #

def test_no_field_is_both_allowed_and_dropped():
    assert not set(fields.ALLOWED_NAMES) & set(fields.DROPPED)


def test_allowed_has_no_duplicates():
    assert len(fields.ALLOWED_NAMES) == len(set(fields.ALLOWED_NAMES))


def test_every_allowed_field_states_a_reason():
    for spec in fields.ALLOWED:
        assert spec.why.strip(), f"{spec.name} has no stated reason"
        assert spec.group in fields.GROUPS


def test_every_dropped_field_states_a_reason():
    for name, why in fields.DROPPED.items():
        assert why.strip(), f"{name} is dropped without a stated reason"


def test_groups_are_contiguous_blocks():
    """Reading order matters: a group must not be split in two places."""
    seen: list[str] = []
    for spec in fields.ALLOWED:
        if not seen or seen[-1] != spec.group:
            assert spec.group not in seen, f"group {spec.group!r} appears in two blocks"
            seen.append(spec.group)


def test_every_field_name_in_the_corpus_is_declared():
    """The closure test. A new dataset bringing a new field fails here, which is
    the point: nothing reaches the model because nobody thought about it."""
    names = {key for alert in corpus_alerts() for key in alert.event}
    declared = set(fields.ALLOWED_NAMES) | set(fields.DROPPED)
    assert not names - declared, f"undeclared field name(s): {sorted(names - declared)}"


def test_nothing_is_declared_that_the_corpus_never_contains():
    """Keeps the policy honest: no speculative entries nobody has seen."""
    names = {key for alert in corpus_alerts() for key in alert.event}
    declared = set(fields.ALLOWED_NAMES) | set(fields.DROPPED)
    assert not declared - names, f"declared but never seen: {sorted(declared - names)}"


# --------------------------------------------------------------------------- #
# apply()
# --------------------------------------------------------------------------- #

def test_output_follows_the_declared_order_not_the_event_order():
    event = {"CommandLine": "x.exe -a", "Channel": "Sysmon", "Image": "C:\\x.exe"}
    kept, _ = fields.apply(event)
    assert list(kept) == ["Channel", "Image", "CommandLine"]

    reversed_event = dict(reversed(list(event.items())))
    kept_again, _ = fields.apply(reversed_event)
    assert list(kept_again) == list(kept)


def test_a_dropped_field_is_removed_and_reported():
    kept, report = fields.apply({"Image": "C:\\x.exe", "ProcessGuid": "{abc}"})
    assert "ProcessGuid" not in kept
    assert report.dropped == ("ProcessGuid",)
    assert report.unknown == ()


def test_an_unknown_field_is_removed_and_flagged():
    kept, report = fields.apply({"Image": "C:\\x.exe", "SomeNewField": "surprise"})
    assert "SomeNewField" not in kept
    assert report.unknown == ("SomeNewField",)


@pytest.mark.parametrize("placeholder", ["-", "", "   ", "N/A", None])
def test_placeholder_values_are_removed(placeholder):
    kept, report = fields.apply({"Image": "C:\\x.exe", "User": placeholder})
    assert "User" not in kept
    assert report.placeholders == ("User",)


def test_values_are_not_rewritten():
    messy = "  C:\\Windows\\SysWOW64\\CMD.exe   /c  ECHO  hi  "
    kept, _ = fields.apply({"CommandLine": messy})
    assert kept["CommandLine"] == messy


def test_an_over_long_value_is_capped_with_a_marker():
    long_value = "a" * (fields.MAX_VALUE_CHARS + 500)
    kept, report = fields.apply({"CommandLine": long_value})
    assert len(kept["CommandLine"]) == fields.MAX_VALUE_CHARS
    assert kept["CommandLine"].endswith(fields.TRUNCATION_MARKER)
    assert report.truncated_here == ("CommandLine",)
    assert fields.is_truncated(kept["CommandLine"])


def test_an_upstream_truncated_value_is_flagged_not_cut_again():
    value = "b" * 2000 + fields.UPSTREAM_TRUNCATION_MARKER
    kept, report = fields.apply({"CommandLine": value})
    assert kept["CommandLine"] == value
    assert report.truncated_upstream == ("CommandLine",)
    assert report.truncated_here == ()
    assert fields.is_truncated(value)


def test_a_normal_value_is_not_flagged_as_truncated():
    _, report = fields.apply({"CommandLine": "cmd.exe /c echo hello"})
    assert report.truncated_here == () and report.truncated_upstream == ()
    assert not fields.is_truncated("cmd.exe /c echo hello")


def test_non_string_values_survive_untouched():
    kept, _ = fields.apply({"ProcessId": 9384, "Initiated": True})
    assert kept == {"ProcessId": 9384, "Initiated": True}


# --------------------------------------------------------------------------- #
# The three drops that matter
# --------------------------------------------------------------------------- #

def test_the_rendered_message_field_is_dropped():
    assert "Message" in fields.DROPPED
    assert "Message" not in fields.ALLOWED_NAMES


@pytest.mark.parametrize("name", DROPPED_IDENTIFIERS)
def test_correlation_identifiers_are_dropped(name):
    assert name in fields.DROPPED


def test_no_dropped_identifier_value_survives_inside_a_kept_field():
    """Message used to be the way this happened: the provider's rendered text
    prints ProcessGuid in full, so keeping it would undo the drop silently."""
    offenders = []
    for alert in corpus_alerts():
        kept, _ = fields.apply(alert.event)
        blob = canon.canonical_json(kept)
        for name in DROPPED_IDENTIFIERS:
            value = alert.event.get(name)
            if isinstance(value, str) and len(value) > 8 and value in blob:
                offenders.append((alert.alert_id, name))
    assert not offenders, f"dropped identifiers re-entered the view: {offenders[:5]}"


# --------------------------------------------------------------------------- #
# Addressability: assertions may only name fields the model can see
# --------------------------------------------------------------------------- #

@pytest.mark.parametrize("subject,expected", [
    ("alert.event.CommandLine", True),
    ("alert.event.Hashes", True),
    ("alert.event.ProcessGuid", False),   # dropped
    ("alert.event.Message", False),       # dropped
    ("alert.event.NotAField", False),
    ("alert.host", True),
    ("alert.rule.level", True),
    ("ref.attack.T1003.003.name", True),
])
def test_is_addressable(subject, expected):
    assert fields.is_addressable(subject) is expected


# --------------------------------------------------------------------------- #
# Against the real corpus
# --------------------------------------------------------------------------- #

def test_the_policy_never_reports_an_unknown_field_on_the_real_corpus():
    for alert in corpus_alerts():
        _, report = fields.apply(alert.event)
        assert report.unknown == (), f"{alert.alert_id}: unknown {report.unknown}"


def test_the_cap_is_inert_on_the_real_corpus():
    """Module 1 already caps long values, so this policy should never need to.
    If that changes, the datasheet's claim changes with it."""
    for alert in corpus_alerts():
        _, report = fields.apply(alert.event)
        assert report.truncated_here == (), f"{alert.alert_id}: {report.truncated_here}"


def test_every_alert_keeps_enough_to_triage():
    for alert in corpus_alerts():
        kept, _ = fields.apply(alert.event)
        assert len(kept) >= 5, f"{alert.alert_id} kept only {len(kept)} fields"
        assert "Channel" in kept and "EventID" in kept


def test_upstream_truncation_is_detected_where_it_exists():
    flagged = {name for alert in corpus_alerts()
               for name in fields.apply(alert.event)[1].truncated_upstream}
    assert "CommandLine" in flagged, "the corpus contains capped command lines; none were flagged"


def test_filtering_is_deterministic():
    for alert in corpus_alerts()[:20]:
        first = canon.canonical_json(fields.apply(alert.event)[0])
        second = canon.canonical_json(fields.apply(dict(alert.event))[0])
        assert first == second


def test_report_accounts_for_every_field_in_the_event():
    """Nothing may vanish unexplained: kept + dropped + unknown + placeholders
    must add up to what came in."""
    for alert in corpus_alerts():
        kept, report = fields.apply(alert.event)
        accounted = (set(report.kept) | set(report.dropped)
                     | set(report.unknown) | set(report.placeholders))
        assert accounted == set(alert.event), (
            f"{alert.alert_id}: unaccounted {set(alert.event) ^ accounted}")
        assert json.dumps(kept, default=str)  # the kept view is JSON-serialisable
