"""Tests for the evidence bundle models (step 2.2).

The interesting tests are the ones that try to break the leakage guarantee:
they take a real look-alike alert, which carries `origin` and `provenance`, and
confirm there is no way to get either into a bundle.
"""

from __future__ import annotations

import json
from datetime import datetime, timezone

import pytest
from pydantic import ValidationError

from corpus.models import Alert
from enrich import paths
from enrich.models import (
    ALERT_INPUT,
    FORBIDDEN_KEYS,
    Assertion,
    BundleRecord,
    EvidenceBundle,
    EvidenceItem,
    EvidenceKind,
    EvidenceSource,
    Operator,
    SafeAlert,
)

ZERO_HASH = "0" * 64


# --------------------------------------------------------------------------- #
# Helpers
# --------------------------------------------------------------------------- #

def read_alerts(path):
    return [Alert.model_validate_json(line) for line in
            path.read_text(encoding="utf-8").splitlines() if line.strip()]


def an_assertion(**overrides) -> Assertion:
    fields = {"subject": "alert.event.Image", "operator": Operator.CONTAINS_CI,
              "value": "regsvr32.exe"}
    fields.update(overrides)
    return Assertion(**fields)


def an_item(number: int = 1, **overrides) -> EvidenceItem:
    fields = {
        "evidence_id": f"E{number}",
        "kind": EvidenceKind.PROCESS_IDENTITY,
        "statement": f"The process image is regsvr32.exe (item {number}).",
        "assertions": (an_assertion(),),
        "source": EvidenceSource(enricher="process_identity", enricher_version=1,
                                 inputs=(ALERT_INPUT,)),
    }
    fields.update(overrides)
    return EvidenceItem(**fields)


def a_safe_alert() -> SafeAlert:
    return SafeAlert(
        alert_id="A-000000000001",
        rule={"rule_id": "r1", "title": "Something Fired", "level": "medium",
              "tags": ("attack.t1218.010",)},
        timestamp=datetime(2020, 7, 22, 3, 27, 53, tzinfo=timezone.utc),
        host="WORKSTATION5.example.local",
        user="EXAMPLE\\someone",
        event={"Image": "C:\\Windows\\System32\\regsvr32.exe"},
    )


# --------------------------------------------------------------------------- #
# Assertions
# --------------------------------------------------------------------------- #

def test_assertion_round_trips():
    a = an_assertion()
    assert a.operator is Operator.CONTAINS_CI
    assert a.value == "regsvr32.exe"


@pytest.mark.parametrize("subject", [
    "event.Image",             # no root
    "alert",                   # root only
    "other.event.Image",       # unknown root
    "alert.",                  # empty path
    "alert.event Image",       # space
])
def test_assertion_rejects_unaddressable_subject(subject):
    with pytest.raises(ValidationError):
        an_assertion(subject=subject)


def test_present_and_absent_take_no_value():
    assert an_assertion(operator=Operator.PRESENT, value=None).value is None
    with pytest.raises(ValidationError):
        an_assertion(operator=Operator.ABSENT, value="anything")


def test_in_needs_a_non_empty_list():
    assert an_assertion(operator=Operator.IN, value=("a", "b")).value == ("a", "b")
    with pytest.raises(ValidationError):
        an_assertion(operator=Operator.IN, value=())
    with pytest.raises(ValidationError):
        an_assertion(operator=Operator.IN, value="a")


def test_comparisons_need_a_number():
    assert an_assertion(operator=Operator.LESS_THAN, value=5).value == 5
    with pytest.raises(ValidationError):
        an_assertion(operator=Operator.GREATER_THAN, value="five")
    with pytest.raises(ValidationError):
        an_assertion(operator=Operator.GREATER_THAN, value=True)


def test_matches_needs_a_valid_regex():
    assert an_assertion(operator=Operator.MATCHES, value=r"regsvr32\.exe$")
    with pytest.raises(ValidationError):
        an_assertion(operator=Operator.MATCHES, value="(unclosed")


def test_operator_needing_value_rejects_none():
    with pytest.raises(ValidationError):
        an_assertion(operator=Operator.EQUALS, value=None)


# --------------------------------------------------------------------------- #
# Sources: an input must never name an alert file
# --------------------------------------------------------------------------- #

def test_source_accepts_the_alert_sentinel_and_pinned_paths():
    source = EvidenceSource(enricher="rule_intent", enricher_version=1,
                            inputs=(ALERT_INPUT, "data/reference/rules.json"))
    assert source.inputs[0] == ALERT_INPUT


@pytest.mark.parametrize("bad_input", [
    "data/alerts/real.jsonl",
    "data/alerts/lookalike.jsonl",
    "data/alerts/labels.jsonl",
    "data/metadata/SDWIN-200721232741.yaml",
    "docs/evidence-spec.md",
    "/absolute/path.json",
])
def test_source_rejects_inputs_that_would_reveal_origin_or_are_unpinned(bad_input):
    with pytest.raises(ValidationError):
        EvidenceSource(enricher="x", enricher_version=1, inputs=(bad_input,))


def test_dataset_documentation_is_treated_as_the_answer_key():
    """docs/evidence-spec.md rule L3: data/metadata/*.yaml documents each
    recording's attack step, so it is an oracle, not a context source."""
    assert paths.DATASET_METADATA in paths.FORBIDDEN_INPUTS
    assert paths.DATASET_METADATA not in [path for _, path in paths.REQUIRED_INPUTS]


def test_source_rejects_duplicate_inputs():
    with pytest.raises(ValidationError):
        EvidenceSource(enricher="x", enricher_version=1,
                       inputs=("data/reference/a.json", "data/reference/a.json"))


def test_source_needs_at_least_one_input():
    with pytest.raises(ValidationError):
        EvidenceSource(enricher="x", enricher_version=1, inputs=())


# --------------------------------------------------------------------------- #
# Items
# --------------------------------------------------------------------------- #

def test_item_needs_at_least_one_assertion():
    with pytest.raises(ValidationError):
        an_item(assertions=())


def test_statement_must_be_one_line():
    with pytest.raises(ValidationError):
        an_item(statement="Two\nlines of statement here.")


def test_evidence_ids_start_at_one():
    with pytest.raises(ValidationError):
        an_item(evidence_id="E0")
    with pytest.raises(ValidationError):
        an_item(evidence_id="1")


def test_item_is_frozen():
    item = an_item()
    with pytest.raises(ValidationError):
        item.statement = "changed"


# --------------------------------------------------------------------------- #
# SafeAlert: the leakage boundary
# --------------------------------------------------------------------------- #

def test_safe_alert_has_no_origin_or_provenance_fields():
    fields = set(SafeAlert.model_fields)
    assert "origin" not in fields
    assert "provenance" not in fields
    assert fields == {"alert_id", "rule", "timestamp", "host", "user", "event"}


def test_safe_alert_refuses_origin_and_provenance():
    for smuggled in ({"origin": "lookalike"}, {"provenance": {"dataset": "SDWIN-1"}}):
        with pytest.raises(ValidationError):
            SafeAlert(**{**a_safe_alert().model_dump(), **smuggled})


def test_safe_alert_needs_a_timezone():
    with pytest.raises(ValidationError):
        SafeAlert(**{**a_safe_alert().model_dump(),
                     "timestamp": datetime(2020, 1, 1, 0, 0, 0)})


def test_safe_alert_needs_a_non_empty_event():
    with pytest.raises(ValidationError):
        SafeAlert(**{**a_safe_alert().model_dump(), "event": {}})


# --------------------------------------------------------------------------- #
# Bundles
# --------------------------------------------------------------------------- #

def test_bundle_accepts_sequential_ids():
    bundle = EvidenceBundle(alert=a_safe_alert(),
                            items=(an_item(1), an_item(2), an_item(3)))
    assert [i.evidence_id for i in bundle.items] == ["E1", "E2", "E3"]
    assert bundle.item("E2").statement.endswith("(item 2).")


def test_bundle_rejects_gaps_and_reordering():
    with pytest.raises(ValidationError):
        EvidenceBundle(alert=a_safe_alert(), items=(an_item(1), an_item(3)))
    with pytest.raises(ValidationError):
        EvidenceBundle(alert=a_safe_alert(), items=(an_item(2), an_item(1)))


def test_bundle_rejects_an_empty_item_list():
    with pytest.raises(ValidationError):
        EvidenceBundle(alert=a_safe_alert(), items=())


def test_bundle_rejects_two_ids_for_the_same_statement():
    same = "The process image is regsvr32.exe, exactly the same statement."
    with pytest.raises(ValidationError) as exc:
        EvidenceBundle(alert=a_safe_alert(),
                       items=(an_item(1, statement=same), an_item(2, statement=same.upper())))
    assert "double-count" in str(exc.value)


def test_bundle_lookup_raises_for_an_unknown_id():
    bundle = EvidenceBundle(alert=a_safe_alert(), items=(an_item(1),))
    with pytest.raises(KeyError):
        bundle.item("E9")


def test_bundle_rejects_a_forbidden_key_hidden_inside_an_event():
    alert = a_safe_alert().model_dump()
    alert["event"] = {"Image": "x.exe", "provenance": {"dataset": "SDWIN-200721232741"}}
    with pytest.raises(ValidationError) as exc:
        EvidenceBundle(alert=SafeAlert(**alert), items=(an_item(1),))
    message = str(exc.value)
    assert "forbidden key" in message
    assert "provenance" in message


def test_bundle_rejects_a_label_smuggled_deep_inside_an_event():
    alert = a_safe_alert().model_dump()
    alert["event"] = {"Image": "x.exe", "Extra": [{"label": "malicious"}]}
    with pytest.raises(ValidationError) as exc:
        EvidenceBundle(alert=SafeAlert(**alert), items=(an_item(1),))
    assert "label" in str(exc.value)


# --------------------------------------------------------------------------- #
# Bundle records
# --------------------------------------------------------------------------- #

def test_record_requires_the_hash_to_look_like_a_sha256():
    bundle = EvidenceBundle(alert=a_safe_alert(), items=(an_item(1),))
    record = BundleRecord(alert_id=bundle.alert.alert_id, bundle_hash=ZERO_HASH, bundle=bundle)
    assert record.bundle_hash == ZERO_HASH
    with pytest.raises(ValidationError):
        BundleRecord(alert_id=bundle.alert.alert_id, bundle_hash="deadbeef", bundle=bundle)


def test_record_alert_id_must_match_its_bundle():
    bundle = EvidenceBundle(alert=a_safe_alert(), items=(an_item(1),))
    with pytest.raises(ValidationError):
        BundleRecord(alert_id="A-999999999999", bundle_hash=ZERO_HASH, bundle=bundle)


# --------------------------------------------------------------------------- #
# Against the real corpus
# --------------------------------------------------------------------------- #

@pytest.mark.parametrize("alert_file", ["real", "lookalike"])
def test_every_corpus_alert_converts_to_a_safe_alert(alert_file):
    path = paths.ALERTS_REAL if alert_file == "real" else paths.ALERTS_LOOKALIKE
    alerts = read_alerts(path)
    assert alerts, f"{paths.relative(path)} is empty"
    for alert in alerts:
        safe = SafeAlert.from_alert(alert)
        assert safe.alert_id == alert.alert_id
        dumped = json.dumps(safe.model_dump(mode="json"))
        assert "origin" not in dumped
        assert "provenance" not in dumped


def test_real_and_lookalike_bundles_are_indistinguishable_by_shape():
    """A look-alike must not be identifiable from the model-facing view.

    Not proof - step 2.13 does the statistical audit - but it catches the
    obvious failure, which is a leftover marker field on one side only.
    """
    real = [SafeAlert.from_alert(a) for a in read_alerts(paths.ALERTS_REAL)]
    twins = [SafeAlert.from_alert(a) for a in read_alerts(paths.ALERTS_LOOKALIKE)]
    assert twins, "no look-alike alerts to compare against"
    real_keys = {k for s in real for k in s.model_dump()}
    twin_keys = {k for s in twins for k in s.model_dump()}
    assert real_keys == twin_keys

    marker = {"template_id", "derived_from", "origin", "lookalike", "twin"}
    for safe in twins:
        assert not marker & {k.casefold() for k in safe.event}


def test_a_real_alert_becomes_a_valid_bundle():
    alert = read_alerts(paths.ALERTS_REAL)[0]
    bundle = EvidenceBundle(alert=SafeAlert.from_alert(alert), items=(an_item(1),))
    assert bundle.alert.alert_id == alert.alert_id
    assert bundle.bundle_version == "1"


def test_every_corpus_alert_becomes_a_valid_bundle():
    """The forbidden-key guard must not fire on legitimate Windows field names."""
    alerts = read_alerts(paths.ALERTS_REAL) + read_alerts(paths.ALERTS_LOOKALIKE)
    for alert in alerts:
        EvidenceBundle(alert=SafeAlert.from_alert(alert), items=(an_item(1),))


def test_no_real_event_field_name_collides_with_the_forbidden_list():
    """If a genuine event field were ever named e.g. `dataset`, the guard would
    reject honest alerts. Checked against the whole corpus so the failure shows
    up here rather than halfway through a bundle build."""
    alerts = read_alerts(paths.ALERTS_REAL) + read_alerts(paths.ALERTS_LOOKALIKE)
    names = {key for alert in alerts for key in alert.event}
    collisions = sorted(n for n in names if n.casefold() in FORBIDDEN_KEYS)
    assert not collisions, f"event field name(s) clash with FORBIDDEN_KEYS: {collisions}"


# --------------------------------------------------------------------------- #
# The specification and the code must agree
# --------------------------------------------------------------------------- #

def test_the_specification_exists_and_documents_every_evidence_kind():
    """A kind added to the enum without a K-rule in the spec is undocumented
    evidence, which is the thing this project is arguing against."""
    assert paths.EVIDENCE_SPEC.is_file(), f"{paths.relative(paths.EVIDENCE_SPEC)} is missing"
    spec = paths.EVIDENCE_SPEC.read_text(encoding="utf-8")
    undocumented = [kind.value for kind in EvidenceKind if f"`{kind.value}`" not in spec]
    assert not undocumented, f"kinds with no entry in the spec: {undocumented}"


def test_the_specification_names_every_forbidden_input_family():
    spec = paths.EVIDENCE_SPEC.read_text(encoding="utf-8")
    for fragment in ("labels", "data/metadata", "provenance", "origin"):
        assert fragment in spec, f"the spec does not mention {fragment!r}"
