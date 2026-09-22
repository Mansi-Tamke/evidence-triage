"""Tests for the pinned reference store (step 2.7a).

Some tests need the reference data to have been built. They skip with an
explanatory message rather than failing, so a fresh clone can still run the suite;
the build itself is checked by test_the_builder_is_reproducible, which is the
slow one (it re-extracts 2,076 rule bodies from the pinned archive).
"""

from __future__ import annotations

import json

import pytest

from enrich import canon, paths, refs
from enrich.models import ALERT_INPUT, EvidenceSource

CORPUS_RULES_EXPECTED = 73  # distinct rules the 158 alerts were produced by


def built() -> bool:
    return paths.MANIFEST_ENRICH.is_file() and (paths.REFERENCE / "rules.json").is_file()


needs_build = pytest.mark.skipif(
    not built(), reason="reference data not built yet - run: python -m enrich refs")

needs_attack = pytest.mark.skipif(
    not (paths.REFERENCE / "attack.json").is_file(),
    reason="ATT&CK reference not built yet - run: python -m enrich refs")


def attack_asset():
    """The pinned STIX bundle, if it is on disk. It is git-ignored, so a fresh
    clone will not have it until the build downloads it."""
    if not paths.MANIFEST_ATTACK.is_file():
        return None
    pin = json.loads(paths.MANIFEST_ATTACK.read_text(encoding="utf-8"))
    asset = paths.ATTACK_DIR / pin["asset"]
    return asset if asset.is_file() else None


def corpus_tags() -> set[str]:
    tags = set()
    for path in (paths.ALERTS_REAL, paths.ALERTS_LOOKALIKE):
        for line in path.read_text(encoding="utf-8").splitlines():
            if line.strip():
                tags.update(json.loads(line)["rule"]["tags"])
    return tags


def corpus_rule_ids() -> set[str]:
    ids = set()
    for path in (paths.ALERTS_REAL, paths.ALERTS_LOOKALIKE):
        for line in path.read_text(encoding="utf-8").splitlines():
            if line.strip():
                ids.add(json.loads(line)["rule"]["rule_id"])
    return ids


# --------------------------------------------------------------------------- #
# Pure helpers
# --------------------------------------------------------------------------- #

@pytest.mark.parametrize("raw,expected", [
    ("one  two", "one two"),
    ("line one\nline two", "line one line two"),
    ("  padded \t and\r\n split ", "padded and split"),
    ("", ""),
])
def test_fold_collapses_whitespace(raw, expected):
    assert refs.fold(raw) == expected


def test_every_builder_declares_a_version_and_a_description():
    assert refs.BUILDERS, "no builders registered"
    for name, spec in refs.BUILDERS.items():
        assert spec.name == name
        assert spec.version >= 1
        assert spec.describes.strip()


def test_an_unknown_namespace_is_refused():
    assert refs.build(only=["not_a_namespace"]) == 2


# --------------------------------------------------------------------------- #
# The store, against a synthetic manifest
# --------------------------------------------------------------------------- #

def a_store(tmp_path, monkeypatch, entries):
    document = {"namespace": "demo", "builder_version": 1, "built_from": [], "entries": entries}
    payload = canon.canonical_bytes(document)
    path = tmp_path / "demo.json"
    path.write_bytes(payload)
    monkeypatch.setattr(paths, "PROJECT_ROOT", tmp_path)
    manifest = {"manifest_version": "1", "namespaces": {"demo": {
        "path": "demo.json",
        "sha256": __import__("hashlib").sha256(payload).hexdigest(),
        "bytes": len(payload), "entries": len(entries), "builder_version": 1,
        "built_from": [], "describes": "a test namespace"}}}
    return refs.Store(manifest), path


def test_store_resolves_a_nested_path(tmp_path, monkeypatch):
    store, _ = a_store(tmp_path, monkeypatch, {"T1218_010": {"name": "Regsvr32"}})
    assert store.namespaces() == ("demo",)
    assert store.input_path("demo") == "demo.json"
    assert store.lookup("demo", ("T1218_010", "name")).value == "Regsvr32"
    assert store.entry_count("demo") == 1


@pytest.mark.parametrize("path", [("nope", "name"), ("T1218_010", "nope"), ()])
def test_store_misses_are_not_found(tmp_path, monkeypatch, path):
    store, _ = a_store(tmp_path, monkeypatch, {"T1218_010": {"name": "Regsvr32"}})
    assert store.lookup("demo", path).found is False


def test_store_refuses_a_file_that_no_longer_matches_the_manifest(tmp_path, monkeypatch):
    store, path = a_store(tmp_path, monkeypatch, {"T1218_010": {"name": "Regsvr32"}})
    path.write_bytes(path.read_bytes() + b" ")
    with pytest.raises(ValueError, match="does not match the manifest"):
        store.lookup("demo", ("T1218_010", "name"))


def test_store_reports_a_missing_file_clearly(tmp_path, monkeypatch):
    store, path = a_store(tmp_path, monkeypatch, {"x": {"y": 1}})
    path.unlink()
    with pytest.raises(FileNotFoundError, match="run python -m enrich refs"):
        store.lookup("demo", ("x", "y"))


def test_an_empty_store_serves_nothing():
    store = refs.Store({"manifest_version": "1", "namespaces": {}})
    assert store.namespaces() == ()
    assert store.lookup("rules", ("x",)).found is False
    with pytest.raises(KeyError):
        store.input_path("rules")


# --------------------------------------------------------------------------- #
# The built rule namespace
# --------------------------------------------------------------------------- #

@needs_build
def test_the_manifest_records_what_the_namespace_was_built_from():
    manifest = refs.read_manifest()
    entry = manifest["namespaces"]["rules"]
    sources = {source["path"] for source in entry["built_from"]}
    assert sources == {"data/raw/sigma/sigma_all_rules.zip", "data/rules-selected.json"}
    assert len(entry["sha256"]) == 64
    assert entry["entries"] == 2076


@needs_build
def test_verify_passes_on_the_built_data():
    assert refs.verify() == 0


@needs_build
def test_every_rule_the_corpus_uses_resolves():
    store = refs.Store()
    ids = corpus_rule_ids()
    assert len(ids) == CORPUS_RULES_EXPECTED
    missing = [rule_id for rule_id in ids
               if not store.lookup("rules", (rule_id, "description")).found]
    assert not missing, f"rules used by alerts but absent from the reference: {missing}"


@needs_build
def test_rule_entries_carry_the_fields_the_spec_promises():
    """K1 needs title and description; K2 needs level, status and falsepositives."""
    store = refs.Store()
    for rule_id in sorted(corpus_rule_ids()):
        for field in ("title", "description", "level", "status", "falsepositives",
                      "references", "tags", "logsource_category"):
            assert store.lookup("rules", (rule_id, field)).found, f"{rule_id} has no {field}"
        assert store.lookup("rules", (rule_id, "description")).value.strip()
        assert "\n" not in store.lookup("rules", (rule_id, "description")).value


@needs_build
def test_how_much_false_positive_guidance_actually_exists():
    """K2 is the evidence a rules-only baseline cannot use, so how much of it exists
    is a headline number - and the naive count is almost twice as flattering as the
    truth. SigmaHQ writes "Unknown" when the author did not characterise the false
    positives, and 30 of these 73 rules record only that. The breakdown is pinned
    here so the figure quoted in the datasheet cannot drift from the data."""
    from enrich.enrichers.rule import is_placeholder

    store = refs.Store()
    ids = sorted(corpus_rule_ids())
    specific, placeholder_only, none = [], [], []
    for rule_id in ids:
        notes = [str(n).strip() for n in
                 (store.lookup("rules", (rule_id, "falsepositives")).value or []) if str(n).strip()]
        if not notes:
            none.append(rule_id)
        elif any(not is_placeholder(n) for n in notes):
            specific.append(rule_id)
        else:
            placeholder_only.append(rule_id)
    assert len(specific) + len(placeholder_only) + len(none) == len(ids)
    assert len(specific) >= 30, f"only {len(specific)}/{len(ids)} name a real condition"
    assert placeholder_only, "no placeholder-only rules: has the convention changed?"


@needs_build
def test_the_store_path_is_an_acceptable_evidence_input():
    store = refs.Store()
    source = EvidenceSource(enricher="rule_intent", enricher_version=1,
                            inputs=(ALERT_INPUT, store.input_path("rules")))
    assert source.inputs[1] == "data/reference/rules.json"


@needs_build
def test_the_reference_file_is_written_with_lf_endings_only():
    """A CR byte from a text-mode write on Windows would change the hash and look
    like tampering."""
    payload = (paths.REFERENCE / "rules.json").read_bytes()
    assert b"\r" not in payload
    assert payload.isascii()


@needs_build
def test_no_rule_body_detection_logic_is_exposed():
    """Evidence says what a rule is for, not how it matches. Leaking the detection
    block would let a model reverse the rule instead of reasoning about the alert."""
    store = refs.Store()
    entry_fields = set()
    for rule_id in sorted(corpus_rule_ids())[:10]:
        for field in ("detection", "condition", "selection", "filter"):
            assert not store.lookup("rules", (rule_id, field)).found
        entry_fields |= set(store.lookup("rules", (rule_id,)).value)
    assert "detection" not in entry_fields


@needs_build
def test_the_builder_is_reproducible():
    """Slow: re-extracts every rule body. The claim is that the file on disk is
    exactly what the builder produces, so a rebuild never changes a bundle."""
    document = refs.build_rules()
    rebuilt = canon.canonical_bytes(document)
    on_disk = (paths.REFERENCE / "rules.json").read_bytes()
    assert rebuilt == on_disk, "rebuilding the rule namespace produced different bytes"


# --------------------------------------------------------------------------- #
# The built ATT&CK namespace (step 2.7b)
# --------------------------------------------------------------------------- #

@pytest.mark.parametrize("external_id,expected", [
    ("T1218.010", "T1218_010"),
    ("t1003.003", "T1003_003"),
    ("T1059", "T1059"),
    (" S0190 ", "S0190"),
])
def test_attack_key_replaces_the_dot(external_id, expected):
    assert refs.attack_key(external_id) == expected


@needs_attack
def test_the_attack_namespace_has_three_tables():
    store = refs.Store()
    assert "attack" in store.namespaces()
    for table in ("techniques", "tactics", "software"):
        assert store.lookup("attack", (table,)).found, f"no {table} table"


@needs_attack
def test_a_subtechnique_carries_its_parents_name():
    """STIX names a sub-technique only by its own last part ("Regsvr32"), which
    loses what it is a variant of."""
    store = refs.Store()
    assert store.lookup("attack", ("techniques", "T1218_010", "name")).value == "Regsvr32"
    assert store.lookup("attack", ("techniques", "T1218_010", "full_name")).value == (
        "System Binary Proxy Execution: Regsvr32")
    assert store.lookup("attack", ("techniques", "T1218_010", "parent")).value == "T1218"
    assert store.lookup("attack", ("techniques", "T1218_010", "is_subtechnique")).value is True


@needs_attack
def test_the_pinned_release_carries_the_v19_tactic_split():
    """Why 19.2 is pinned: SigmaHQ r2026-07-01 tags rules attack.stealth and
    attack.defense-impairment, which only exist from ATT&CK v19. An older release
    would leave those tags unresolvable."""
    store = refs.Store()
    assert store.lookup("attack", ("tactics", "stealth", "name")).value == "Stealth"
    assert store.lookup("attack", ("tactics", "defense-impairment", "name")).value == (
        "Defense Impairment")
    assert store.lookup("attack", ("tactics", "stealth", "id")).value == "TA0005"


@needs_attack
def test_every_attack_tag_in_the_corpus_resolves():
    import re

    store = refs.Store()
    tags = corpus_tags()
    unresolved = []
    for tag in sorted(tags):
        body = tag.split(".", 1)[1] if "." in tag else tag
        if re.fullmatch(r"t\d{4}(\.\d{3})?", body):
            table, key = "techniques", refs.attack_key(body)
        elif re.fullmatch(r"s\d{4}", body):
            table, key = "software", refs.attack_key(body)
        elif tag.startswith("attack.") and re.fullmatch(r"[a-z-]+", body):
            table, key = "tactics", body
        else:
            continue  # car.* and cve.* tags are not ATT&CK identifiers
        if not store.lookup("attack", (table, key, "name")).found:
            unresolved.append(tag)
    assert not unresolved, f"tags with no ATT&CK entry: {unresolved}"


@needs_attack
def test_technique_descriptions_are_not_extracted():
    """They run to paragraphs. The description that explains THIS alert is the
    rule's own (K1), and a 1,700-entry file of prose would bloat every lookup."""
    store = refs.Store()
    entry = store.lookup("attack", ("techniques", "T1218_010")).value
    assert "description" not in entry
    assert set(entry) == {"id", "name", "full_name", "parent", "tactics", "tactic_names",
                          "is_subtechnique", "deprecated", "revoked", "url"}


@needs_attack
def test_no_stix_plumbing_survives_into_the_extract():
    payload = (paths.REFERENCE / "attack.json").read_bytes().decode("ascii")
    for stix_only in ('"relationship"', '"spec_version"', '"created_by_ref"', '"x-mitre-analytic"'):
        assert stix_only not in payload, f"{stix_only} leaked into the extract"


@needs_attack
def test_the_manifest_records_the_release_and_its_sources():
    entry = refs.read_manifest()["namespaces"]["attack"]
    sources = {source["path"] for source in entry["built_from"]}
    assert "data/attack.toml" in sources
    assert any(source.startswith("data/raw/attack/") for source in sources)
    assert entry["entries"] > 1000


@pytest.mark.skipif(attack_asset() is None,
                    reason="the pinned STIX bundle is not on disk (it is git-ignored)")
def test_the_pinned_asset_still_matches_its_checksum():
    pin = json.loads(paths.MANIFEST_ATTACK.read_text(encoding="utf-8"))
    asset = attack_asset()
    assert asset.stat().st_size == pin["bytes"]
    assert refs._sha256_file(asset) == pin["sha256"]


@pytest.mark.skipif(attack_asset() is None,
                    reason="the pinned STIX bundle is not on disk (it is git-ignored)")
def test_the_attack_builder_is_reproducible():
    document = refs.build_attack()
    assert canon.canonical_bytes(document) == (paths.REFERENCE / "attack.json").read_bytes()


# --------------------------------------------------------------------------- #
# Line endings in checksummed inputs
# --------------------------------------------------------------------------- #

@needs_build
def test_no_checksummed_text_input_contains_a_carriage_return():
    """A CR byte in a file whose SHA-256 goes into `built_from` makes the built
    namespace's own hash platform-dependent: the same inputs then produce the same
    extract but a different recorded hash on Windows and on Linux. Line endings for
    these files are pinned in .gitattributes; this test is the thing that notices
    when one slips through anyway."""
    offenders = []
    for name, entry in refs.read_manifest()["namespaces"].items():
        for source in entry.get("built_from", []):
            path = paths.PROJECT_ROOT / source["path"]
            if path.suffix not in (".toml", ".json") or not path.is_file():
                continue
            if b"\r" in path.read_bytes():
                offenders.append(f"{name} <- {source['path']}")
    assert not offenders, (
        "carriage returns in checksummed input(s): " + ", ".join(offenders)
        + " - convert to LF and pin them in .gitattributes")


@needs_build
def test_the_reference_files_hold_no_line_endings_at_all():
    """Canonical form is one line with no trailing newline, so there is nothing for
    a checkout to convert. That is what makes these hashes portable."""
    for name in refs.read_manifest()["namespaces"]:
        payload = (paths.REFERENCE / f"{name}.json").read_bytes()
        assert b"\r" not in payload and b"\n" not in payload, f"{name}.json has line endings"


# --------------------------------------------------------------------------- #
# The built baseline namespace (step 2.7c)
# --------------------------------------------------------------------------- #

needs_baseline = pytest.mark.skipif(
    not (paths.REFERENCE / "baseline.json").is_file(),
    reason="baseline index not built yet - run: python -m enrich refs")


def test_the_baseline_builder_is_registered():
    from enrich import baseline

    spec = refs.BUILDERS["baseline"]
    assert spec.version == baseline.BUILDER_VERSION
    assert spec.describes.strip()


@needs_baseline
def test_the_baseline_namespace_has_per_alert_and_basis():
    store = refs.Store()
    assert "baseline" in store.namespaces()
    assert store.lookup("baseline", ("per_alert",)).found
    for table in ("totals", "images", "pairs", "accounts", "hosts"):
        assert store.lookup("baseline", ("basis", table)).found, f"no basis.{table}"


@needs_baseline
def test_every_alert_has_a_baseline_entry():
    store = refs.Store()
    per_alert = store.lookup("baseline", ("per_alert",)).value
    assert len(per_alert) == len(corpus_alert_ids())
    assert set(per_alert) == corpus_alert_ids()


def corpus_alert_ids() -> set[str]:
    ids = set()
    for path in (paths.ALERTS_REAL, paths.ALERTS_LOOKALIKE):
        for line in path.read_text(encoding="utf-8").splitlines():
            if line.strip():
                ids.add(json.loads(line)["alert_id"])
    return ids


@needs_baseline
def test_no_recording_identifier_is_reachable_through_per_alert():
    """basis.totals.recordings names every recording, and it has to: someone must be
    able to check the arithmetic. per_alert must name none of them, because a
    recording id is provenance."""
    store = refs.Store()
    recordings = set(store.lookup("baseline", ("basis", "totals", "recordings")).value)
    text = json.dumps(store.lookup("baseline", ("per_alert",)).value)
    leaked = [r for r in recordings if r in text]
    assert not leaked, f"recording id(s) reachable from per_alert: {leaked}"


@needs_baseline
def test_the_document_records_the_prevalence_policy_it_was_built_under():
    document = json.loads((paths.REFERENCE / "baseline.json").read_text(encoding="ascii"))
    assert "rarity is never reported" in document["prevalence_policy"]
    assert document["widespread_min_recordings"] >= 2


@needs_baseline
def test_no_per_alert_entry_offers_a_rarity_claim():
    """The fields are the contract: nothing named rare, absent, unusual or bucket may
    exist, or an enricher could build the claim the spec forbids."""
    store = refs.Store()
    forbidden = ("rare", "absent", "unusual", "bucket", "unseen", "new")
    for alert_id, entry in store.lookup("baseline", ("per_alert",)).value.items():
        offending = [key for key in entry if any(word in key.lower() for word in forbidden)]
        assert not offending, f"{alert_id} exposes {offending}"


@needs_baseline
def test_the_specification_documents_the_widespread_only_rule():
    spec = paths.EVIDENCE_SPEC.read_text(encoding="utf-8")
    assert "widespread" in spec
    assert "never" in spec and "rare" in spec
