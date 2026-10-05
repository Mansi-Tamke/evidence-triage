"""Tests for llm.conformance - the label-free measuring instrument for step 3.11."""

from __future__ import annotations

import json

import pytest

from llm import conformance
from llm import models as m
from llm import paths

H = "a" * 64


def claim(n: int, cites=("E1",), supports=m.Support.CONTEXT, statement=None) -> m.Claim:
    return m.Claim(claim_id=f"C{n}", statement=statement or f"Claim {n}.",
                   cites=tuple(cites), supports=supports)


def verdict(decision=m.Decision.ABSTAIN, claims=None, confidence=0.9, **over) -> m.ModelVerdict:
    base = dict(model_decision=decision, confidence=confidence,
                claims=claims or (claim(1),))
    if decision is m.Decision.ABSTAIN:
        base["abstain_reason"] = m.AbstainReason.INSUFFICIENT_EVIDENCE
    base.update(over)
    return m.ModelVerdict(**base)


def params() -> m.Params:
    return m.Params(temperature=0.0, top_p=1.0, seed=1, num_ctx=8192,
                    max_output_tokens=768, format_constrained=True)


def record(alert_id="A-0123456789ab", configuration=m.Configuration.EVIDENCE, run_index=0,
           *, ok=True, kind=None, response=H, **over) -> m.RunRecord:
    p = params()
    base = dict(
        alert_id=alert_id, configuration=configuration, run_index=run_index,
        view_name=m.CONFIGURATION_VIEW[configuration], view_sha256=H, bundle_hash=H,
        prompt_version="t2", prompt_sha256=H, model_id="qwen3:4b", model_digest="sha256:x",
        params=p, params_sha256=p.sha256, called=True, cache_key=H, response_sha256=response,
        parse_ok=ok, prompt_tokens=1431, response_tokens=600, elapsed_ms=275_000,
    )
    if ok:
        base["verdict"] = over.pop("verdict", verdict())
    else:
        base["failure"] = m.Failure(kind=kind or m.FailureKind.NOT_JSON, detail="x")
    base.update(over)
    return m.RunRecord(**base)


def context(ids=None, thin=()) -> conformance.Context:
    return conformance.Context(
        evidence_ids=ids or {"A-0123456789ab": frozenset(f"E{n}" for n in range(1, 19))},
        thin_alerts=frozenset(thin))


# --------------------------------------------------------------------------- #
# The rule the whole module exists under
# --------------------------------------------------------------------------- #

def test_the_module_reads_no_forbidden_input():
    from llm import check
    source = (paths.PROJECT_ROOT / "llm" / "conformance.py").read_text(encoding="utf-8")
    literals = " ".join(check.code_strings(source))
    for needle in check.forbidden_needles():
        assert needle not in literals, f"llm/conformance.py names {needle} in code"


def test_the_report_says_so_in_its_own_payload():
    """A reader of conformance.json should not have to take the module's word from elsewhere."""
    payload = conformance.report([record()], context())
    assert "no label file is read" in payload["note"]


def report_keys(payload: dict) -> set[str]:
    """Every key at any depth, lower-cased.

    KEYS, not a serialised blob. Two earlier versions of the tests below searched
    json.dumps(...) for a substring and both were wrong for the same reason: "time" is inside
    "timeout", which is a failure kind, and "label" is inside this report's own note explaining
    that no label file is read. A report is allowed to DISCUSS the answer key in prose - saying
    so is how the rule survives - and is not allowed to have a FIELD for it.
    """
    found: set[str] = set()

    def walk(node) -> None:
        if isinstance(node, dict):
            for key, value in node.items():
                found.add(str(key).lower())
                walk(value)
        elif isinstance(node, list):
            for item in node:
                walk(item)

    walk(payload)
    return found


def test_no_field_reports_correctness():
    """No accuracy, precision, recall or ground-truth FIELD may exist. Those are Module 5's."""
    keys = report_keys(conformance.report([record()], context()))
    for banned in ("accuracy", "precision", "recall", "f1", "correct", "correctness",
                   "ground_truth", "label", "labels", "true_positive", "expected", "split"):
        assert banned not in keys, f"the report has a {banned!r} field"


# --------------------------------------------------------------------------- #
# Counts
# --------------------------------------------------------------------------- #

def test_parsed_and_failed_sum_to_records():
    records = [record(), record(run_index=1), record(run_index=2, ok=False)]
    counts = conformance.report(records, context())["counts"]
    assert counts["parsed"] + counts["failed"] == counts["records"] == 3
    assert counts["parse_rate"] == round(2 / 3, 3)


def test_every_declared_failure_kind_appears_even_at_zero():
    """A taxonomy that lists only what happened cannot show that something STOPPED happening,
    which is the one thing an iteration loop needs to see."""
    by_kind = conformance.report([record()], context())["failures"]["by_kind"]
    assert set(by_kind) == {kind.value for kind in m.FailureKind}
    assert all(value == 0 for value in by_kind.values())


def test_a_failure_is_counted_under_its_kind():
    records = [record(ok=False, kind=m.FailureKind.CLAIM_WITHOUT_CITATION)]
    failures = conformance.report(records, context())["failures"]
    assert failures["by_kind"]["claim_without_citation"] == 1
    assert failures["total"] == 1


def test_an_empty_run_does_not_crash():
    payload = conformance.report([], context())
    assert payload["counts"]["records"] == 0
    assert payload["counts"]["parse_rate"] is None


def test_configurations_are_counted_separately():
    records = [record(configuration=m.Configuration.EVIDENCE),
               record(configuration=m.Configuration.FULL),
               record(configuration=m.Configuration.BARE,
                      verdict=verdict(claims=(claim(1, cites=()),)))]
    by_config = conformance.report(records, context())["counts"]["by_configuration"]
    assert set(by_config) == {"evidence", "full", "bare"}
    assert by_config["evidence"]["records"] == 1


# --------------------------------------------------------------------------- #
# Claims and citations
# --------------------------------------------------------------------------- #

def test_claim_and_citation_spreads():
    v = verdict(claims=(claim(1, cites=("E1",)), claim(2, cites=("E2", "E3", "E4"))))
    payload = conformance.report([record(verdict=v)], context())
    assert payload["claims"]["per_verdict"]["median"] == 2
    assert payload["citations"]["per_claim"]["min"] == 1
    assert payload["citations"]["per_claim"]["max"] == 3
    assert payload["citations"]["distinct_ids_per_verdict"]["max"] == 4


def test_the_share_of_the_bundle_cited_is_arithmetic_not_judgement():
    """Not a quality measure - a bundle's items are not all relevant - but a prompt change that
    halves it has changed how the model reads a bundle."""
    v = verdict(claims=(claim(1, cites=("E1", "E2", "E3")),))
    payload = conformance.report([record(verdict=v)], context())
    assert payload["citations"]["share_of_bundle_cited"]["median"] == round(3 / 18, 3)
    assert payload["citations"]["verdicts_measured"] == 1


def test_uncited_claims_in_bare_are_counted_separately_and_not_flagged():
    """Regression test.

    Uncited claims are CORRECT in the bare configuration - that view has no ids (section 7.3).
    The first real report lumped them in with the rest, so nine perfectly correct claims were
    reported under a warning marker, and the share-of-bundle-cited median came out at 0.0
    because bare verdicts were dragging it down. A figure that mixes a case where citing is
    required with one where it is impossible measures neither.
    """
    v = verdict(claims=(claim(1, cites=()), claim(2, cites=())))
    claims = conformance.report(
        [record(configuration=m.Configuration.BARE, verdict=v)], context())["claims"]
    assert claims["uncited_in_bare"]["count"] == 2
    assert claims["uncited_where_required"]["count"] == 0


def test_citation_figures_are_measured_only_where_citing_is_required():
    citing = record(configuration=m.Configuration.EVIDENCE,
                    verdict=verdict(claims=(claim(1, cites=("E1", "E2", "E3")),)))
    bare = record(configuration=m.Configuration.BARE,
                  verdict=verdict(claims=(claim(1, cites=()),)))
    citations = conformance.report([citing, bare], context())["citations"]
    assert citations["verdicts_measured"] == 1
    assert citations["measured_over"] == ["evidence", "full", "verified"]
    assert citations["share_of_bundle_cited"]["median"] == round(3 / 18, 3)
    assert citations["per_claim"]["min"] == 3      # the bare claim's zero is excluded


def test_an_id_cited_in_bare_is_flagged():
    """No ids were shown, so naming one is an invention. The parser rejects it, so a non-zero
    count means the parser and this report disagree."""
    v = verdict(claims=(claim(1, cites=("E1",)),))
    claims = conformance.report(
        [record(configuration=m.Configuration.BARE, verdict=v)], context())["claims"]
    assert claims["cited_in_bare"]["count"] == 1


def test_the_supports_distribution_is_reported():
    v = verdict(claims=(claim(1, supports=m.Support.MALICIOUS),
                        claim(2, supports=m.Support.BENIGN),
                        claim(3, supports=m.Support.CONTEXT)))
    supports = conformance.report([record(verdict=v)], context())["claims"]["supports"]
    assert supports == {"benign": 1, "context": 1, "malicious": 1}


def test_a_cited_id_outside_the_bundle_is_counted():
    """Should be impossible - the parser rejects it - so a non-zero count means the parser and
    this report disagree about the bundle, which is worth surfacing loudly."""
    v = verdict(claims=(claim(1, cites=("E99",)),))
    payload = conformance.report([record(verdict=v)], context())
    assert payload["citations"]["ids_not_in_the_bundle"]["count"] == 1


def test_notes_are_counted_not_quoted():
    """notes is unverified prose. How often it is filled is a fact; its content is not scored."""
    payload = conformance.report(
        [record(verdict=verdict(notes="something")), record(run_index=1)], context())
    assert payload["claims"]["notes_filled"] == 1


# --------------------------------------------------------------------------- #
# Decisions, without judging them
# --------------------------------------------------------------------------- #

def test_the_decision_distribution_is_reported():
    records = [record(verdict=verdict(m.Decision.MALICIOUS)),
               record(run_index=1, verdict=verdict(m.Decision.ABSTAIN))]
    decisions = conformance.report(records, context())["decisions"]
    assert decisions["model_decision"] == {"abstain": 1, "malicious": 1}
    assert decisions["abstain_reason"] == {"insufficient_evidence": 1}


def test_confidence_is_summarised():
    records = [record(verdict=verdict(confidence=0.1)),
               record(run_index=1, verdict=verdict(confidence=0.9))]
    spread = conformance.report(records, context())["decisions"]["confidence"]
    assert (spread["min"], spread["max"]) == (0.1, 0.9)


# --------------------------------------------------------------------------- #
# Determinism: rule D6
# --------------------------------------------------------------------------- #

def test_two_runs_returning_the_same_bytes_agree():
    records = [record(run_index=0, response=H), record(run_index=1, response=H)]
    determinism = conformance.report(records, context())["determinism"]
    assert determinism["repeated_pairs"] == 1
    assert determinism["disagreeing_pairs"] == 0


def test_two_runs_returning_different_bytes_are_reported():
    """At temperature zero this measures the runtime, not the model, and hiding it would delete
    the finding."""
    records = [record(run_index=0, response=H), record(run_index=1, response="b" * 64)]
    determinism = conformance.report(records, context())["determinism"]
    assert determinism["disagreeing_pairs"] == 1
    assert determinism["examples"] == ["A-0123456789ab/evidence"]


def test_a_single_run_has_nothing_to_compare():
    assert conformance.report([record()], context())["determinism"]["repeated_pairs"] == 0


# --------------------------------------------------------------------------- #
# The thin bundles
# --------------------------------------------------------------------------- #

def test_thin_bundle_decisions_are_tallied():
    """Those five alerts were identified by enrich health from evidence coverage, before any
    model existed. Reading that is not reading the answer key."""
    thin = conformance.report(
        [record(verdict=verdict(m.Decision.ABSTAIN))],
        context(thin=("A-0123456789ab",)))["thin_bundles"]
    assert thin["in_this_run"] == ["A-0123456789ab"]
    assert thin["decisions"] == {"abstain": 1}


def test_a_thin_bundle_that_failed_to_parse_is_named_separately():
    thin = conformance.report(
        [record(ok=False, kind=m.FailureKind.CLAIM_WITHOUT_CITATION)],
        context(thin=("A-0123456789ab",)))["thin_bundles"]
    assert thin["failed_to_parse"] == ["A-0123456789ab"]
    assert thin["decisions"] == {}


def test_the_thin_report_does_not_claim_an_abstention_is_correct():
    thin = conformance.report([record()], context(thin=("A-0123456789ab",)))["thin_bundles"]
    assert "Module 5" in thin["note"]


# --------------------------------------------------------------------------- #
# Context, and the real run
# --------------------------------------------------------------------------- #

def test_context_loads_the_bundles_and_the_thin_list():
    if not paths.BUNDLES.is_file():
        pytest.skip("evidence not built")
    loaded = conformance.Context.load()
    assert len(loaded.evidence_ids) == 158
    assert len(loaded.thin_alerts) == 5          # enrich health, fixed before any model existed


def test_the_report_carries_no_timestamp_field():
    """By key, not by substring: "timeout" is a failure kind and contains "time"."""
    keys = report_keys(conformance.report([record()], context()))
    for banned in ("time", "timestamp", "date", "created", "created_at", "generated_at",
                   "started", "finished", "when"):
        assert banned not in keys, f"the report has a {banned!r} field"
    assert "timeout" in keys          # the failure kind, which is exactly why substrings fail


def test_the_real_runs_report_cleanly():
    directories = conformance.run_directories()
    if not directories:
        pytest.skip("no runs yet")
    from llm.run import read_records
    loaded = conformance.Context.load()
    for directory in directories:
        source = directory / "records.jsonl"
        if not source.is_file():
            continue
        payload = conformance.report(list(read_records(source).values()), loaded)
        counts = payload["counts"]
        assert counts["parsed"] + counts["failed"] == counts["records"]
        assert payload["citations"]["ids_not_in_the_bundle"]["count"] == 0


def test_the_printed_summary_survives_a_run_with_cache_hits():
    """A NameError in the cache line reached the full-corpus run because every earlier run had
    served_from_cache == 0, so the branch never executed. The summary is printed code like any
    other and needs a test that takes that branch. Driven from a real report rather than a
    hand-built payload, so it exercises the shape the code actually receives."""
    reports = sorted(paths.RUNS.glob("*/conformance.json"))
    with_hits = []
    for path in reports:
        payload = json.loads(path.read_text(encoding="utf-8"))
        if payload.get("cost", {}).get("served_from_cache"):
            with_hits.append(payload)
    if not with_hits:
        pytest.skip("no run has served anything from the cache yet")
    for payload in with_hits:
        lines: list[str] = []
        conformance.summarise(payload, echo=lines.append)
        printed = "\n".join(lines)
        assert "served from the response cache" in printed
        assert "model call(s)" in printed
