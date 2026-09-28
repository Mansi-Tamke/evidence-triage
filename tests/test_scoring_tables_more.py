"""Tests for Tables 7-10 of the scoring spec.

Tables 7-9 against hand counts on the fixture's test split (tests/scoring_fixtures.py):
    r3 malicious   t0 benign (twin of r3)   r4 benign   t1 malicious (twin of r4, held out)
    r5 malicious   r6 malicious
Table 10 against the verifier datasheet's own published quarantine counts, reproduced from
separate code, and against small hand-built decision records.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest
from scoring_fixtures import RUN_ID, World, write_jsonl

from scoring.behaviour import lenient_supported, table10_verifier
from scoring.inputs import Inputs, ScoringError, load
from scoring.paths import CONFIGURATIONS, PROJECT_ROOT, Paths
from scoring.tables import table7_pairs, table8_slices, table9_confidence

# TP r3, FP t0, TN r4, abstain t1, missing r5, FN r6
MIXED = {"r3": "malicious", "t0": "malicious", "r4": "benign", "t1": "abstain", "r6": "benign"}


@pytest.fixture
def world(tmp_path) -> World:
    w = World(tmp_path)
    w.write_decisions()
    for name in CONFIGURATIONS:
        w.write_predictions(name, MIXED)
    return w


def loaded(world):
    return load(world.paths, "test", world.paths.decisions / RUN_ID)


# ---- Table 7 --------------------------------------------------------------------------------

def test_table7_pairs_by_hand(world):
    row = table7_pairs(loaded(world))["rows"]["full"]
    assert row["pairs_scored"] == 2
    assert row["both_correct"] == {"value": 0.0, "numerator": 0, "denominator": 2}
    assert row["same_decision_for_both"] == {"value": 0.5, "numerator": 1, "denominator": 2}
    assert row["pairs_with_an_abstention"] == 1


def test_table7_with_no_pairs_is_still_a_row(world):
    row = table7_pairs(load(world.paths, "dev", world.paths.decisions / RUN_ID))["rows"]["full"]
    assert row["pairs_scored"] == 0
    assert row["both_correct"]["value"] is None                          # M4


# ---- Table 8 --------------------------------------------------------------------------------

def test_table8_origin_slices_by_hand(world):
    rows = table8_slices(loaded(world))["rows"]["full"]
    real, lookalike = rows["origin"]["real"], rows["origin"]["lookalike"]
    assert (real["alerts"], real["covered"], real["missing_predictions"]) == (4, 3, 1)
    assert real["confusion_on_covered"] == {"tp": 1, "fp": 0, "tn": 1, "fn": 1}
    assert (lookalike["alerts"], lookalike["covered"], lookalike["abstained"]) == (2, 1, 1)
    assert lookalike["rates"]["precision"] == {"value": 0.0, "numerator": 0, "denominator": 1}


def test_table8_template_slices_by_hand(world):
    rows = table8_slices(loaded(world))["rows"]["full"]["template"]
    assert rows["seen"]["alerts"] == 1 and rows["held_out"]["alerts"] == 1
    assert rows["held_out"]["abstained"] == 1


def test_table8_rule_level_is_in_the_appendix_only(world):
    rows = table8_slices(loaded(world))["rows"]["full"]
    assert set(rows) == {"origin", "template", "rule_level_appendix"}
    assert rows["rule_level_appendix"]["high"]["alerts"] == 6


def test_table8_has_no_intervals(world):
    assert "ci95" not in table8_slices(loaded(world))["rows"]["full"]["origin"]["real"]


def test_table8_an_empty_slice_is_kept(world):
    rows = table8_slices(load(world.paths, "dev", world.paths.decisions / RUN_ID))["rows"]["full"]
    assert rows["origin"]["lookalike"]["alerts"] == 0
    assert rows["origin"]["lookalike"]["rates"]["coverage"]["value"] is None


# ---- Table 9 --------------------------------------------------------------------------------

def test_table9_counts_by_confidence(world):
    table = table9_confidence(loaded(world))
    assert table["rows"]["full"]["by_confidence"] == {"0.7": {"covered": 4, "correct": 2, "wrong": 2}}
    assert any("not a calibrated probability" in n for n in table["notes"])
    assert any("alert_id" in n for n in table["notes"])


def test_table9_separates_confidence_levels(world):
    world.write_predictions("full", {"r3": "malicious"}, confidence=0.75)
    rows = [json.loads(l) for l in (world.paths.decisions / RUN_ID / "predictions-full.jsonl").read_text().splitlines()]
    rows.append({"alert_id": world.id["r6"], "decision": "benign", "confidence": 0.6, "config": "full"})
    write_jsonl(world.paths.decisions / RUN_ID / "predictions-full.jsonl", rows)
    levels = table9_confidence(loaded(world))["rows"]["full"]["by_confidence"]
    assert levels == {"0.6": {"covered": 1, "correct": 0, "wrong": 1},
                      "0.75": {"covered": 1, "correct": 1, "wrong": 0}}


def test_table9_reports_the_curve_as_unavailable_when_the_scorer_says_so(world):
    world.write_predictions("full", {"r3": "malicious"})           # 1 covered of 6
    curve = table9_confidence(loaded(world))["rows"]["full"]["risk_coverage"]
    assert curve["available"] is False


# ---- Table 10 -------------------------------------------------------------------------------

QUARANTINE_DECISIONS = PROJECT_ROOT / "data" / "verifier" / "dev-decisions.jsonl"


@pytest.mark.skipif(not QUARANTINE_DECISIONS.is_file(), reason="Module 4 dev decisions not present")
def test_table10_reproduces_the_verifier_datasheet():
    """Separate code, same records, the numbers docs/verifier-datasheet.md section 2 publishes.
    This checks the counting; it is not a reported result (scoring spec C7)."""
    rows = [json.loads(l) for l in QUARANTINE_DECISIONS.read_text(encoding="utf-8").splitlines() if l.strip()]
    ids = {r["alert_id"] for r in rows}
    t = table10_verifier(Inputs(split="check", alerts={i: {} for i in ids}, labels={},
                                quarantined=frozenset(), held_out_templates=(),
                                run_dir=Path("x"), decisions=rows))
    assert (t["verdicts_checked"], t["claims"], t["supported"], t["rejected"]) == (18, 99, 39, 60)
    assert t["rejected_by_rule_any"] == {"V1": 0, "V2": 7, "V3": 58, "V4": 5}
    assert t["rejected_by_rule_primary"] == {"V1": 0, "V2": 7, "V3": 52, "V4": 1}
    assert t["claims_without_anchor"] == 50 and t["supported_lenient"] == 88
    assert t["by_direction"]["benign"]["claims"] == 13 and t["by_direction"]["benign"]["supported"] == 1
    assert t["by_direction"]["malicious"]["claims"] == 7 and t["by_direction"]["malicious"]["supported"] == 1
    assert (t["by_direction"]["context"]["claims"], t["by_direction"]["context"]["supported"]) == (79, 37)
    assert t["v3_terms_by_family"] == {"adversary": 2, "anomalous": 4, "benign": 3, "common": 18,
                                       "legitimate": 23, "malicious": 25, "normal": 11, "rare": 1,
                                       "suspicious": 2}
    assert t["v3_exemptions_applied"] == {"cited": 12, "disjunction": 18}
    assert t["reason_agrees"] == {"false": 2, "true": 16}


def claim(status, supports="context", reasons=(), anchored=True, terms=()):
    return {"claim_id": "C1", "status": status, "supports": supports, "reasons": list(reasons),
            "primary_reason": reasons[0] if reasons else None, "anchored": anchored,
            "judgement_terms": [{"family": f, "exempt": e, "form": f} for f, e in terms]}


def record(alert_id, configuration, claims, final="abstain", policy="decision_unsupported"):
    return {"alert_id": alert_id, "configuration": configuration, "verifier_applied": True,
            "final_decision": final, "failure": None, "claims": claims, "policy_reason": policy,
            "shape_all": "descriptive", "shape_supported": "descriptive", "reason_agrees": "true"}


def inputs_with(records, ids=("A-1", "A-2")):
    return Inputs(split="test", alerts={i: {} for i in ids}, labels={}, quarantined=frozenset(),
                  held_out_templates=(), run_dir=Path("run"), decisions=records)


def test_table10_by_hand():
    claims_a = [claim("supported", "malicious"),
                claim("rejected", "benign", ("V3",), terms=[("normal", ""), ("benign", "disjunction")])]
    claims_b = [claim("rejected", "context", ("V2", "V3"), anchored=False)]
    records = [record("A-1", "verified", claims_a, "malicious", "kept"),
               record("A-1", "full", claims_a, "abstain", "tainted_support"),
               record("A-2", "verified", claims_b), record("A-2", "full", claims_b)]
    t = table10_verifier(inputs_with(records))
    assert (t["claims"], t["supported"], t["rejected"], t["supported_lenient"]) == (3, 1, 2, 2)
    assert t["rejected_by_rule_any"] == {"V1": 0, "V2": 1, "V3": 2, "V4": 0}
    assert t["rejected_by_rule_primary"] == {"V1": 0, "V2": 1, "V3": 1, "V4": 0}
    assert t["claims_without_anchor"] == 1
    assert t["v3_terms_by_family"] == {"normal": 1}          # the exempt "benign" does not count
    assert t["v3_exemptions_applied"] == {"disjunction": 1}
    assert t["policy_reason"]["full"] == {"decision_unsupported": 1, "tainted_support": 1}


def test_table10_skips_failed_records():
    records = [record("A-1", "verified", [claim("supported")]), record("A-1", "full", [claim("supported")]),
               {"alert_id": "A-2", "configuration": "verified", "verifier_applied": True,
                "failure": {"kind": "not_json"}, "final_decision": None, "claims": []},
               {"alert_id": "A-2", "configuration": "full", "verifier_applied": True,
                "failure": {"kind": "not_json"}, "final_decision": None, "claims": []}]
    assert table10_verifier(inputs_with(records))["verdicts_checked"] == 1


def test_table10_refuses_when_verified_and_full_disagree():
    records = [record("A-1", "verified", [claim("supported")]),
               record("A-1", "full", [claim("rejected", reasons=("V3",))])]
    with pytest.raises(ScoringError, match="P8"):
        table10_verifier(inputs_with(records, ids=("A-1",)))


def test_lenient_ignores_only_v3():
    assert lenient_supported(claim("rejected", reasons=("V3",)))
    assert not lenient_supported(claim("rejected", reasons=("V3", "V4")))
    assert lenient_supported(claim("supported"))


def test_table10_on_the_fixture_counts_only_the_split(world):
    # the fixture's records carry no claims; the point is that 6 test verdicts, not 10, are read
    t = table10_verifier(loaded(world))
    assert t["verdicts_checked"] == 6 and t["claims"] == 0


# ---- rule D2 --------------------------------------------------------------------------------

def test_nothing_here_opens_the_real_label_file(world):
    real_labels = str(Paths(PROJECT_ROOT).labels.resolve())
    opened = []
    sys.addaudithook(lambda event, args: opened.append(args[0])
                     if event == "open" and args and str(args[0]) == real_labels else None)
    inputs = loaded(world)
    table7_pairs(inputs), table8_slices(inputs), table9_confidence(inputs), table10_verifier(inputs)
    assert opened == []
