"""The tables of docs/scoring-spec.md, Section 6. Each function takes the `Inputs` of one split
and returns a plain dict of counts, so a table can be checked, stored and re-derived (Section 9)
without any formatting in the way. Rendering is separate.

Built so far:
  Table 1  the corpus as scored
  Table 2  completeness: verdicts and failures per configuration (triage spec F1, F2)
  Table 3  the headline: bare, evidence, verified, full
  Table 4  the declared sensitivity variant: verified-lenient, full-lenient (secondary)
  Table 5  the five baselines of corpus/baselines.py
  Table 6  transitions: what each step of the ablation changed, alert by alert
  Table 7  look-alike pairs
  Table 8  slices: real vs look-alike, seen vs held-out template (rule level: appendix)
  Table 9  confidence: covered alerts by confidence value, and the scorer's risk-coverage curve
Table 10, what the verifier did, is label-free and lives in scoring/behaviour.py.
"""

from __future__ import annotations

import json
from collections import Counter

from scoring import measure
from scoring.inputs import Inputs, ScoringError, load_jsonl
from scoring.paths import CONFIGURATIONS, LENIENT, Paths


# ---- Table 1 -------------------------------------------------------------------------------

def exclusions(paths: Paths) -> dict:
    """Protocol section 6. Excluded alerts carry no label, so they belong to no split: this is
    reported for the whole corpus, once, beside every split's table."""
    by_labeller: dict[str, dict[str, int]] = {}
    distinct: set[str] = set()
    for path in paths.exclusion_files():
        labeller = path.stem.removeprefix("exclusions-")
        rows = load_jsonl(path)
        by_labeller[labeller] = dict(sorted(Counter(r["rule"] for r in rows).items()))
        distinct |= {r["alert_id"] for r in rows}
    return {"alerts_excluded": len(distinct), "by_labeller_and_rule": by_labeller}


def labelling_agreement(paths: Paths) -> dict | None:
    """Exactly as data/alerts/agreement.json records it - a null kappa stays null."""
    if not paths.agreement.is_file():
        return None
    return json.loads(paths.agreement.read_text(encoding="utf-8")).get("agreement")


def table1_corpus(inputs: Inputs, paths: Paths) -> dict:
    labels = list(inputs.labels.values())
    alerts = list(inputs.alerts.values())
    lookalikes = [a for a in alerts if a["origin"] == "lookalike"]
    return {
        "table": 1,
        "split": inputs.split,
        "alerts": len(alerts),
        "malicious": sum(1 for r in labels if r["label"] == "malicious"),
        "benign": sum(1 for r in labels if r["label"] == "benign"),
        "real": sum(1 for a in alerts if a["origin"] == "real"),
        "lookalike": len(lookalikes),
        # protocol 8.2: pairs never cross the split, so a twin here has its parent here
        "pairs": sum(1 for a in lookalikes if a["provenance"]["derived_from"] in inputs.ids),
        "lookalikes_from_held_out_templates": sum(
            1 for a in lookalikes if a["provenance"]["template_id"] in inputs.held_out_templates),
        "held_out_templates": list(inputs.held_out_templates),
        "quarantine_size": len(inputs.quarantined),          # a count only (spec Table 1)
        "exclusions_whole_corpus": exclusions(paths),
        "labelling_agreement": labelling_agreement(paths),
    }


# ---- Table 2 -------------------------------------------------------------------------------

def table2_completeness(inputs: Inputs) -> dict:
    """Per configuration: verdicts plus failures must equal the split's alerts (F2), and every
    record must carry exactly one of `failure` and `final_decision` (verifier spec X2).
    If either fails the table is not written: it raises."""
    if inputs.run_dir is None:
        raise ScoringError("Table 2 needs Module 4's decisions: no run directory was given")
    rows = {}
    for config in CONFIGURATIONS:
        records = [d for d in inputs.decisions if d["configuration"] == config]
        per_alert = Counter(d["alert_id"] for d in records)
        doubled = sorted(i for i, n in per_alert.items() if n > 1)
        if doubled:
            raise ScoringError(f"F2: {config} has {len(doubled)} alert(s) with more than one "
                               f"decision record, first {doubled[0]}")
        both_or_neither = [d["alert_id"] for d in records
                           if (d.get("failure") is None) == (d.get("final_decision") is None)]
        if both_or_neither:
            raise ScoringError(f"X2: {config} record for {both_or_neither[0]} carries both or "
                               "neither of failure and final_decision")
        missing = sorted(inputs.ids - set(per_alert))
        if missing:
            raise ScoringError(f"F2: {config} has no decision record for {len(missing)} alert(s) "
                               f"in {inputs.split}, first {missing[0]}")
        verdicts = sum(1 for d in records if d.get("final_decision") is not None)
        kinds = Counter(d["failure"]["kind"] for d in records if d.get("failure") is not None)
        failures = sum(kinds.values())
        if verdicts + failures != len(inputs.ids):
            raise ScoringError(f"F2: {config}: {verdicts} verdicts + {failures} failures != "
                               f"{len(inputs.ids)} alerts")
        rows[config] = {"alerts": len(inputs.ids), "verdicts": verdicts, "failures": failures,
                        "failures_by_kind": dict(sorted(kinds.items()))}
    return {"table": 2, "split": inputs.split, "run_id": inputs.run_dir.name,
            "configurations": rows}


# ---- Tables 3 and 4 --------------------------------------------------------------------------

def _prediction_rows(inputs: Inputs, names: tuple[str, ...]) -> tuple[dict, dict]:
    if inputs.run_dir is None:
        raise ScoringError("Tables 3-4 need Module 4's predictions: no run directory was given")
    rows, hashes = {}, {}
    for name in names:
        path = inputs.run_dir / f"predictions-{name}.jsonl"
        predictions, digest = measure.read_prediction_file(path, name)
        rows[name] = measure.row(inputs, predictions)
        hashes[f"predictions-{name}.jsonl"] = digest
    return rows, hashes


def table3_headline(inputs: Inputs) -> dict:
    rows, hashes = _prediction_rows(inputs, CONFIGURATIONS)
    return {"table": 3, "split": inputs.split, "run_id": inputs.run_dir.name,
            "rows": rows, "prediction_sha256": hashes}


def table4_lenient(inputs: Inputs) -> dict:
    """Secondary (verifier spec T6). Each variant is placed beside the row it varies."""
    rows, hashes = _prediction_rows(inputs, LENIENT)
    return {"table": 4, "split": inputs.split, "run_id": inputs.run_dir.name,
            "secondary": True, "varies": {n: n.removesuffix("-lenient") for n in LENIENT},
            "rows": rows, "prediction_sha256": hashes}


# ---- Table 5 --------------------------------------------------------------------------------

def table5_baselines(inputs: Inputs) -> dict:
    """corpus/baselines.py's own predict(), over this split's alerts in file order - the same
    call, the same order and the same seed as `python -m corpus baselines --split <split>`."""
    from corpus import baselines

    alerts = list(inputs.alerts.values())
    rows = {}
    for name in baselines.BASELINES:
        predictions = {p["alert_id"]: p for p in baselines.predict(name, alerts)}
        rows[name] = measure.row(inputs, predictions)
    return {"table": 5, "split": inputs.split, "rows": rows,
            "bar": "rule-severity"}


# ---- Table 6 --------------------------------------------------------------------------------

# Scoring spec Table 6: the adjacent steps, then evidence -> full as the whole system's effect.
TRANSITIONS = (("bare", "evidence"), ("evidence", "verified"), ("verified", "full"),
               ("evidence", "full"))
OUTCOMES = ("correct", "wrong", "abstained", "missing")


def outcome_class(outcome) -> str:
    """One of OUTCOMES, from corpus/score.py's own Outcome."""
    if outcome.decision == "missing":
        return "missing"
    if outcome.decision == "abstain":
        return "abstained"
    return "correct" if outcome.correct else "wrong"


def _outcomes(inputs: Inputs, name: str) -> list:
    if inputs.run_dir is None:
        raise ScoringError("this table needs Module 4's predictions: no run directory was given")
    predictions, _ = measure.read_prediction_file(inputs.run_dir / f"predictions-{name}.jsonl", name)
    return measure.outcomes_for(inputs, predictions)


def _classes(inputs: Inputs, name: str) -> dict[str, str]:
    return {o.alert_id: outcome_class(o) for o in _outcomes(inputs, name)}


def transition(before: dict[str, str], after: dict[str, str]) -> dict:
    matrix = {b: {a: 0 for a in OUTCOMES} for b in OUTCOMES}
    for alert_id, was in before.items():
        matrix[was][after[alert_id]] += 1
    committed = ("correct", "wrong")
    return {
        "matrix": matrix,                                   # rows: before, columns: after
        "alerts": sum(sum(r.values()) for r in matrix.values()),
        # the two counts the thesis turns on: what the step withdrew, and what it kept
        "withdrawn": {c: matrix[c]["abstained"] for c in committed},
        "kept": {c: matrix[c]["correct"] + matrix[c]["wrong"] for c in committed},
        "committed_then_missing": sum(matrix[c]["missing"] for c in committed),
        "newly_committed": sum(matrix[n][c] for n in ("abstained", "missing") for c in committed),
        "direction_changed": matrix["correct"]["wrong"] + matrix["wrong"]["correct"],
    }


def table6_transitions(inputs: Inputs) -> dict:
    """Counts of alerts, never rates. Every matrix sums to the split's alert count (Section 9.6)."""
    classes = {name: _classes(inputs, name) for name in CONFIGURATIONS}
    steps = {}
    for before, after in TRANSITIONS:
        step = transition(classes[before], classes[after])
        if step["alerts"] != len(inputs.ids):
            raise ScoringError(f"Table 6 {before}->{after}: cells sum to {step['alerts']}, "
                               f"split has {len(inputs.ids)}")
        steps[f"{before}->{after}"] = step
    return {"table": 6, "split": inputs.split, "run_id": inputs.run_dir.name, "steps": steps}


# ---- Table 7 --------------------------------------------------------------------------------

def table7_pairs(inputs: Inputs) -> dict:
    """corpus/score.py's pair_consistency, per configuration. Counts first: with so few pairs
    its rates are quoted only with their numerator and denominator (spec Table 7, M3)."""
    from corpus import score as corpus_score

    alerts = list(inputs.alerts.values())
    rows = {}
    for name in CONFIGURATIONS:
        pairs = corpus_score.pair_consistency(_outcomes(inputs, name), alerts)
        n = pairs.get("pairs_scored", 0)
        rows[name] = {
            "pairs_scored": n,
            "both_correct": measure.ratio(pairs.get("both_correct", 0), n),
            "same_decision_for_both": measure.ratio(pairs.get("same_decision_for_both", 0), n),
            "pairs_with_an_abstention": pairs.get("pairs_with_an_abstention", 0),
        }
    return {"table": 7, "split": inputs.split, "rows": rows}


# ---- Table 8 --------------------------------------------------------------------------------

def slice_members(inputs: Inputs, outcomes: list) -> dict[str, dict[str, list]]:
    held_out = set(inputs.held_out_templates)
    slices: dict[str, dict[str, list]] = {
        "origin": {"real": [], "lookalike": []},
        "template": {"seen": [], "held_out": []},            # look-alikes only
        "rule_level_appendix": {},
    }
    for o in outcomes:
        slices["origin"][o.origin].append(o)
        if o.origin == "lookalike":
            slices["template"]["held_out" if o.template_id in held_out else "seen"].append(o)
        slices["rule_level_appendix"].setdefault(o.level, []).append(o)
    slices["rule_level_appendix"] = dict(sorted(slices["rule_level_appendix"].items()))
    return slices


def table8_slices(inputs: Inputs) -> dict:
    """M1-M4 on each slice; no intervals. An empty slice is still a row (all zeros, rates
    undefined) - a table may show that something is empty, never drop it (spec Section 6)."""
    rows = {}
    for name in CONFIGURATIONS:
        members = slice_members(inputs, _outcomes(inputs, name))
        rows[name] = {dimension: {key: measure.row_from_outcomes(group, intervals=False)
                                  for key, group in groups.items()}
                      for dimension, groups in members.items()}
    return {"table": 8, "split": inputs.split, "held_out_templates": list(inputs.held_out_templates),
            "rows": rows}


# ---- Table 9 --------------------------------------------------------------------------------

TIE_NOTE = ("alerts tied on confidence are ordered by alert_id, so points inside a tied block "
            "reflect id order, not the model")
CONFIDENCE_NOTE = ("confidence is a coarse signal with few distinct values, not a calibrated "
                   "probability (verifier spec P6, scoring spec M8)")


def table9_confidence(inputs: Inputs) -> dict:
    """Covered alerts by each distinct confidence value, and corpus/score.py's risk-coverage
    curve where the scorer marks it available. No calibration metric is computed (M8)."""
    from corpus import score as corpus_score

    rows = {}
    for name in CONFIGURATIONS:
        outcomes = _outcomes(inputs, name)
        levels: dict[str, dict[str, int]] = {}
        for o in outcomes:
            if not o.covered:
                continue
            key = "none" if o.confidence is None else f"{o.confidence:g}"
            level = levels.setdefault(key, {"covered": 0, "correct": 0, "wrong": 0})
            level["covered"] += 1
            level["correct" if o.correct else "wrong"] += 1
        rows[name] = {"by_confidence": dict(sorted(levels.items())),
                      "risk_coverage": corpus_score.risk_coverage(outcomes)}
    return {"table": 9, "split": inputs.split, "rows": rows,
            "notes": [CONFIDENCE_NOTE, TIE_NOTE]}
