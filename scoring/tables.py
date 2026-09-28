"""The tables of docs/scoring-spec.md, Section 6. Each function takes the `Inputs` of one split
and returns a plain dict of counts, so a table can be checked, stored and re-derived (Section 9)
without any formatting in the way. Rendering is separate.

Built so far:
  Table 1  the corpus as scored
  Table 2  completeness: verdicts and failures per configuration (triage spec F1, F2)
"""

from __future__ import annotations

import json
from collections import Counter

from scoring.inputs import Inputs, ScoringError, load_jsonl
from scoring.paths import CONFIGURATIONS, Paths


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
