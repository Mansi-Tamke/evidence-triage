"""Table 10 of docs/scoring-spec.md: what the verifier did, on one split. Label-free.

Read from Module 4's decisions.jsonl, restricted to the split's alerts by scoring.inputs, so
the quarantine never enters it. Claims are checked once per response and carried identically
by `verified` and `full` (verifier spec P8), so claim counts come from the `verified` records,
and this module refuses to continue if `full` disagrees about any claim's status.

Every number is a count of records or claims. Nothing here says whether the verifier was right
to reject anything: its agreement with human judgement was not measured (verifier spec 11.9,
scoring spec C1).
"""

from __future__ import annotations

from collections import Counter

from scoring.inputs import Inputs, ScoringError

RULES = ("V1", "V2", "V3", "V4")
DIRECTIONS = ("malicious", "benign", "context")


def lenient_supported(claim: dict) -> bool:
    """Verifier spec T6: supported if it passes V1, V2 and V4, ignoring V3."""
    return not (set(claim["reasons"]) - {"V3"})


def _checked(inputs: Inputs, configuration: str) -> list[dict]:
    """Records of one verifying configuration that carry a verdict (failures have no claims)."""
    return [d for d in inputs.decisions
            if d["configuration"] == configuration and d.get("final_decision") is not None]


def _counters(values) -> dict:
    return dict(sorted(Counter("none" if v is None else str(v) for v in values).items()))


def table10_verifier(inputs: Inputs) -> dict:
    if inputs.run_dir is None:
        raise ScoringError("Table 10 needs Module 4's decisions: no run directory was given")
    verified, full = _checked(inputs, "verified"), _checked(inputs, "full")
    if any(not d.get("verifier_applied") for d in verified + full):
        raise ScoringError("Table 10: a verified or full record says the verifier was not applied")

    # P8: the same claims, with the same statuses, under verified and full.
    statuses = {d["alert_id"]: [c["status"] for c in d["claims"]] for d in verified}
    for d in full:
        if statuses.get(d["alert_id"]) != [c["status"] for c in d["claims"]]:
            raise ScoringError(f"P8: claim statuses differ between verified and full for "
                               f"{d['alert_id']}")

    claims = [c for d in verified for c in d["claims"]]
    rejected = [c for c in claims if c["status"] == "rejected"]
    v3_rejected = [c for c in rejected if "V3" in c["reasons"]]

    by_direction = {}
    for direction in DIRECTIONS:
        group = [c for c in claims if c["supports"] == direction]
        by_direction[direction] = {
            "claims": len(group),
            "supported": sum(1 for c in group if c["status"] == "supported"),
            "supported_lenient": sum(1 for c in group if lenient_supported(c)),
        }

    return {
        "table": 10,
        "split": inputs.split,
        "run_id": inputs.run_dir.name,
        "verdicts_checked": len(verified),
        "claims": len(claims),
        "supported": sum(1 for c in claims if c["status"] == "supported"),
        "rejected": len(rejected),
        "supported_lenient": sum(1 for c in claims if lenient_supported(c)),
        "rejected_by_rule_any": {r: sum(1 for c in rejected if r in c["reasons"]) for r in RULES},
        "rejected_by_rule_primary": {r: sum(1 for c in rejected if c["primary_reason"] == r)
                                     for r in RULES},
        "claims_without_anchor": sum(1 for c in claims if not c["anchored"]),
        "by_direction": by_direction,
        # terms that caused a V3 rejection: not exempt, in a claim V3 rejected
        "v3_terms_by_family": dict(sorted(Counter(
            t["family"] for c in v3_rejected for t in c["judgement_terms"] if not t["exempt"]
        ).items())),
        "v3_exemptions_applied": dict(sorted(Counter(
            t["exempt"] for c in claims for t in c["judgement_terms"] if t["exempt"]
        ).items())),
        "policy_reason": {"verified": _counters(d.get("policy_reason") for d in verified),
                          "full": _counters(d.get("policy_reason") for d in full)},
        "shape_all": _counters(d["shape_all"] for d in verified),
        "shape_supported": _counters(d["shape_supported"] for d in verified),
        "reason_agrees": _counters(d["reason_agrees"] for d in verified),
    }
