"""The decision record of docs/verifier-spec.md section 8, and rules P1 and P8.

One run record in, one decision record per configuration out. Everything a decision record
says is computed here from three things only: the run record, the alert's bundle, and the
pinned tables. The model's `confidence` is COPIED (rule P6), its `abstain_reason` is COMPARED
(rule Q3), its `notes` are not read at all (rule P7).

P1 - A FAILED RECORD HAS NO DECISION
------------------------------------
A run record carrying `failure` produces a decision record carrying the same failure and no
`final_decision`. It is never turned into an abstention: a crash must not look cautious.

P8 - VERIFICATION IS PER RESPONSE, POLICY IS PER CONFIGURATION
--------------------------------------------------------------
`evidence`, `verified` and `full` share one cache entry per alert, so their verdicts are
byte-identical. The claims are checked once and the policy is applied per configuration.

Which record a `verified` or `full` decision is built from (clarified in spec revision 1.7):
  - the PRODUCTION pass uses that configuration's own run record whenever the run holds one,
    so the decision traces to the record it describes, and `derived_from_configuration` is
    None; it falls back to the `evidence` record only where no own record exists;
  - the DEVELOPMENT run always derives from the `evidence` record, because it examines each
    response once, and the quarantine pass that it was built for recorded only `evidence`.
Whenever a decision is derived, `derived_from_configuration` says so. Either way the gate
re-checks that the three configurations share one cache key (section 10, item 7).
"""

from __future__ import annotations

from typing import Any, Iterable

from llm.models import Configuration

from verifier import paths, policy, tables
from verifier.claims import BundleIndex, ClaimCheck, check_claims

SPEC_VERSION = tables.TABLES_VERSION          # the tables version IS the spec version (X3)

EVIDENCE_VIEW_CONFIGURATIONS: tuple[str, ...] = (
    Configuration.EVIDENCE.value, Configuration.VERIFIED.value, Configuration.FULL.value)


def claim_dict(check: ClaimCheck) -> dict[str, Any]:
    return {
        "claim_id": check.claim_id,
        "supports": check.supports,
        "cites": list(check.cites),
        "status": check.status,
        "primary_reason": check.primary_reason,
        "reasons": list(check.reasons),
        "integrity_failures": list(check.integrity_failures),
        "anchored": check.anchored,
        "anchors": [{"class": a.cls, "text": a.text, "grounded": a.grounded}
                    for a in check.anchors],
        "judgement_terms": [{"form": t.form, "family": t.family, "exempt": t.exempt}
                            for t in check.judgement_terms],
        "cited_kinds": list(check.cited_kinds),
        "licensing_kinds": list(check.licensing_kinds),
        "unengaged": list(check.unengaged),
    }


def _base(record, configuration: str) -> dict[str, Any]:
    derived = record.configuration.value if configuration != record.configuration.value else None
    return {
        "alert_id": record.alert_id,
        "configuration": configuration,
        "run_index": record.run_index,
        "derived_from_configuration": derived,
        "run_record_identity_sha256": record.identity_sha256,
        "cache_key": record.cache_key,
        "response_sha256": record.response_sha256,
        "bundle_hash": record.bundle_hash,
        "verifier_spec_version": SPEC_VERSION,
        "tables_sha256": tables.tables_sha256(),
    }


def decision_records(record, index: BundleIndex | None,
                     configurations: Iterable[str] | None = None) -> list[dict[str, Any]]:
    """Decision records for one run record.

    `configurations` defaults to the record's own. On the quarantine it is the three that share
    the `evidence` view (rule P8). `index` may be None only for a failed or `bare` record.
    """
    own = record.configuration.value
    wanted = tuple(configurations) if configurations is not None else (own,)
    if own != Configuration.EVIDENCE.value and wanted != (own,):
        raise ValueError(f"only an evidence record may stand for another configuration; "
                         f"got {own} for {wanted}")
    if own == Configuration.EVIDENCE.value and not set(wanted) <= set(EVIDENCE_VIEW_CONFIGURATIONS):
        raise ValueError(f"an evidence record cannot stand for {wanted}")

    out: list[dict[str, Any]] = []

    if record.failure is not None:                                              # P1
        for configuration in wanted:
            out.append({**_base(record, configuration),
                        "failure": record.failure.model_dump(mode="json")})
        return [validated(d) for d in out]

    verdict = record.verdict
    needs_verifier = any(Configuration(c) in (Configuration.VERIFIED, Configuration.FULL)
                         for c in wanted)
    checks: tuple[ClaimCheck, ...] = ()
    if needs_verifier:
        if index is None:
            raise ValueError("the verifier needs the alert's bundle")
        checks = check_claims(verdict.claims, index)                            # P8: once

    model = verdict.model_decision.value
    model_reason = verdict.abstain_reason.value if verdict.abstain_reason else None
    all_shape = policy.shape([c.supports.value for c in verdict.claims])

    for configuration in wanted:
        decided = policy.decide(configuration, model, checks)
        record_out = {**_base(record, configuration), "failure": None,
                      "model_decision": model,
                      "final_decision": decided.final_decision,
                      "policy_reason": decided.policy_reason,
                      "confidence": verdict.confidence,                          # P6: copied
                      "verifier_applied": decided.verifier_applied,
                      "policy_applied": decided.policy_applied}
        if decided.verifier_applied:
            s = policy.structure(model, model_reason, checks)
            record_out.update({"claims": [claim_dict(c) for c in checks],
                               "shape_all": s.shape_all, "shape_supported": s.shape_supported,
                               "derived_reason": s.derived_reason})
        else:
            record_out.update({"claims": [], "shape_all": all_shape, "shape_supported": None,
                               "derived_reason": policy.derived_reason(all_shape)})
        record_out.update({"model_abstain_reason": model_reason,
                           "reason_agrees": policy.reason_agrees(model, model_reason, all_shape)})
        out.append(validated(record_out))
    return out


# --------------------------------------------------------------------------- #
# X1, X2
# --------------------------------------------------------------------------- #

def _keys(node: Any, found: set[str]) -> None:
    if isinstance(node, dict):
        for key, value in node.items():
            found.add(key)
            _keys(value, found)
    elif isinstance(node, list):
        for value in node:
            _keys(value, found)


def validated(decision: dict[str, Any]) -> dict[str, Any]:
    """X1: no forbidden field name as a key at any depth. X2: exactly one of failure and
    final_decision."""
    keys: set[str] = set()
    _keys(decision, keys)
    leaked = keys & set(paths.FORBIDDEN_FIELD_NAMES)
    if leaked:
        raise ValueError(f"decision record carries forbidden field(s) {sorted(leaked)} (X1)")
    has_failure = decision.get("failure") is not None
    has_decision = decision.get("final_decision") is not None
    if has_failure == has_decision:
        raise ValueError("a decision record has exactly one of failure and final_decision (X2)")
    return decision
