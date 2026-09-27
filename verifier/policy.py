"""The decision policy (docs/verifier-spec.md section 6) and the derived abstention reason
(section 7). Pure functions: claim statuses in, a decision out. Nothing here reads a file.

    P2  bare, evidence   the model's decision stands, by declaration
    P3  verified         a decision no supported claim points towards is withdrawn
    P4  full             also withdrawn over supported counter-evidence (conflict) or over a
                         rejected claim on the decision's own side (taint)
    P5  monotone         final_decision is always the model's decision or `abstain`
    P6  confidence       never an input
    P7  abstain_reason, notes   never an input to the decision; the reason is only compared

P1, a failed record having no decision at all, is applied where records are built (step 4.8):
a failed record has no claims and no model decision, so it never reaches this module.

T6 - THE ONE DECLARED VARIANT
-----------------------------
`decide` takes the set of rules a claim must pass to count as supported. The headline uses all
four; the pre-declared `lenient` variant drops V3. No other variant exists, and adding one is a
specification change (rule T6).
"""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass
from typing import Protocol

from llm.models import Configuration, Decision

from verifier.claims import RULE_ORDER

VARIANTS: dict[str, tuple[str, ...]] = {
    "strict": RULE_ORDER,                    # the headline: V1, V2, V3, V4
    "lenient": ("V1", "V2", "V4"),           # rule T6: what V3 costs
}

# P4's reasons, in the order the conditions are tested.
POLICY_REASONS: tuple[str, ...] = ("model_abstained", "decision_unsupported",
                                   "conflicting_support", "tainted_support")

OPPOSITE = {"malicious": "benign", "benign": "malicious"}


class CheckedClaim(Protocol):
    """What the policy needs from a claim check - and nothing about the verdict it came from."""

    supports: str
    reasons: tuple[str, ...]

    def passes(self, rules: tuple[str, ...]) -> bool: ...


@dataclass(frozen=True)
class Decided:
    final_decision: str
    policy_reason: str | None
    verifier_applied: bool
    policy_applied: bool


# --------------------------------------------------------------------------- #
# Section 6
# --------------------------------------------------------------------------- #

def decide(configuration: str, model_decision: str, checks: Sequence[CheckedClaim],
           variant: str = "strict") -> Decided:
    """final_decision for one verdict under one configuration. Rules P2-P5."""
    config = Configuration(configuration)
    model = Decision(model_decision).value
    rules = VARIANTS[variant]

    if config in (Configuration.BARE, Configuration.EVIDENCE):                  # P2
        return _checked(model, Decided(model, None, False, False))

    full = config is Configuration.FULL
    if model == Decision.ABSTAIN.value:
        return _checked(model, Decided(model, "model_abstained", True, full))

    supported = [c for c in checks if c.passes(rules)]
    rejected = [c for c in checks if not c.passes(rules)]
    same = [c for c in supported if c.supports == model]

    if not same:                                                                # P3, P4.2
        return _checked(model, Decided("abstain", "decision_unsupported", True, full))
    if not full:                                                                # P3
        return _checked(model, Decided(model, None, True, False))
    if any(c.supports == OPPOSITE[model] for c in supported):                   # P4.3
        return _checked(model, Decided("abstain", "conflicting_support", True, True))
    if any(c.supports == model for c in rejected):                              # P4.4
        return _checked(model, Decided("abstain", "tainted_support", True, True))
    return _checked(model, Decided(model, None, True, True))


def _checked(model: str, decided: Decided) -> Decided:
    """P5, asserted on every decision rather than trusted."""
    if decided.final_decision not in (model, Decision.ABSTAIN.value):
        raise AssertionError(f"policy produced {decided.final_decision!r} from {model!r}")
    return decided


# --------------------------------------------------------------------------- #
# Section 7
# --------------------------------------------------------------------------- #

def shape(supports: Sequence[str]) -> str:
    """Q1: the structural shape of a set of claims, from their `supports` values alone."""
    malicious = "malicious" in supports
    benign = "benign" in supports
    if malicious and benign:
        return "conflicting"
    if malicious:
        return "one_sided_malicious"
    if benign:
        return "one_sided_benign"
    return "descriptive"


def derived_reason(claim_shape: str) -> str:
    """Q2. `outside_scope` is never derived: no claim structure can show it."""
    return "conflicting_evidence" if claim_shape == "conflicting" else "insufficient_evidence"


def reason_agrees(model_decision: str, model_abstain_reason: str | None,
                  shape_all: str) -> str | None:
    """Q3: the model's stated reason as a CROSS-CHECK. Returned as "true", "false" or
    "not_comparable"; None when the model did not abstain. Never an input to `decide`."""
    if model_decision != Decision.ABSTAIN.value:
        return None
    if model_abstain_reason == "outside_scope":
        return "not_comparable"
    return "true" if model_abstain_reason == derived_reason(shape_all) else "false"


@dataclass(frozen=True)
class Structure:
    shape_all: str
    shape_supported: str
    derived_reason: str
    reason_agrees: str | None


def structure(model_decision: str, model_abstain_reason: str | None,
              checks: Sequence[CheckedClaim], variant: str = "strict") -> Structure:
    rules = VARIANTS[variant]
    all_shape = shape([c.supports for c in checks])
    supported_shape = shape([c.supports for c in checks if c.passes(rules)])
    return Structure(all_shape, supported_shape, derived_reason(supported_shape),
                     reason_agrees(model_decision, model_abstain_reason, all_shape))
