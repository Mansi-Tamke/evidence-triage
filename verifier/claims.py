"""The claim checks of docs/verifier-spec.md section 5: V1, V3, V4, and V5's precedence.
V2 and V6 are computed by verifier.anchors and combined here.

    V1  integrity           every assertion of every cited item still holds
    V2  anchor grounding    every checkable value in the claim is in what it cites
    V3  no new judgement    no judgement word the cited items do not themselves use
    V4  direction licensed  a directional claim cites at least one item that can bear it

A claim is SUPPORTED if and only if it passes all four (section 4.2). Every check runs on every
claim, so each check's own rejection count can be reported (V5); the PRIMARY reason is the first
failure in the order V1, V2, V3, V4.

WHAT THIS FILE READS
--------------------
A claim, and ONE bundle: the alert's SafeAlert and its numbered items. Never the model's
decision, confidence, abstain reason or notes (rules P6, P7): the function signatures do not
take them, so there is no way for them to leak into a claim's status.

A NOTE ON V1
------------
Module 2's rule A3 made every assertion true when the bundle was built, so V1 is not expected
to fail. If it does, a bundle, a reference file or the evaluator changed under a run - which is
a fault in the pipeline as well as a reason to reject the claim, and BundleIndex refuses a
bundle whose hash does not match before any claim is looked at.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from enrich.canon import bundle_hash
from enrich.evaluate import ReferenceStore, evaluate
from enrich.models import EvidenceBundle, EvidenceItem

from verifier import anchors, tables

RULE_ORDER: tuple[str, ...] = ("V1", "V2", "V3", "V4")
DIRECTIONS = frozenset({"malicious", "benign"})


class BundleFault(RuntimeError):
    """The bundle is not the pinned bundle. Not a claim failure: nothing can be checked."""


# --------------------------------------------------------------------------- #
# The evidence one verdict is checked against
# --------------------------------------------------------------------------- #

class BundleIndex:
    """One alert's bundle, validated, hash-checked, with each item's V1 result cached."""

    def __init__(self, bundle_record: dict, refs: ReferenceStore):
        self.bundle = EvidenceBundle.model_validate(bundle_record["bundle"])
        recorded = bundle_record.get("bundle_hash")
        actual = bundle_hash(self.bundle)
        if recorded != actual:
            raise BundleFault(f"{bundle_record.get('alert_id')}: bundle hashes to "
                              f"{actual[:12]}, recorded {str(recorded)[:12]}")
        self.hash = actual
        self.items: dict[str, EvidenceItem] = {i.evidence_id: i for i in self.bundle.items}
        self._refs = refs
        self._integrity: dict[str, tuple[str, ...]] = {}

    def item(self, evidence_id: str) -> EvidenceItem:
        return self.items[evidence_id]

    def integrity_failures(self, evidence_id: str) -> tuple[str, ...]:
        """V1 for one item: the subjects of any assertion that no longer holds."""
        if evidence_id not in self._integrity:
            item = self.items[evidence_id]
            self._integrity[evidence_id] = tuple(
                f"{a.subject} {a.operator.value}: {verdict.detail}"
                for a in item.assertions
                if not (verdict := evaluate(a, self.bundle.alert, self._refs)).ok)
        return self._integrity[evidence_id]


# --------------------------------------------------------------------------- #
# Results
# --------------------------------------------------------------------------- #

@dataclass(frozen=True)
class JudgementTerm:
    form: str               # as written in the claim
    family: str
    exempt: str             # "" (not exempt), "quoted", "disjunction" or "cited"


@dataclass(frozen=True)
class ClaimCheck:
    claim_id: str
    supports: str
    cites: tuple[str, ...]
    status: str                                   # "supported" or "rejected"
    primary_reason: str | None                    # first failing rule, V5 order
    reasons: tuple[str, ...]                      # every failing rule, V5 order
    integrity_failures: tuple[str, ...]           # V1
    anchored: bool                                # V2
    anchors: tuple[anchors.AnchorCheck, ...]      # V2
    judgement_terms: tuple[JudgementTerm, ...]    # V3
    cited_kinds: tuple[str, ...]                  # V4 input, in citation order
    licensing_kinds: tuple[str, ...]              # V4: cited kinds that may license a direction
    unengaged: tuple[str, ...] = field(default=())  # V6, recorded only

    @property
    def supported(self) -> bool:
        return self.status == "supported"

    def passes(self, rules: tuple[str, ...]) -> bool:
        """Would this claim be supported if only `rules` applied? Used by the T6 variant."""
        return not any(rule in rules for rule in self.reasons)


# --------------------------------------------------------------------------- #
# V3 and V4
# --------------------------------------------------------------------------- #

def _inside(position: int, spans: tuple[tuple[int, int], ...]) -> bool:
    return any(start <= position < end for start, end in spans)


def judgement_terms(statement: str, cited_statements: list[str],
                    quoted: tuple[tuple[int, int], ...]) -> tuple[JudgementTerm, ...]:
    cited_families = {tables.TERM_FAMILY[m.group(1).casefold()]
                      for text in cited_statements
                      for m in tables.JUDGEMENT_PATTERN.finditer(text)}
    disjunctions = tuple(m.span() for m in tables.DISJUNCTION_PATTERN.finditer(statement))
    terms = []
    for match in tables.JUDGEMENT_PATTERN.finditer(statement):
        family = tables.TERM_FAMILY[match.group(1).casefold()]
        if _inside(match.start(), quoted):
            exempt = "quoted"
        elif _inside(match.start(), disjunctions):
            exempt = "disjunction"             # revision 1.5: names both directions, asserts neither
        elif family in cited_families:
            exempt = "cited"
        else:
            exempt = ""
        terms.append(JudgementTerm(match.group(1), family, exempt))
    return tuple(terms)


def licensing(kinds: tuple[str, ...]) -> tuple[str, ...]:
    return tuple(k for k in kinds if tables.LICENSES_DIRECTION[k])


# --------------------------------------------------------------------------- #
# One claim
# --------------------------------------------------------------------------- #

def check_claim(claim_id: str, statement: str, supports: str, cites: tuple[str, ...],
                index: BundleIndex) -> ClaimCheck:
    """Run V1-V4 (and V6) on one claim against exactly the items it cites (rule R5)."""
    items = [index.item(eid) for eid in cites]
    cited_statements = [item.statement for item in items]
    cited_kinds = tuple(item.kind.value for item in items)

    integrity = tuple(f"{eid}: {failure}" for eid in cites
                      for failure in index.integrity_failures(eid))
    v2 = anchors.check(statement, [(item.evidence_id, item.statement) for item in items])
    terms = judgement_terms(statement, cited_statements, v2.quoted_spans)
    licensed = licensing(cited_kinds)

    failed = {
        "V1": bool(integrity),
        "V2": not v2.ok,
        "V3": any(not term.exempt for term in terms),
        "V4": supports in DIRECTIONS and not licensed,
    }
    reasons = tuple(rule for rule in RULE_ORDER if failed[rule])
    return ClaimCheck(
        claim_id=claim_id, supports=supports, cites=tuple(cites),
        status="rejected" if reasons else "supported",
        primary_reason=reasons[0] if reasons else None, reasons=reasons,
        integrity_failures=integrity, anchored=v2.anchored, anchors=v2.anchors,
        judgement_terms=terms, cited_kinds=cited_kinds, licensing_kinds=licensed,
        unengaged=v2.unengaged,
    )


def check_claims(claims, index: BundleIndex) -> tuple[ClaimCheck, ...]:
    """Every claim of one verdict. Takes the claims only - never the rest of the verdict."""
    return tuple(check_claim(c.claim_id, c.statement, c.supports.value, tuple(c.cites), index)
                 for c in claims)
