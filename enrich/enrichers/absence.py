"""K12 absence: what this event does not say.

Negative evidence exists for one reason. The abstention policy in Module 4 has to
be able to escalate *because the evidence is thin*, and it can only do that if
thinness is itself stated and citable. An analyst who cannot see the parent process
knows something; a model shown a bundle with no lineage in it cannot tell whether
the parentage was benign or simply unrecorded.

RAISED DELIBERATELY, NEVER AS A SIDE EFFECT. Each check below is declared, and each
one asserts against fields that resolve, so a citation to an absence item verifies
like any other. The `absent` operator says a field does not resolve; `not_matches`
says a field resolves and holds none of something. Neither is ever used to make a
claim about a field that was simply never looked at.

ONE THING THIS KIND MAY NEVER SAY. That something is rare, new, unseen or absent in
the pinned baseline. K11 explains why no such claim is supportable on this corpus,
and routing it through K12 would be the same unsupportable claim in a different
costume. There is a test for it.

WHY THE BUDGET DISCLOSURE IS NOT HERE. Rule B4 requires that items dropped to fit
the bundle budget be disclosed to the model. That disclosure is a fact about the
BUNDLE, not about the alert, so there is nothing in the alert for it to assert
against - and an item whose assertions do not support its statement is exactly what
this project is built to prevent. Step 2.11 carries it as a field on the bundle
instead, rendered into the view but not citable, because there is nothing for a
verifier to check.
"""

from __future__ import annotations

import re
from collections.abc import Iterator

from enrich.base import Enricher, EnricherContext
from enrich.enrichers.command import FIELD_PHRASES, OWN_TEXT_FIELDS, PARENT_TEXT_FIELDS
from enrich.fields import UPSTREAM_TRUNCATION_MARKER
from enrich.models import Assertion, EvidenceCandidate, EvidenceKind, Operator

# Any executable this bundle could be about.
IMAGE_FIELDS: tuple[str, ...] = ("Image", "ProcessName", "SourceImage", "ImageLoaded")

# Signature fields Windows fills in when it has the information.
SIGNATURE_FIELDS: tuple[str, ...] = ("Signed", "Signature", "SignatureStatus")

# Discrete network fields.
NETWORK_FIELDS: tuple[str, ...] = (
    "DestinationIp", "DestinationPort", "SourceIp", "SourcePort", "IpAddress", "Protocol")

# One expression covering both shapes K8 extracts from text.
ADDRESS_IN_TEXT = r"(?i)https?://|\b(?:\d{1,3}\.){3}\d{1,3}\b"

TEXT_FIELDS: tuple[str, ...] = OWN_TEXT_FIELDS + PARENT_TEXT_FIELDS


def _absent(*fields: str) -> list[Assertion]:
    return [Assertion(subject=f"alert.event.{field}", operator=Operator.ABSENT)
            for field in fields]


class AbsenceEnricher(Enricher):
    """K12: the declared gaps in what this event records."""

    name = "absence"
    version = 1
    kinds = frozenset({EvidenceKind.ABSENCE})

    def produce(self, ctx: EnricherContext) -> Iterator[EvidenceCandidate]:
        yield from self._truncated(ctx)
        yield from self._no_executable(ctx)
        yield from self._no_parent(ctx)
        yield from self._no_command_text(ctx)
        yield from self._no_signature(ctx)
        yield from self._no_network_indicator(ctx)

    # -- truncation ------------------------------------------------------- #

    def _truncated(self, ctx: EnricherContext) -> Iterator[EvidenceCandidate]:
        """A value shortened before this system saw it. The model is reasoning about
        text it cannot fully see, and it should be told so."""
        for field in ctx.field_report.truncated_upstream:
            phrase = FIELD_PHRASES.get(field, f"The {field} field")
            yield self.emit(
                ctx, EvidenceKind.ABSENCE,
                f"{phrase} was shortened before it reached this system, so the text beyond the "
                "cut is not available to reason from.",
                [Assertion(subject=f"alert.event.{field}",
                           operator=Operator.CONTAINS, value=UPSTREAM_TRUNCATION_MARKER)])

    # -- nothing to describe ---------------------------------------------- #

    def _no_executable(self, ctx: EnricherContext) -> Iterator[EvidenceCandidate]:
        if any(ctx.field(field) for field in IMAGE_FIELDS):
            return
        yield self.emit(
            ctx, EvidenceKind.ABSENCE,
            "This event names no executable, so nothing in this bundle describes what ran.",
            _absent(*IMAGE_FIELDS))

    def _no_parent(self, ctx: EnricherContext) -> Iterator[EvidenceCandidate]:
        """No parent process, and no PowerShell host application either.

        Only raised when there is something for the parentage to belong to: an event
        that names no executable at all is covered by the check above, and saying
        both would be two items for one gap.
        """
        if not any(ctx.field(field) for field in IMAGE_FIELDS):
            return
        # ParentCommandLine counts as lineage information even without a ParentImage:
        # an event can carry one and not the other, and claiming "how the activity was
        # started is not available" while a parent command line sits in the event would
        # over-claim - and asserting that command line absent would simply be false,
        # which discards every absence item for the alert.
        if any(ctx.field(field) for field in ("ParentImage", "ParentCommandLine", "SourceImage")):
            return
        context_info = ctx.field("ContextInfo")
        if context_info and "Host Application" in context_info:
            return

        checks = _absent("ParentImage", "ParentCommandLine", "SourceImage")
        if context_info:
            checks.append(Assertion(subject="alert.event.ContextInfo",
                                    operator=Operator.NOT_CONTAINS, value="Host Application"))
        else:
            checks.extend(_absent("ContextInfo"))
        yield self.emit(
            ctx, EvidenceKind.ABSENCE,
            "This event names no parent process and no host application, so how the activity "
            "was started is not available here.", checks)

    def _no_command_text(self, ctx: EnricherContext) -> Iterator[EvidenceCandidate]:
        if any(ctx.field(field) for field in TEXT_FIELDS):
            return
        yield self.emit(
            ctx, EvidenceKind.ABSENCE,
            "This event carries no command line and no script text, so there is nothing here "
            "showing how the activity was invoked.",
            _absent(*TEXT_FIELDS))

    def _no_signature(self, ctx: EnricherContext) -> Iterator[EvidenceCandidate]:
        present = [field for field in IMAGE_FIELDS if ctx.field(field)]
        if not present or any(ctx.field(field) for field in SIGNATURE_FIELDS):
            return
        yield self.emit(
            ctx, EvidenceKind.ABSENCE,
            "Windows recorded no signature information for the file involved, so whether it is "
            "signed cannot be told from this event.",
            [Assertion(subject=f"alert.event.{present[0]}", operator=Operator.PRESENT),
             *_absent(*SIGNATURE_FIELDS)])

    def _no_network_indicator(self, ctx: EnricherContext) -> Iterator[EvidenceCandidate]:
        """No address anywhere: not in the discrete fields, and not in the text.

        The text half needs `not_matches` rather than `absent`, because the fields are
        there - they simply contain no address. Asserting `absent` on a field that
        resolves would be false, and asserting nothing about the text would leave the
        statement claiming more than it proves.
        """
        if any(ctx.field(field) for field in NETWORK_FIELDS):
            return
        present_text = [field for field in TEXT_FIELDS if ctx.field(field)]
        for field in present_text:
            if re.search(ADDRESS_IN_TEXT, ctx.field(field) or ""):
                return

        checks = _absent(*NETWORK_FIELDS)
        checks.extend(Assertion(subject=f"alert.event.{field}",
                                operator=Operator.NOT_MATCHES, value=ADDRESS_IN_TEXT)
                      for field in present_text)
        yield self.emit(
            ctx, EvidenceKind.ABSENCE,
            "No address, port or URL appears anywhere in this event or in its command text.",
            checks)
