"""Evidence about the rule that fired: K1 rule_intent, K2 rule_reliability, K3 technique.

These three are the evidence a rules-only baseline structurally cannot use. The
baseline sees that a rule matched; it has no access to what the rule's author was
looking for, how much the author trusts it, or what the author documented as
making it fire on legitimate activity. All of that is published in the rule body
and is the strongest material in the bundle for precision.

Everything here is a claim about the RULE, never about the alert. "The author
documents that legitimate .bat scripts trigger this often" is a fact about the
detection, and the model has to decide whether this alert is one of those cases.
Nothing in this module decides that.
"""

from __future__ import annotations

import re
from collections.abc import Iterator

from enrich.base import Enricher, EnricherContext
from enrich.models import Assertion, EvidenceCandidate, EvidenceKind, Operator

STATEMENT_LIMIT = 300  # EvidenceItem's own ceiling; quoting is fitted to it
TRUNCATION_MARKER = "..."

# SigmaHQ's conventional stand-ins for "the author did not characterise the false
# positives". Thirty of the 73 rules this corpus uses record only "Unknown", so
# presenting these as documented conditions would put misleading evidence in front
# of the model on 73 of 158 alerts. The fact that no condition was named is itself
# reported, which is the honest reading of the same data.
PLACEHOLDER_NOTES = frozenset({
    "unknown", "unknowns", "none", "n/a", "na", "no fp", "no fps",
    "no false positives", "no known false positives", "unlikely", "rare",
})


def is_placeholder(note: str) -> bool:
    return note.strip().lower().rstrip(".").strip() in PLACEHOLDER_NOTES


TECHNIQUE_TAG = re.compile(r"^attack\.(t\d{4}(?:\.\d{3})?)$")
TACTIC_TAG = re.compile(r"^attack\.([a-z][a-z-]+)$")
SOFTWARE_TAG = re.compile(r"^attack\.(s\d{4})$")


def attack_key(external_id: str) -> str:
    """t1218.010 -> T1218_010. A dot is only ever a path separator in a subject."""
    return external_id.strip().upper().replace(".", "_")


def fit(prefix: str, value: str, suffix: str = "",
        limit: int = STATEMENT_LIMIT) -> tuple[str, str]:
    """Quote as much of `value` as the statement limit allows.

    Returns the statement and the fragment actually quoted, so an assertion can
    check that the reference really contains what the statement claims it says.

    Deliberately string concatenation rather than str.format: a rule title or
    description containing a brace would otherwise be parsed as a format field.
    Truncation is by character count, which is crude but exactly reproducible -
    trimming at a word boundary would depend on what counts as a word.
    """
    room = limit - len(prefix) - len(suffix)
    if len(value) <= room:
        return prefix + value + suffix, value
    kept = value[: max(0, room - len(TRUNCATION_MARKER))].rstrip()
    return prefix + kept + TRUNCATION_MARKER + suffix, kept


class RuleIntentEnricher(Enricher):
    """K1: what the rule that fired was written to detect."""

    name = "rule_intent"
    version = 1
    kinds = frozenset({EvidenceKind.RULE_INTENT})
    requires = ("rules",)

    def produce(self, ctx: EnricherContext) -> Iterator[EvidenceCandidate]:
        rule_id = ctx.alert.rule.rule_id
        title = ctx.refs.lookup("rules", (rule_id, "title"))
        description = ctx.refs.lookup("rules", (rule_id, "description"))
        if not description.found or not str(description.value).strip():
            return

        shown = title.value if title.found else ctx.alert.rule.title
        statement, quoted = fit(
            f'The rule that fired, "{shown}", is described by its author as detecting: ',
            str(description.value))

        yield self.emit(ctx, EvidenceKind.RULE_INTENT, statement, [
            Assertion(subject="alert.rule.rule_id", operator=Operator.EQUALS, value=rule_id),
            Assertion(subject=f"ref.rules.{rule_id}.description",
                      operator=Operator.CONTAINS, value=quoted),
        ], namespaces=("rules",))

        category = ctx.refs.lookup("rules", (rule_id, "logsource_category"))
        if category.found and str(category.value).strip():
            yield self.emit(
                ctx, EvidenceKind.RULE_INTENT,
                f'The rule applies to Windows "{category.value}" telemetry, which is the kind '
                "of event this alert was raised from.",
                [Assertion(subject=f"ref.rules.{rule_id}.logsource_category",
                           operator=Operator.EQUALS, value=str(category.value))],
                namespaces=("rules",))


class RuleReliabilityEnricher(Enricher):
    """K2: how much the rule's own author trusts it, in the author's words."""

    name = "rule_reliability"
    version = 1
    kinds = frozenset({EvidenceKind.RULE_RELIABILITY})
    requires = ("rules",)

    def produce(self, ctx: EnricherContext) -> Iterator[EvidenceCandidate]:
        rule_id = ctx.alert.rule.rule_id

        level = ctx.refs.lookup("rules", (rule_id, "level"))
        if level.found and str(level.value) == ctx.alert.rule.level.value:
            yield self.emit(
                ctx, EvidenceKind.RULE_RELIABILITY,
                f'The rule is published at severity level "{level.value}".',
                [Assertion(subject="alert.rule.level", operator=Operator.EQUALS,
                           value=str(level.value)),
                 Assertion(subject=f"ref.rules.{rule_id}.level",
                           operator=Operator.EQUALS, value=str(level.value))],
                namespaces=("rules",))

        status = ctx.refs.lookup("rules", (rule_id, "status"))
        if status.found and str(status.value).strip():
            yield self.emit(
                ctx, EvidenceKind.RULE_RELIABILITY,
                f'The rule\'s publication status in the pinned rule release is "{status.value}".',
                [Assertion(subject=f"ref.rules.{rule_id}.status",
                           operator=Operator.EQUALS, value=str(status.value))],
                namespaces=("rules",))

        notes = ctx.refs.lookup("rules", (rule_id, "falsepositives"))
        entries = [(index, str(note).strip())
                   for index, note in enumerate(notes.value or [])
                   if notes.found and isinstance(notes.value, list) and str(note).strip()]
        specific = [(index, note) for index, note in entries if not is_placeholder(note)]

        if not entries:
            # Stated, not skipped. An empty list means the author wrote none, which
            # is not the same as there being none - and the model must not read the
            # silence as a guarantee.
            yield self.emit(
                ctx, EvidenceKind.RULE_RELIABILITY,
                "The rule's author records no false-positive notes at all; that is not a claim "
                "that there are none.",
                [Assertion(subject=f"ref.rules.{rule_id}.falsepositives",
                           operator=Operator.ABSENT)],
                namespaces=("rules",))
            return

        if not specific:
            index, note = entries[0]
            if len(entries) == 1:
                lead = ("The rule's author names no specific false-positive condition: the only "
                        'note recorded is the placeholder "')
            else:
                lead = (f"The rule's author names no specific false-positive condition: all "
                        f'{len(entries)} notes recorded are placeholders, the first being "')
            statement, quoted = fit(lead, note, '".')
            yield self.emit(
                ctx, EvidenceKind.RULE_RELIABILITY, statement,
                [Assertion(subject=f"ref.rules.{rule_id}.falsepositives.{index}",
                           operator=Operator.CONTAINS, value=quoted)],
                namespaces=("rules",))
            return

        for index, note in specific:
            statement, quoted = fit(
                "The rule's author documents a known false positive for it: ", note)
            yield self.emit(
                ctx, EvidenceKind.RULE_RELIABILITY, statement,
                [Assertion(subject=f"ref.rules.{rule_id}.falsepositives.{index}",
                           operator=Operator.CONTAINS, value=quoted)],
                namespaces=("rules",))


class TechniqueEnricher(Enricher):
    """K3: the ATT&CK technique, tactic and tooling the rule's tags claim.

    A tag is the rule author's classification of the rule, not a finding about this
    activity. The statements say "the rule tags", never "this activity is".
    """

    name = "technique"
    version = 1
    kinds = frozenset({EvidenceKind.TECHNIQUE, EvidenceKind.RULE_RELIABILITY})
    requires = ("attack",)

    def produce(self, ctx: EnricherContext) -> Iterator[EvidenceCandidate]:
        for tag in ctx.alert.rule.tags:
            lowered = tag.strip().lower()
            technique = TECHNIQUE_TAG.match(lowered)
            if technique:
                yield from self._technique(ctx, tag, attack_key(technique.group(1)))
                continue
            software = SOFTWARE_TAG.match(lowered)
            if software:
                yield from self._software(ctx, tag, attack_key(software.group(1)))
                continue
            tactic = TACTIC_TAG.match(lowered)
            if tactic:
                yield from self._tactic(ctx, tag, tactic.group(1))
            # Tags outside ATT&CK - car.* analytics, cve.* identifiers - are left
            # alone: there is no pinned reference for them, so nothing here could
            # say anything about them that a verifier could check.

    def _technique(self, ctx, tag: str, key: str) -> Iterator[EvidenceCandidate]:
        full_name = ctx.refs.lookup("attack", ("techniques", key, "full_name"))
        if not full_name.found:
            # The rule cites a technique the pinned ATT&CK release does not contain.
            # That is a fact about the rule's currency, and it is reported rather
            # than swallowed.
            yield self.emit(
                ctx, EvidenceKind.RULE_RELIABILITY,
                f"The rule cites ATT&CK technique {tag.split('.', 1)[1].upper()}, which is not "
                "present in the pinned ATT&CK release used here.",
                [Assertion(subject="alert.rule.tags", operator=Operator.CONTAINS, value=tag),
                 Assertion(subject=f"ref.attack.techniques.{key}.full_name",
                           operator=Operator.ABSENT)],
                namespaces=("attack",))
            return

        identifier = ctx.refs.lookup("attack", ("techniques", key, "id")).value
        tactic_names = ctx.refs.lookup("attack", ("techniques", key, "tactic_names")).value or []
        where = f', in the {" and ".join(tactic_names)} tactic' if tactic_names else ""
        statement, quoted = fit(
            f'The rule tags this activity as ATT&CK technique {identifier}, "',
            str(full_name.value), f'"{where}.')

        yield self.emit(ctx, EvidenceKind.TECHNIQUE, statement, [
            Assertion(subject="alert.rule.tags", operator=Operator.CONTAINS, value=tag),
            Assertion(subject=f"ref.attack.techniques.{key}.full_name",
                      operator=Operator.CONTAINS, value=quoted),
        ], namespaces=("attack",))

    def _tactic(self, ctx, tag: str, key: str) -> Iterator[EvidenceCandidate]:
        name = ctx.refs.lookup("attack", ("tactics", key, "name"))
        identifier = ctx.refs.lookup("attack", ("tactics", key, "id"))
        if not name.found:
            return
        yield self.emit(
            ctx, EvidenceKind.TECHNIQUE,
            f'The rule declares this activity as belonging to the ATT&CK "{name.value}" tactic'
            f'{f" ({identifier.value})" if identifier.found else ""}.',
            [Assertion(subject="alert.rule.tags", operator=Operator.CONTAINS, value=tag),
             Assertion(subject=f"ref.attack.tactics.{key}.name",
                       operator=Operator.EQUALS, value=str(name.value))],
            namespaces=("attack",))

    def _software(self, ctx, tag: str, key: str) -> Iterator[EvidenceCandidate]:
        name = ctx.refs.lookup("attack", ("software", key, "name"))
        identifier = ctx.refs.lookup("attack", ("software", key, "id"))
        if not name.found:
            return
        yield self.emit(
            ctx, EvidenceKind.TECHNIQUE,
            f'The rule associates this activity with the tool "{name.value}" '
            f'(ATT&CK {identifier.value if identifier.found else key}).',
            [Assertion(subject="alert.rule.tags", operator=Operator.CONTAINS, value=tag),
             Assertion(subject=f"ref.attack.software.{key}.name",
                       operator=Operator.EQUALS, value=str(name.value))],
            namespaces=("attack",))
