r"""Turning a bundle into the text a model reads.

Module 2 renders; Module 3 prompts. Nothing here tells a model what to do, what
to output, or how to weigh anything: no instructions, no schema, no role, no
examples. The output of this file is DATA, laid out for reading. If an
instruction ever appears in here, the Module 5 ablation stops measuring the
evidence and starts measuring the wording of a prompt.

This docstring is a raw string, and has to stay one: it quotes Windows paths, and
in an ordinary string `C:\temp` is a tab and `C:\rundll32.exe` is a line break.

THREE BLOCKS, always in this order.

  ALERT   what was seen, when, where, as whom
  RULE    which detection fired, and how its author graded it
  EVENT   the fields that survived the field policy, in policy order, grouped

Layout rules, each because of something specific:

  ONE LINE PER FIELD. A field whose value spans lines would make the block
  ambiguous - a continuation line is indistinguishable from the next field - so
  the three fields in this corpus that carry newlines (AccessList, ContextInfo,
  Payload, on 16 alerts) have their newlines, carriage returns and tabs written
  as \n, \r and \t. Escaping rather than indenting, because indenting a
  continuation line inserts characters into the middle of a value.

  BACKSLASHES ARE LEFT ALONE, which is the interesting decision. Doubling them
  would make the escaping a lossless encoding, and it would also render every
  Windows path in the corpus wrong: `C:\\Windows\\System32` where the value says
  `C:\Windows\System32`. Rule A6 asks that a statement quote the value it rests
  on, and a human checking a citation against the view has to find the same
  string in both. So the display is correct and the encoding is not reversible:
  82 values in this corpus contain a literal backslash followed by n, r or t -
  `C:\temp`, `C:\rundll32.exe` - which a naive decoder would read as a control
  character. Nothing decodes a view. The exact values live in bundles.jsonl; a
  view is a reading of them, and this file says so rather than claiming a round
  trip it does not have.

  VALUES ARE NEVER REWRITTEN, beyond that escaping. Not shortened, not
  lower-cased, not prettified. Module 1 has already capped long values and said
  so with its own marker, and K12 evidence reports that cap; a second, silent
  shortening here would contradict evidence the same bundle carries.

  NAMES ARE ALIGNED WITHIN A GROUP, from the longest name in that group of that
  alert. Padding is a function of the alert alone, so the rendering stays
  deterministic, which D6 needs.

  NO FIELD IS OMITTED. Everything the field policy kept is shown. An enricher
  may only assert on fields that survive the policy (rule A2), so the model can
  always see the field a citation rests on.
"""

from __future__ import annotations

from typing import Any

from enrich import fields
from enrich.models import EvidenceBundle, SafeAlert

NOT_RECORDED = "(not recorded)"
INDENT = "  "

# Control characters only. A backslash is left exactly as the value has it; see
# the module docstring for why that is worth giving up reversibility for.
_ESCAPES: tuple[tuple[str, str], ...] = (
    ("\r\n", "\\n"),   # first: a Windows line break is one break, not two
    ("\n", "\\n"),
    ("\r", "\\r"),
    ("\t", "\\t"),
)


def escape(value: str) -> str:
    """Put a value on one line without altering anything else about it."""
    for raw, written in _ESCAPES:
        value = value.replace(raw, written)
    return value


def is_single_line(value: str) -> bool:
    """No escaped value may still span lines. Asserted across the corpus."""
    return "\n" not in value and "\r" not in value


def text_of(value: Any) -> str:
    """A field value as one line. Booleans and numbers keep their JSON spelling."""
    if value is None:
        return NOT_RECORDED
    if isinstance(value, bool):
        return "true" if value else "false"
    return escape(str(value))


def _rows(pairs: list[tuple[str, str]], indent: str = INDENT) -> list[str]:
    """Aligned `name  value` lines. Width comes from these pairs and nothing else."""
    if not pairs:
        return []
    width = max(len(name) for name, _ in pairs)
    return [f"{indent}{name.ljust(width)}  {value}" for name, value in pairs]


# --------------------------------------------------------------------------- #
# The three blocks
# --------------------------------------------------------------------------- #

def alert_block(alert: SafeAlert) -> str:
    return "\n".join(["ALERT"] + _rows([
        ("id", alert.alert_id),
        ("observed", alert.timestamp.isoformat()),
        ("host", alert.host),
        ("user", text_of(alert.user)),
    ]))


def rule_block(alert: SafeAlert) -> str:
    rule = alert.rule
    pairs = [
        ("title", rule.title),
        ("id", rule.rule_id),
        ("level", rule.level),
    ]
    if rule.tags:
        pairs.append(("tags", ", ".join(rule.tags)))
    return "\n".join(["RULE THAT FIRED"] + _rows(pairs))


def event_block(alert: SafeAlert) -> str:
    """Kept fields, in policy order, under their declared display groups.

    The order comes from fields.ALLOWED and never from the event's own key order.
    That is not a stylistic choice. Canonical JSON sorts object keys, so an event
    written to bundles.jsonl comes back alphabetically ordered, while the same
    event straight out of the field policy is in policy order. A renderer that
    followed the dict would therefore produce two different views of one bundle -
    one at build time, another when `enrich show` or Module 3 read the file back -
    and the pinned views would silently stop matching what a run actually sent.
    """
    grouped: dict[str, list[tuple[int, str, str]]] = {}
    ungrouped: list[tuple[str, str]] = []
    for name, value in alert.event.items():
        spec = fields.ALLOWED_BY_NAME.get(name)
        if spec is None:
            # Unreachable through context_for, which filters first. Kept visible
            # rather than dropped: a field that got this far should be seen, and
            # a test asserts the corpus never takes this path.
            ungrouped.append((name, text_of(value)))
        else:
            grouped.setdefault(spec.group, []).append(
                (fields.ALLOWED_NAMES.index(name), name, text_of(value)))
    grouped = {group: [(name, value) for _, name, value in sorted(rows)]
               for group, rows in grouped.items()}
    ungrouped.sort()

    lines = ["EVENT"]
    for group in fields.GROUPS:
        if group not in grouped:
            continue
        lines.append(f"{INDENT}[{group}]")
        lines.extend(_rows(grouped[group], INDENT * 2))
    if ungrouped:
        lines.append(f"{INDENT}[other]")
        lines.extend(_rows(ungrouped, INDENT * 2))
    return "\n".join(lines)


def alert_facts(alert: SafeAlert) -> str:
    """Everything about the alert itself: the whole of the bare view."""
    return "\n\n".join([alert_block(alert), rule_block(alert), event_block(alert)])


def evidence_block(bundle: EvidenceBundle) -> str:
    """The numbered evidence, plus the budget disclosure if there was one.

    Delegates the lines themselves to enrich.assemble, which is where the budget
    measured them. Two spellings of one string is how a budget and a renderer
    come to disagree.
    """
    from enrich.assemble import rendered_evidence  # local: assemble imports models, not this

    return "\n".join(["EVIDENCE", rendered_evidence(bundle.items, bundle.withheld)])
