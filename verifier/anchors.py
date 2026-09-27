"""Rule V2 (anchor grounding) and rule V6 (unengaged citations) of docs/verifier-spec.md.

An ANCHOR is a span of a claim that names a specific, checkable value: a quoted string, a
path, an account, a number. V2 requires every anchor in a claim to be found in the statements
of the items that claim cites - the words the model was shown - and nowhere else (rule R5:
the cited items are the claim's complete basis).

EXTRACTION
----------
Table A's classes run in declared order. Each match is recorded and then MASKED - replaced by
NUL characters of the same length - so a later class cannot find the same value again: the
path `C:\\Tools\\x.exe` is one `path` anchor, not also a `filename` and a `switch`. NUL is not
a word character, so the patterns' word-boundary look-arounds treat a masked span as a gap.

For a `quoted` anchor the value is the text INSIDE the quotes; the whole quotation, marks
included, is masked. The quoted spans are also returned, because rule V3 exempts a judgement
word that sits inside a quotation.

MATCHING
--------
Normalisations N1-N4 apply to both sides, N5 to the anchor only. Then:
  - a `number` is grounded if it equals, AS A NUMBER, a number anchor extracted the same way
    from the cited statements, so `1` is not found inside `12` and `4,559` equals `4559`;
  - an `evidence_id` is grounded if it is one of the claim's own citations;
  - anything else is grounded if its normalised text is a substring of the normalised
    statements.

Nothing here decides whether a claim is supported. It reports anchors and whether each was
found; verifier.claims combines that with V1, V3 and V4.
"""

from __future__ import annotations

import re
from decimal import Decimal, InvalidOperation
from typing import NamedTuple, Sequence

from verifier import tables

MASK = "\x00"

_BACKSLASH_RUN = re.compile(r"\\+")
_DIGIT_COMMA = re.compile(r"(?<=\d),(?=\d)")
_WHITESPACE = re.compile(r"\s+")


class Anchor(NamedTuple):
    order: str          # A1..A12
    cls: str            # the class name from Table A
    text: str           # the value as written in the claim (quoted: without the quote marks)
    start: int          # span of the WHOLE match in the statement, quote marks included
    end: int


class AnchorCheck(NamedTuple):
    cls: str
    text: str
    grounded: bool


class V2Result(NamedTuple):
    ok: bool                              # every anchor grounded (vacuously true if none)
    anchored: bool                        # the claim had at least one anchor
    anchors: tuple[AnchorCheck, ...]
    quoted_spans: tuple[tuple[int, int], ...]
    unengaged: tuple[str, ...]            # V6: cited ids that no grounded anchor was found in


# --------------------------------------------------------------------------- #
# Normalisation
# --------------------------------------------------------------------------- #

def normalise(text: str) -> str:
    """N1 case fold, N2 collapse whitespace, N3 collapse backslash runs, N4 digit commas."""
    text = text.casefold()
    text = _BACKSLASH_RUN.sub(lambda _: "\\", text)
    text = _DIGIT_COMMA.sub("", text)
    return _WHITESPACE.sub(" ", text).strip()


def strip_trailing(text: str) -> str:
    """N5: trailing punctuation that a sentence, not the value, put there."""
    return text.rstrip(tables.TRAILING_STRIP)


def as_number(text: str) -> Decimal | None:
    try:
        return Decimal(_DIGIT_COMMA.sub("", text))
    except InvalidOperation:
        return None


# --------------------------------------------------------------------------- #
# Extraction
# --------------------------------------------------------------------------- #

def _value(cls: str, match: re.Match[str]) -> str:
    if cls == "quoted":
        return next(group for group in match.groups() if group is not None)
    return match.group(0)


def extract(statement: str) -> list[Anchor]:
    """Every anchor in a statement, in extraction order then position."""
    working = statement
    anchors: list[Anchor] = []
    for order, cls, pattern in tables.COMPILED_ANCHORS:
        for match in pattern.finditer(working):
            value = strip_trailing(_value(cls, match)).strip()
            start, end = match.span()
            working = working[:start] + MASK * (end - start) + working[end:]
            if value:
                anchors.append(Anchor(order, cls, value, start, end))
    return anchors


def quoted_spans(anchors: Sequence[Anchor]) -> tuple[tuple[int, int], ...]:
    return tuple((a.start, a.end) for a in anchors if a.cls == "quoted")


# --------------------------------------------------------------------------- #
# Grounding
# --------------------------------------------------------------------------- #

def _numbers_in(text: str) -> set[Decimal]:
    return {n for a in extract(text) if a.cls == "number"
            if (n := as_number(a.text)) is not None}


def grounded_in(anchor: Anchor, statements: Sequence[str], cites: Sequence[str]) -> bool:
    if anchor.cls == "evidence_id":
        return anchor.text.upper() in {c.upper() for c in cites}
    joined = "\n".join(statements)
    if anchor.cls == "number":
        value = as_number(anchor.text)
        return value is not None and value in _numbers_in(joined)
    needle = normalise(anchor.text)
    return bool(needle) and needle in normalise(joined)


def check(statement: str, cited: Sequence[tuple[str, str]]) -> V2Result:
    """V2 and V6 for one claim.

    `cited` is the claim's citations as (evidence_id, item statement) pairs, in citation order.
    """
    cites = [eid for eid, _ in cited]
    statements = [text for _, text in cited]
    anchors = extract(statement)
    checks = tuple(AnchorCheck(a.cls, a.text, grounded_in(a, statements, cites)) for a in anchors)

    # V6: which cited items did at least one grounded, value-bearing anchor land in?
    value_anchors = [a for a, c in zip(anchors, checks) if c.grounded and a.cls != "evidence_id"]
    unengaged = tuple(eid for eid, text in cited
                      if not any(grounded_in(a, [text], cites) for a in value_anchors))

    return V2Result(ok=all(c.grounded for c in checks), anchored=bool(anchors),
                    anchors=checks, quoted_spans=quoted_spans(anchors), unengaged=unengaged)
