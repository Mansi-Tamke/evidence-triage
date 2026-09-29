"""The four declared tables of docs/verifier-spec.md, as code, and their pinned digest.

    Table A      anchor classes, in extraction order          (rule V2)
    Table A-ext  file extensions the `filename` class knows   (rule V2)
    Table J      judgement terms, by family                   (rule V3)
    Table K      which evidence kinds may license a direction (rule V4)

Nothing in this file decides anything. It is data, and the functions that use it live in the
modules for V2-V4. Keeping the data apart is what makes rule X3 possible: the tables are
hashed in canonical form, the digest is pinned per specification version, and a test fails if
anyone edits a table without declaring a new version. That is the same mechanism prompt rule
P6 uses to freeze the prompt, and for the same reason: after the freeze of rule T5, "the
tables" must name one exact content, not whatever this file happened to say that day.

A second test reads the tables back out of docs/verifier-spec.md and compares them with the
ones here, so the specification and the code cannot quietly disagree.

WHY THE PATTERNS ARE HERE AND NOT IN THE EXTRACTOR
--------------------------------------------------
A regular expression IS the definition of an anchor class. If the patterns lived beside the
extraction loop, a change to what counts as an anchor would not move the pinned digest, and
the freeze would cover the table's labels while leaving its meaning free to drift.
"""

from __future__ import annotations

import re
from typing import Any

from enrich.canon import digest
from enrich.models import EvidenceKind

TABLES_VERSION = "1.7"          # the verifier spec version these tables belong to

# --------------------------------------------------------------------------- #
# Table A-ext - file extensions recognised by anchor class A9
# --------------------------------------------------------------------------- #

FILE_EXTENSIONS: tuple[str, ...] = (
    "exe", "dll", "sys", "drv", "ocx", "cpl", "scr", "com", "ps1", "psm1",
    "psd1", "bat", "cmd", "vbs", "vbe", "js", "jse", "wsf", "hta", "msi",
    "msu", "msp", "lnk", "inf", "reg", "zip", "rar", "7z", "cab", "iso",
    "img", "dmp", "doc", "docx", "docm", "xls", "xlsx", "xlsm", "ppt", "pptx",
    "pdf", "rtf", "txt", "log", "csv", "json", "xml", "ini", "dat", "tmp",
)

_EXT = "|".join(sorted(FILE_EXTENSIONS, key=lambda e: (-len(e), e)))

# --------------------------------------------------------------------------- #
# Table A - anchor classes, in extraction order
# --------------------------------------------------------------------------- #
# Each entry: (order, class name, pattern). All are compiled case-insensitive except where a
# case matters to the shape (A5, A8, A11 are written in their canonical case and compiled
# with IGNORECASE too, because a claim may lower-case them and they are matched folded, N1).
#
# A1 has four alternatives. The straight single quote is the delicate one: English uses the
# same character as an apostrophe, so an opening ' must follow the start, whitespace or "(",
# and a closing ' must precede the end, whitespace or punctuation. "the rule's 'test' status"
# then yields exactly one anchor, `test`.

ANCHOR_CLASSES: tuple[tuple[str, str, str], ...] = (
    ("A1", "quoted",
     r'"([^"\n]{1,300})"'
     r"|“([^”\n]{1,300})”"
     r"|`([^`\n]{1,300})`"
     r"|(?<![^\s(])'([^'\n]{1,300}?)'(?![^\s.,;:!?)])"),
    ("A2", "url", r"https?://[^\s\"'<>`]+"),
    ("A3", "path", r"(?<![\w\\])(?:[A-Za-z]:\\|\\\\)[^\s\"'`,;]*"),
    ("A4", "account", r"(?<![\w\\.$-])[\w.$-]+\\[\w.$-]+"),
    ("A5", "sid", r"(?<![\w-])S-1-\d+(?:-\d+)+(?![\w-])"),
    ("A6", "ipv4", r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?!\d|\.\d)"),
    ("A7", "hex", r"(?<!\w)0x[0-9A-Fa-f]+(?!\w)"),
    ("A8", "attack_id", r"(?<!\w)(?:TA\d{4}|T\d{4}(?:\.\d{3})?)(?!\w|\.\d)"),
    ("A9", "filename", r"(?<![\w.-])[\w.-]+\.(?:" + _EXT + r")(?![\w-])"),
    ("A10", "switch", r"(?<![\w-])--?[A-Za-z][A-Za-z0-9]*"),
    ("A11", "evidence_id", r"(?<!\w)E\d+(?!\w)"),
    ("A12", "number", r"(?<![\w.,])\d+(?:,\d{3})*(?:\.\d+)?(?![\w]|[.,]\d)"),
)

ANCHOR_FLAGS = re.IGNORECASE

COMPILED_ANCHORS: tuple[tuple[str, str, re.Pattern[str]], ...] = tuple(
    (order, name, re.compile(pattern, ANCHOR_FLAGS)) for order, name, pattern in ANCHOR_CLASSES)

# Normalisation N5: characters stripped from the END of an anchor before matching.
TRAILING_STRIP = ".,;:)"

# --------------------------------------------------------------------------- #
# Table J - judgement terms, by family (rule V3)
# --------------------------------------------------------------------------- #
# Explicit forms, never stems or wildcards: a contract written with a wildcard is where a
# word quietly escapes. Matched as whole words, case-folded. A hyphen is a word boundary here,
# so "non-malicious" and "malicious-looking" both contain `malicious`: negation does not
# exempt a term (rule V3), and neither does a compound.

JUDGEMENT_TERMS: dict[str, tuple[str, ...]] = {
    "malicious": ("malicious", "maliciously", "malice", "malware"),
    "adversary": ("attacker", "attackers", "adversary", "adversaries", "adversarial",
                  "intruder", "intruders", "threat", "threats"),
    "compromise": ("compromise", "compromised", "compromising"),
    "suspicious": ("suspicious", "suspiciously", "suspicion"),
    "anomalous": ("anomalous", "anomaly", "anomalies", "abnormal", "abnormally",
                  "unusual", "unusually", "atypical"),
    "rare": ("rare", "rarely", "uncommon", "uncommonly"),
    "legitimate": ("legitimate", "legitimately", "illegitimate", "legit"),
    "benign": ("benign", "harmless", "innocuous"),
    "normal": ("normal", "normally", "typical", "typically", "routine", "routinely",
               "expected", "ordinary"),
    "common": ("common", "commonly"),
    "safe": ("safe", "safely", "trusted", "trustworthy", "untrusted"),
    "authorised": ("authorised", "authorized", "unauthorised", "unauthorized"),
    "evasive": ("evasion", "evasive", "evade", "evades", "evading", "obfuscate",
                "obfuscated", "obfuscation", "stealth", "stealthy", "conceal",
                "concealed", "concealment", "disguise", "disguised"),
}

# form -> family, built once. A form in two families would make "same family" ambiguous,
# so construction refuses it.
TERM_FAMILY: dict[str, str] = {}
for _family, _forms in JUDGEMENT_TERMS.items():
    for _form in _forms:
        if _form in TERM_FAMILY:
            raise ValueError(f"judgement term {_form!r} is in two families")
        TERM_FAMILY[_form] = _family

# The word boundaries are part of the table: they decide what "whole word" means, so they are
# hashed with it (rule X3) rather than left in the pattern where an edit would not show.
JUDGEMENT_BOUNDARY: tuple[str, str] = (r"(?<!\w)", r"(?!\w)")

JUDGEMENT_PATTERN: re.Pattern[str] = re.compile(
    JUDGEMENT_BOUNDARY[0]
    + "(" + "|".join(sorted(TERM_FAMILY, key=lambda t: (-len(t), t))) + ")"
    + JUDGEMENT_BOUNDARY[1],
    re.IGNORECASE)

# Revision 1.5 - a disjunction of the two directions asserts neither.
# "...cannot be confirmed to be malicious or benign" names both possibilities in order to say the
# evidence does not choose between them, which is the reasoning of abstention, not overreach.
# A term from the `malicious` family joined by "or" to a term from the `benign` family, in either
# order, is exempt from V3 as `disjunction`. Deliberately narrow: "not malicious", "no evidence
# of malicious activity" and every other single-direction phrasing are still judgements.
DISJUNCTION_FAMILIES: tuple[str, str] = ("malicious", "benign")

DISJUNCTION_PATTERN: re.Pattern[str] = re.compile(
    JUDGEMENT_BOUNDARY[0]
    + "(?:(?P<m1>" + "|".join(JUDGEMENT_TERMS["malicious"]) + r")\s+or\s+(?P<b1>"
    + "|".join(JUDGEMENT_TERMS["benign"]) + ")"
    + "|(?P<b2>" + "|".join(JUDGEMENT_TERMS["benign"]) + r")\s+or\s+(?P<m2>"
    + "|".join(JUDGEMENT_TERMS["malicious"]) + "))"
    + JUDGEMENT_BOUNDARY[1],
    re.IGNORECASE)

# --------------------------------------------------------------------------- #
# Table K - which evidence kinds may license a direction (rule V4)
# --------------------------------------------------------------------------- #

LICENSES_DIRECTION: dict[str, bool] = {
    EvidenceKind.RULE_INTENT.value: False,        # K1: circular - why the alert exists
    EvidenceKind.RULE_RELIABILITY.value: True,    # K2: the author's own trust in the rule
    EvidenceKind.TECHNIQUE.value: False,          # K3: circular - the author's claim about the rule
    EvidenceKind.PROCESS_IDENTITY.value: True,    # K4: observed activity
    EvidenceKind.PROCESS_LINEAGE.value: True,     # K5
    EvidenceKind.COMMAND_LINE.value: True,        # K6
    EvidenceKind.FILE_PATH.value: True,           # K7
    EvidenceKind.NETWORK_INDICATOR.value: True,   # K8
    EvidenceKind.ACCOUNT_CONTEXT.value: True,     # K9
    EvidenceKind.HOST_CONTEXT.value: True,        # K10
    EvidenceKind.PREVALENCE.value: False,         # K11: widespread across attack scenarios
    EvidenceKind.ABSENCE.value: False,            # K12: an input to abstention, not a direction
}

# --------------------------------------------------------------------------- #
# Rule X3 - the pinned digest
# --------------------------------------------------------------------------- #

def canonical_tables() -> dict[str, Any]:
    """Everything the four tables say, as one JSON-ready value."""
    return {
        "anchor_classes": [{"order": o, "class": n, "pattern": p} for o, n, p in ANCHOR_CLASSES],
        "anchor_flags": "IGNORECASE",
        "trailing_strip": TRAILING_STRIP,
        "file_extensions": list(FILE_EXTENSIONS),
        "judgement_terms": {family: list(forms) for family, forms in JUDGEMENT_TERMS.items()},
        "judgement_boundary": list(JUDGEMENT_BOUNDARY),
        "judgement_flags": "IGNORECASE",
        "disjunction_families": list(DISJUNCTION_FAMILIES),
        "disjunction_pattern": DISJUNCTION_PATTERN.pattern,
        "licenses_direction": dict(LICENSES_DIRECTION),
    }


def tables_sha256() -> str:
    return digest(canonical_tables())


# One entry per specification version, added when that version is declared. Editing a table
# without adding a version here fails tests/test_verifier_tables.py.
PINNED_TABLES_SHA256: dict[str, str] = {
    "1.0": "f1f570256c2b1764e3285da53bc26f68ea0c429e8151027949c328cef9bddfbb",
    "1.1": "a57882e571b43bd57c91ea2be9fc691ae065e177f089cb36304abc93b075948d",   # A6 and A8 accept a sentence-final full stop
    "1.2": "a57882e571b43bd57c91ea2be9fc691ae065e177f089cb36304abc93b075948d",   # unchanged: revision 1.2 changed rule T2 only
    "1.3": "a57882e571b43bd57c91ea2be9fc691ae065e177f089cb36304abc93b075948d",   # unchanged: revision 1.3 replaced the T2 reference
    "1.4": "a57882e571b43bd57c91ea2be9fc691ae065e177f089cb36304abc93b075948d",   # unchanged: revision 1.4 withdrew T3
    "1.5": "e1b9a8b3070cdfa03e59bd4ae5366a74de065f7030f5db76921e2f5f6fc8a5a6",   # V3 disjunction exemption
    "1.6": "e1b9a8b3070cdfa03e59bd4ae5366a74de065f7030f5db76921e2f5f6fc8a5a6",   # FROZEN (rule T5): unchanged from 1.5
    "1.7": "e1b9a8b3070cdfa03e59bd4ae5366a74de065f7030f5db76921e2f5f6fc8a5a6",   # FROZEN, carried forward: P8 wording only
}
