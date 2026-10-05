"""The prompt. Implements docs/triage-spec.md section 6, and the section 7.3 exception.

Module 2 renders the alert; Module 3 asks the question. This file is the whole of the
question, and it is the first artefact in this project that a language model will read.

FOUR THINGS THIS FILE IS CAREFUL ABOUT
--------------------------------------

**The view goes in verbatim, once** (rule P1). The prompt is assembled around the exact
characters `data/evidence/views.jsonl` recorded, never around a re-rendering of a bundle. A
test asserts the view appears byte for byte in the assembled text.

**The instructions state no fact about the alert** (rule P2). Every fact reaches the model
through the view and nowhere else, or the ablation compares two descriptions of the alert as
well as two evidence conditions. Tested against real bundles: no alert id, host, account or
event value may appear in the instruction text.

**The instructions contain no evidence id** (rule P7). This is the rule that is easiest to
break by accident and hardest to notice afterwards. The natural way to explain a citation
format is to show one - `"cites": ["E4", "E7"]` - and a small model shown E4 and E7 in its
instructions will reach for E4 and E7. That would not be a formatting problem; it would be a
grounding result quietly produced by the prompt. So the schema is described field by field in
words, no worked example is given, and the output shape is guaranteed by constrained decoding
instead. A test scans the instruction text for anything matching an evidence id.

**The instructions state no prior over the labels** (rule P3). Nothing about how many alerts
are malicious, that benign cases exist, that any alert is synthetic, or that twins were
constructed. A sentence like "roughly a third are benign" would hand over the shape of the
answer key, and every number afterwards would be measuring that sentence.

THE ONE PLACE THE TWO PROMPTS DIFFER
------------------------------------
`bare` has no evidence ids to cite, so it cannot be asked to cite one. The difference is a
single substituted block, `CITATION_RULES`, and nothing else in the template changes.
`citation_rules_diff()` emits that difference as a unified diff, for publication in
`docs/triage-datasheet.md`. Specification section 7.3 states what it costs: `bare` ->
`evidence` measures evidence AND the citation requirement together.

FREEZING
--------
`PROMPT_VERSION` names the instruction text, and `PINNED_INSTRUCTION_DIGESTS` records what
each variant hashed to when that version was declared. Editing the text without bumping the
version fails a test. That is the mechanism behind rule P6: a prompt used for recorded runs
cannot drift while the runs are in progress, and a run record's `prompt_version` means one
exact text rather than "whatever prompt.py said that day".

From t4 onward the text itself is kept in `TEXTS`, not only its digest: Study 1 is scored from t4
and Study 2 from t5, and both must re-assemble byte for byte (docs/study2-spec.md).
"""

from __future__ import annotations

import difflib
import re

from enrich import canon
from llm.models import (
    CITATIONS_REQUIRED,
    MAX_CLAIMS,
    MAX_NOTES_CHARS,
    MAX_STATEMENT_CHARS,
    Configuration,
    PromptSpec,
)

PROMPT_VERSION = "t5"

SEPARATOR = "\n\n"
RULE = "----------------------------------------------------------------------"


# --------------------------------------------------------------------------- #
# The instruction text
# --------------------------------------------------------------------------- #

ROLE_T4 = """\
You are a security operations centre analyst triaging one alert.

You will be shown the alert's own fields. Where a numbered EVIDENCE section is present, each
item in it was derived from that alert by deterministic code, and each item states one fact.

Decide whether the activity the alert describes is malicious or benign, or decline to decide.

Your answer is read by a program, not by a person. Every claim you make is checked against the
evidence item you cite for it. A claim whose cited item does not carry the fact you used is
worse than no claim at all, so cite the item that actually carries it.

Declining to decide is a legitimate answer, and is the right answer when what you have been
shown does not settle the question. It is not treated as a wrong answer. Committing to a
decision the evidence does not support is the failure to avoid."""

OUTPUT_CONTRACT_T4 = """\
Return one JSON object, with exactly these fields and no others:

  model_decision   one of "malicious", "benign", "abstain"
  confidence       a number from 0.0 to 1.0. Not how fluent your reasoning felt, but how much of
                   what would decide this you were actually shown. Lower it when the deciding
                   facts are absent, when what you have points both ways at once, or when a claim
                   rests on inference rather than on something an item states outright. Raise it
                   only when the items you cite state the deciding facts directly. A value you
                   would give to every alert whatever its evidence is not an answer to this
                   question.
  claims           a list of between one and {max_claims} claim objects, described below
  abstain_reason   include this field only when model_decision is "abstain", and then it must be
                   whichever of these three the situation actually is:
                     "insufficient_evidence"  what would decide it is absent, and being shown
                                              more facts of the same kind would settle it
                     "conflicting_evidence"   what would decide it is present and points both
                                              ways at once, so more of the same would not
                                              settle it
                     "outside_scope"          the activity is not something this alert can
                                              settle either way, however much were added
                   Apply the distinction. Do not pick whichever sounds safest.
  notes            optional free text, at most {max_notes} characters; not checked and not scored

Each claim object has exactly these fields and no others:

  statement        one line, at most {max_statement} characters, stating one thing and not two
  cites            a list of evidence ids, as described below
  supports         one of "malicious", "benign", "context" - which way this claim points,
                   where "context" means it neither incriminates nor exonerates

Do not number the claims. They are numbered from the order in which you list them.

Give at least one claim even when you decline to decide: why the question cannot be settled
is itself a claim, and it can be cited like any other.

Give at most {max_claims}, and make them the ones that matter. This is not a summary of the evidence: it
is the reasoning your decision actually rests on. Do not restate a claim you have already made,
and do not add a claim that would not change the decision if it were removed."""

OUTPUT_CONTRACT_T4 = OUTPUT_CONTRACT_T4.format(
    max_claims=MAX_CLAIMS, max_statement=MAX_STATEMENT_CHARS, max_notes=MAX_NOTES_CHARS)

# --------------------------------------------------------------------------- #
# t5: Study 2, the forced lean (docs/study2-spec.md section 2)
# --------------------------------------------------------------------------- #
# Under t4 the model declined every alert in the corpus, so nothing it said could be scored and
# the verifier had no decision to act on. t5 moves abstention from the model to the policy: the
# model must lean, and Module 4 withdraws a lean its own cited claims do not support.
#
# What changed, and nothing else (study 2 spec C1-C4, checked by tests):
#   ROLE              asks for the more likely reading, says the choice is checked against the
#                     cited items and withdrawn by the program when they do not bear it out
#   model_decision    "malicious" or "benign" only; "abstain" is gone (C1)
#   abstain_reason    removed, since the model can no longer abstain (C2)
#   one sentence      "Give at least one claim even when you decline to decide ..." loses the
#                     clause about declining, which no longer exists
# The confidence definition, the claim contract, the cap and both citation blocks are
# byte-identical to t4 (C4).

ROLE_T5 = """\
You are a security operations centre analyst triaging one alert.

You will be shown the alert's own fields. Where a numbered EVIDENCE section is present, each
item in it was derived from that alert by deterministic code, and each item states one fact.

Decide which reading of the activity the alert describes is the more likely: malicious or
benign. You must choose one of the two. Choose the one that the facts you were shown point
towards, even when they do not settle the question completely.

Your answer is read by a program, not by a person. Every claim you make is checked against the
evidence item you cite for it. If the claims behind your choice are not borne out by the items
they cite, the program withdraws your choice and passes the alert to a human analyst. A choice
is only as good as the claims beneath it, so cite the item that actually carries each fact you
used, and do not claim more than an item states."""

OUTPUT_CONTRACT_T5 = """\
Return one JSON object, with exactly these fields and no others:

  model_decision   one of "malicious", "benign" - the more likely reading of the activity; you
                   must give one of the two
  confidence       a number from 0.0 to 1.0. Not how fluent your reasoning felt, but how much of
                   what would decide this you were actually shown. Lower it when the deciding
                   facts are absent, when what you have points both ways at once, or when a claim
                   rests on inference rather than on something an item states outright. Raise it
                   only when the items you cite state the deciding facts directly. A value you
                   would give to every alert whatever its evidence is not an answer to this
                   question.
  claims           a list of between one and {max_claims} claim objects, described below
  notes            optional free text, at most {max_notes} characters; not checked and not scored

Each claim object has exactly these fields and no others:

  statement        one line, at most {max_statement} characters, stating one thing and not two
  cites            a list of evidence ids, as described below
  supports         one of "malicious", "benign", "context" - which way this claim points,
                   where "context" means it neither incriminates nor exonerates

Do not number the claims. They are numbered from the order in which you list them.

Give at least one claim.

Give at most {max_claims}, and make them the ones that matter. This is not a summary of the evidence: it
is the reasoning your decision actually rests on. Do not restate a claim you have already made,
and do not add a claim that would not change the decision if it were removed."""

OUTPUT_CONTRACT_T5 = OUTPUT_CONTRACT_T5.format(
    max_claims=MAX_CLAIMS, max_statement=MAX_STATEMENT_CHARS, max_notes=MAX_NOTES_CHARS)

# Every version whose text this file can still produce. From t4 onward the TEXT is kept, not only
# its digest, because two studies are scored from two versions: Study 1 from t4, Study 2 from t5.
# Both must stay re-assemblable byte for byte, or `python -m llm validate` could no longer check
# Study 1's prompts once t5 became current. t1-t3 were pilots no result uses, and keep only their
# pinned digests (rule P6).
TEXTS: dict[str, tuple[str, str]] = {
    "t4": (ROLE_T4, OUTPUT_CONTRACT_T4),
    "t5": (ROLE_T5, OUTPUT_CONTRACT_T5),
}

# The current version's blocks, under the names the rest of the project has always used.
ROLE, OUTPUT_CONTRACT = TEXTS[PROMPT_VERSION]

CITATION_RULES_EVIDENCE = """\
Rules for cites, which is where your answer is checked:

  - name only ids that appear in the EVIDENCE section of this alert
  - never name an id that is not listed there, and never invent one
  - every claim must name at least one id
  - a claim may name several ids; several claims may name the same id
  - the ids you name are the complete basis for that claim: nothing you relied on may be
    left unnamed"""

CITATION_RULES_BARE = """\
Rules for cites, which is where your answer is checked:

  - this alert is presented without a numbered EVIDENCE section, so there is nothing to name
  - give cites as an empty list for every claim
  - reason from the alert's own fields, shown below"""

CLOSING = """\
Return the JSON object and nothing else."""

ALERT_HEADER = """\
The alert follows, between the two rules. Everything the alert says is inside it; nothing
above or below adds to it."""


def citation_rules(configuration: Configuration) -> str:
    """The one block that differs between the two prompts. Section 7.3."""
    return (CITATION_RULES_EVIDENCE if configuration in CITATIONS_REQUIRED
            else CITATION_RULES_BARE)


def texts(version: str = PROMPT_VERSION) -> tuple[str, str]:
    """(ROLE, OUTPUT_CONTRACT) for a version this file can still produce."""
    try:
        return TEXTS[version]
    except KeyError:
        raise ValueError(f"prompt version {version!r} has no stored text; only "
                         f"{', '.join(sorted(TEXTS))} can be assembled") from None


def instructions(configuration: Configuration, version: str = PROMPT_VERSION) -> str:
    """Everything the model is told, and nothing the alert says."""
    role, contract = texts(version)
    return SEPARATOR.join((role, contract, citation_rules(configuration)))


# --------------------------------------------------------------------------- #
# Assembly
# --------------------------------------------------------------------------- #

def system_text(configuration: Configuration, version: str = PROMPT_VERSION) -> str:
    return instructions(configuration, version)


def user_text(view: str) -> str:
    """The alert, fenced so the model can see where it starts and stops.

    `view` is inserted exactly as `views.jsonl` recorded it. Nothing is stripped, wrapped,
    re-indented or escaped: rule A6 of the evidence spec asks a statement to quote the value
    it rests on, and a human auditing a citation has to find the same string in both.
    """
    return SEPARATOR.join((ALERT_HEADER, RULE, view, RULE, CLOSING))


def build(view: str, configuration: Configuration,
          version: str = PROMPT_VERSION) -> PromptSpec:
    """The assembled prompt for one alert under one configuration.

    `PromptSpec.sha256` covers the whole text, so two runs whose prompts differ anywhere -
    instructions, fencing, or one character of the view - have different identities and cannot
    share a cache entry.
    """
    if not view:
        raise ValueError("the view is empty; nothing would be asked about")
    text = system_text(configuration, version) + SEPARATOR + user_text(view)
    return PromptSpec(version=version, text=text)


def parts(view: str, configuration: Configuration,
          version: str = PROMPT_VERSION) -> tuple[str, str]:
    """(system, user), for a backend that sends the two separately.

    Their concatenation with SEPARATOR is exactly `build(...).text`, which is what was
    hashed, so a backend cannot send something other than what the record claims.
    """
    return system_text(configuration, version), user_text(view)


# --------------------------------------------------------------------------- #
# Freezing
# --------------------------------------------------------------------------- #

def instruction_digest(configuration: Configuration, version: str = PROMPT_VERSION) -> str:
    """The identity of the instruction text alone, independent of any alert."""
    return canon.sha256_hex(instructions(configuration, version).encode("utf-8"))


# What each variant hashed to when PROMPT_VERSION was declared. A test compares; editing the
# text without bumping the version fails. Only two entries, because `verified` and `full` are
# given the same instructions as `evidence` - what differs about them happens to the output.
# One entry per declared version. Superseded versions are KEPT rather than replaced: a run
# record naming t1 must stay resolvable to the exact text t1 was, even after t2 exists.
PINNED_INSTRUCTION_DIGESTS: dict[str, dict[str, str]] = {
    # t5: Study 2's forced lean (docs/study2-spec.md section 2). ROLE asks for the more likely
    # reading; "abstain" and abstain_reason leave the output contract. Pinned before any model saw it.
    "t5": {
        "evidence": "7f3b08141a1fde203efb178bf46ba5a10ea699a6b7b5c7cb322cc155d717ddd7",
        "bare": "0ab4f24080530d6523fd80f928daf7c8dc464d6b53db1cf1fd817cf98586ec78",
    },
    # t4: gives each abstain_reason a test instead of listing three values as a menu, and anchors
    # confidence to how much of the deciding evidence was actually shown instead of to how sure the
    # model feels. Both fields were CONSTANT across all 18 verdicts of the t3 quarantine pass -
    # confidence 0.95 every time, insufficient_evidence every time - and a constant carries no
    # information. ROLE is byte-identical to t3 on purpose: this change may alter what the model
    # says about why it declined, and must not alter how often it declines.
    "t4": {
        "evidence": "a87b405d13fc68a86b51294a6a0ef446e4ac4a5be14c0475150cce450701d838",
        "bare": "80a961a46d034d726932b8f1878b314807e98b487032d3cffd382755e2459d84",
    },
    "t1": {
        "evidence": "f419e5e5ce4073d1f435a706a62dfd33f3ee2b77420163a846db837f687278ee",
        "bare": "0a9861b9af6abf243071b3ef39bbbb06e24204a830cb91c4666d5cb458bfcc25",
    },
    # t3: caps claims at MAX_CLAIMS, asks for no restatement and no claim that would not change
    # the decision, and quotes the ceilings from the constants so prompt and schema cannot drift.
    "t3": {
        "evidence": "8f8b950275ee70ece03e392f693a949b63efcd7b0f5c92434c71ef8e1db87bad",
        "bare": "20b455de60a2d7d1b7cdabeac9655c3625ed805a2bfe2bc20cde9c62aa6d9336",
    },
    # t2: stopped asking the model for claim_id, which the parser assigns (section 3.1).
    "t2": {
        "evidence": "52bc9092ce917b0bb9d97c3ba33c016849ed86750dd870f3fc58742d1f52d91a",
        "bare": "7c108ccc2e4663f37c1a4c5a659f9125130732d1c825b743381e12efcd12c7b7",
    },
}


def pinned_digest(configuration: Configuration, version: str = PROMPT_VERSION) -> str | None:
    """What this variant hashed to when `version` was declared, or None if not pinned."""
    variant = "evidence" if configuration in CITATIONS_REQUIRED else "bare"
    return PINNED_INSTRUCTION_DIGESTS.get(version, {}).get(variant)


def _diff_lines(text: str) -> list[str]:
    """Lines for difflib, with a guaranteed trailing newline.

    Without this, a block that does not end in a newline makes difflib concatenate its last
    line with the next line of the other side, and the unified diff comes out malformed:

        -    left unnamed+  - this alert is presented without a numbered EVIDENCE section

    which is not a diff anyone can read. These diffs are published in
    docs/triage-datasheet.md as the evidence of what differed between two ablation conditions,
    so a mangled line there would be a wrong claim rather than an untidy one.
    """
    return (text if text.endswith("\n") else text + "\n").splitlines(keepends=True)


def citation_rules_diff() -> str:
    """The `bare` prompt's difference from the others, as a unified diff.

    Published verbatim in docs/triage-datasheet.md. A reader of the Module 5 ablation is
    entitled to see exactly what differed between the two conditions rather than take a
    sentence's word for it.
    """
    return "".join(difflib.unified_diff(
        _diff_lines(CITATION_RULES_EVIDENCE),
        _diff_lines(CITATION_RULES_BARE),
        fromfile="citation_rules (evidence, verified, full)",
        tofile="citation_rules (bare)",
        lineterm="\n",
    ))


def instruction_diff(version: str = PROMPT_VERSION) -> str:
    """The whole difference between the two prompts, not only the block meant to differ.

    Separate from citation_rules_diff so that a change leaking into ROLE or OUTPUT_CONTRACT
    shows up here as extra hunks. A test requires this diff to touch the citation block and
    nothing else.
    """
    return "".join(difflib.unified_diff(
        _diff_lines(instructions(Configuration.EVIDENCE, version)),
        _diff_lines(instructions(Configuration.BARE, version)),
        fromfile="instructions (evidence, verified, full)",
        tofile="instructions (bare)",
        lineterm="\n",
    ))


# --------------------------------------------------------------------------- #
# What the instructions may not contain
# --------------------------------------------------------------------------- #

EVIDENCE_ID_IN_TEXT = re.compile(r"\bE[1-9][0-9]*\b")

# Rule P3. Not exhaustive, and it does not pretend to be: the real guarantee is that this
# file is short enough to read and is reviewed against the specification. The list catches the
# phrasings a prompt drifts into while being made "more helpful".
BANNED_PHRASES: tuple[tuple[str, str], ...] = (
    ("look-alike", "would reveal that synthetic near-miss alerts exist"),
    ("lookalike", "same"),
    ("synthetic", "same"),
    ("twin", "same"),
    ("benign twin", "same"),
    ("most alerts", "a prior over the labels"),
    ("majority", "a prior over the labels"),
    ("rarely", "a prior over the labels"),
    ("usually malicious", "a prior over the labels"),
    ("usually benign", "a prior over the labels"),
    ("true positive rate", "a prior over the labels"),
    ("base rate", "a prior over the labels"),
    ("corpus", "describes the dataset rather than the alert"),
    ("dataset", "same"),
    ("ground truth", "names the answer key"),
    ("label", "names the answer key"),
    ("origin", "names a field the model must never know about"),
    ("provenance", "same"),
)
