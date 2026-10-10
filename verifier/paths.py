"""Every filesystem path Module 4 reads or writes, declared in one place.

Implements docs/verifier-spec.md section 3 (rules G1-G4).

WHAT MODULE 4 READS (G1)
------------------------
    data/runs/<run_id>/records.jsonl   the verdicts, frozen prompt t4 only
    data/runs/<run_id>/manifest.json   which prompt, model and parameters a run used
    data/evidence/bundles.jsonl        the cited items, their kinds and assertions
    data/evidence/manifest.json        what the bundles must hash to
    data/manifest-enrich.json          the reference files assertions resolve against
    data/alerts/quarantine.json        DEVELOPMENT ONLY - see G3 below

WHAT IS FORBIDDEN (G2)
----------------------
Everything Module 3 is forbidden, imported from llm/paths.py rather than copied, so the two
lists cannot drift apart. Plus the split: a verifier that could tell development alerts from
test alerts could behave differently on them, and Module 4 has no use for it.

THE QUARANTINE (G3)
-------------------
The development command opens quarantine.json to choose which alerts development may look at.
The production pass must not open it at all, so for that pass it joins the forbidden list:
PRODUCTION_FORBIDDEN is what the audit hook checks a real production run against.
"""

from __future__ import annotations

from pathlib import Path

from llm import paths as llm_paths

PROJECT_ROOT = llm_paths.PROJECT_ROOT
DATA = llm_paths.DATA
DOCS = llm_paths.DOCS

relative = llm_paths.relative

# ---------------------------------------------------------------------------
# G1 - what Module 4 reads
# ---------------------------------------------------------------------------

RUNS = llm_paths.RUNS
BUNDLES = llm_paths.BUNDLES
EVIDENCE_MANIFEST = llm_paths.EVIDENCE_MANIFEST
MANIFEST_ENRICH = llm_paths.MANIFEST_ENRICH
QUARANTINE = llm_paths.QUARANTINE

# Records under any other prompt version are pilots (t1-t3) and are never processed.
FROZEN_PROMPT_VERSION = "t4"

# Study 2 (docs/study2-spec.md) runs prompt t5 through this SAME verifier, frozen at spec 1.7:
# section 3 of that spec freezes V1-V4 and P2-P5, so nothing in Module 4 changes except which
# run it is pointed at. Study 1 stays the default everywhere, so every Study 1 command behaves
# exactly as before.
STUDY_PROMPT_VERSIONS: dict[str, str] = {"1": FROZEN_PROMPT_VERSION, "2": "t5"}
PRODUCTION_PROMPT_VERSIONS: tuple[str, ...] = tuple(STUDY_PROMPT_VERSIONS.values())

REQUIRED_INPUTS: tuple[tuple[str, Path], ...] = (
    ("evidence bundles", BUNDLES),
    ("evidence manifest", EVIDENCE_MANIFEST),
    ("reference manifest", MANIFEST_ENRICH),
    ("quarantine set", QUARANTINE),
)

# ---------------------------------------------------------------------------
# G2 - forbidden to every Module 4 command
# ---------------------------------------------------------------------------

SPLIT = llm_paths.SPLIT

FORBIDDEN_INPUTS: tuple[Path, ...] = (*llm_paths.FORBIDDEN_INPUTS, SPLIT)

# G3 - additionally forbidden to the production pass
PRODUCTION_FORBIDDEN: tuple[Path, ...] = (*FORBIDDEN_INPUTS, QUARANTINE)

# Rule X1: field names that must never appear as a KEY in a decision record. Module 3's list,
# plus the two memberships Module 4 must not carry.
FORBIDDEN_FIELD_NAMES: tuple[str, ...] = (
    *llm_paths.FORBIDDEN_FIELD_NAMES,
    "quarantine", "in_quarantine", "split",
)

# ---------------------------------------------------------------------------
# Module 4 outputs
# ---------------------------------------------------------------------------

DECISIONS = DATA / "decisions"          # data/decisions/<run_id>/decisions.jsonl (section 8)
VERIFIER_DATA = DATA / "verifier"       # the T2 reference judgements

VERIFIER_SPEC = DOCS / "verifier-spec.md"
