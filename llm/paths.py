"""Every filesystem path Module 3 reads or writes, declared in one place.

Same discipline as enrich/paths.py, and one rule stricter.

WHAT MODULE 3 READS
-------------------
Only Module 2's pinned output and the quarantine list:

    data/evidence/bundles.jsonl   the bundles, each a SafeAlert plus numbered items
    data/evidence/views.jsonl     the exact text a model is given, with its SHA-256
    data/evidence/manifest.json   what those two files are supposed to hash to
    data/manifest-enrich.json     the reference data Module 2 built from
    data/alerts/quarantine.json   which alerts prompt development may use

WHY THE RAW ALERT FILES ARE FORBIDDEN HERE, THOUGH MODULE 2 NEEDED THEM
-----------------------------------------------------------------------
data/alerts/real.jsonl and data/alerts/lookalike.jsonl carry `origin` and
`provenance`. Module 2 had to read them - it built the bundles from them, through
SafeAlert, which drops both fields. Module 3 has no such need: every alert fact it
uses is already inside a bundle, in the form the model will see.

So Module 3 is forbidden them outright. A look-alike is identified by being in
lookalike.jsonl, and an ablation whose harness could tell real alerts from synthetic
ones - even only in a log line or a cache key - would be one review question away from
worthless. Making the file unreachable is a stronger guarantee than remembering not to
look, and step 3.12 proves it with a runtime audit hook rather than trusting this note.

ONE THING THAT IS NOT QUITE CLEAN, STATED RATHER THAN HIDDEN
------------------------------------------------------------
quarantine.json lists real alerts only, because look-alikes are not eligible for it.
So membership of the quarantine implies `origin == "real"`. That is harmless for
results - no metric is computed over quarantined alerts, so nothing measured can be
biased by it - but it means quarantine.json must never become a prompt input, a cache
key, or a feature of any kind. It is used for one thing: deciding which alerts step
3.11 is allowed to iterate on.

THE SPLIT
---------
data/alerts/split.json does not exist yet and Module 3 does not need it. Prompt
development uses the quarantine; the final batch run at step 3.13 runs every alert and
records a verdict per alert, and Module 5 is what reads the split to decide which of
those verdicts count. Module 3 therefore never branches on dev versus test, which is
the property that lets the same recorded run be scored once, later, by one scorer.
"""

from __future__ import annotations

from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent

DATA = PROJECT_ROOT / "data"
DOCS = PROJECT_ROOT / "docs"

# ---------------------------------------------------------------------------
# Module 2 inputs. Module 3 only ever reads these.
# ---------------------------------------------------------------------------

EVIDENCE = DATA / "evidence"
BUNDLES = EVIDENCE / "bundles.jsonl"
VIEWS = EVIDENCE / "views.jsonl"
EVIDENCE_MANIFEST = EVIDENCE / "manifest.json"
MANIFEST_ENRICH = DATA / "manifest-enrich.json"

# Module 1 partition bookkeeping: which alerts prompt development may use.
QUARANTINE = DATA / "alerts" / "quarantine.json"

# Not needed by Module 3; read by Module 5. See the module docstring.
SPLIT = DATA / "alerts" / "split.json"

# ---------------------------------------------------------------------------
# Off limits. The answer key, the oracle behind it, and the origin of an alert.
# ---------------------------------------------------------------------------

DATASET_METADATA = DATA / "metadata"

FORBIDDEN_INPUTS: tuple[Path, ...] = (
    # the answer key
    DATA / "alerts" / "labels.jsonl",
    DATA / "alerts" / "labels-lookalike.jsonl",
    DATA / "alerts" / "labels-mansi.jsonl",
    DATA / "alerts" / "label-proposals.jsonl",
    DATA / "alerts" / "label-proposals-summary.json",
    DATA / "alerts" / "agreement.json",
    # the oracle behind it: each file documents its recording's attack step and command
    DATASET_METADATA,
    # origin and provenance live here, and Module 3 has no need of either
    DATA / "alerts" / "real.jsonl",
    DATA / "alerts" / "lookalike.jsonl",
)

# Field names that must never appear as a FIELD in what Module 3 reads or sends.
#
# Checked two ways by llm/check.py, because one check cannot cover both shapes:
#   - as an exact KEY at any depth in bundles.jsonl, where equality is unambiguous;
#   - as a RENDERED FIELD in a view, matched as the name at the start of an indented line.
# Not as a word in prose. K1 and K2 evidence quotes Sigma rule descriptions written by other
# people, and "origin", "label" and "rationale" are ordinary English words - a prose match
# would fail on a future rule release for no reason, and a check that cries wolf gets
# switched off. A word in a sentence is not a leak; a field is.
FORBIDDEN_FIELD_NAMES: tuple[str, ...] = (
    "origin", "provenance", "derived_from", "template_id",
    "label", "label_source", "rationale", "ground_truth",
)

# ---------------------------------------------------------------------------
# Module 3 outputs.
# ---------------------------------------------------------------------------

RUNS = DATA / "runs"
CACHE = RUNS / "cache"

TRIAGE_SPEC = DOCS / "triage-spec.md"
TRIAGE_DATASHEET = DOCS / "triage-datasheet.md"

# ---------------------------------------------------------------------------
# What the preflight demands, and what it merely reports.
# ---------------------------------------------------------------------------

REQUIRED_DIRS: tuple[str, ...] = (
    "corpus",
    "enrich",
    "llm",
    "data/evidence",
    "docs",
    "tests",
)

REQUIRED_INPUTS: tuple[tuple[str, Path], ...] = (
    ("evidence bundles", BUNDLES),
    ("rendered views", VIEWS),
    ("evidence manifest", EVIDENCE_MANIFEST),
    ("reference manifest", MANIFEST_ENRICH),
    ("quarantine set", QUARANTINE),
)

OPTIONAL_INPUTS: tuple[tuple[str, Path], ...] = (
    ("frozen split", SPLIT),
)


def relative(path: Path) -> str:
    """Path as written in this repo, for messages the user has to act on."""
    try:
        return path.resolve().relative_to(PROJECT_ROOT).as_posix()
    except ValueError:
        return str(path)
