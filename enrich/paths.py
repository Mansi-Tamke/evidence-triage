"""Every filesystem path Module 2 reads or writes, declared in one place.

Nothing else in this package builds a path by hand. Two reasons:

1. The preflight check, the bundle builder and the validator must agree on what
   "the inputs" are. If each one spelled its own paths, they could drift apart
   and the validator would be checking something the builder never read.
2. Some Module 1 files are the answer key. Naming them here as FORBIDDEN lets a
   later step mechanically prove that no enricher ever opens one.
"""

from __future__ import annotations

from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent

DATA = PROJECT_ROOT / "data"
DOCS = PROJECT_ROOT / "docs"

# ---------------------------------------------------------------------------
# Module 1 inputs. Module 2 only ever reads these.
# ---------------------------------------------------------------------------

ALERTS_REAL = DATA / "alerts" / "real.jsonl"
ALERTS_LOOKALIKE = DATA / "alerts" / "lookalike.jsonl"
DETECTIONS = DATA / "detections" / "detections.jsonl"
RULES_SELECTED = DATA / "rules-selected.json"
MANIFEST_RAW = DATA / "manifest-raw.json"
MANIFEST_RULES = DATA / "manifest-rules.json"
SIGMA_ZIP = DATA / "raw" / "sigma" / "sigma_all_rules.zip"
RAW_DATASETS = DATA / "raw"

# The pinned MITRE ATT&CK release. ATTACK_TOML declares it; the asset is downloaded
# once into data/raw/ (git-ignored, like the Sigma archive) and pinned by
# MANIFEST_ATTACK on first download. Enrichment reads neither: it reads the extract
# in data/reference/attack.json.
ATTACK_TOML = DATA / "attack.toml"
ATTACK_DIR = DATA / "raw" / "attack"
MANIFEST_ATTACK = DATA / "manifest-attack.json"
DATASET_METADATA = DATA / "metadata"

# Written by `python -m corpus split`, which cannot run until labelling finishes.
# Module 2 does not need it: enrichment is per alert and split-agnostic.
SPLIT = DATA / "alerts" / "split.json"

# ---------------------------------------------------------------------------
# The answer key. Module 2 must never open any of these.
#
# Enrichment that can see the ground truth is not enrichment, it is leakage:
# an evidence item derived from a label would let the model score well without
# reasoning, and the Module 5 results would measure nothing.
#
# DATASET_METADATA belongs on this list, which is not obvious. Each
# data/metadata/*.yaml documents its recording's attack step, the exact command
# the operator ran, the host and the account - it is the oracle behind rule R1
# of docs/labelling-protocol.md. An enricher reading it would be reading the
# answer in prose. See docs/evidence-spec.md, rule L3.
# ---------------------------------------------------------------------------

FORBIDDEN_INPUTS: tuple[Path, ...] = (
    DATA / "alerts" / "labels.jsonl",
    DATA / "alerts" / "labels-lookalike.jsonl",
    DATA / "alerts" / "labels-mansi.jsonl",
    DATA / "alerts" / "label-proposals.jsonl",
    DATA / "alerts" / "label-proposals-summary.json",
    DATA / "alerts" / "agreement.json",
    DATASET_METADATA,
)

# ---------------------------------------------------------------------------
# Module 2 outputs.
# ---------------------------------------------------------------------------

REFERENCE = DATA / "reference"
MANIFEST_ENRICH = DATA / "manifest-enrich.json"

EVIDENCE = DATA / "evidence"
BUNDLES = EVIDENCE / "bundles.jsonl"
EVIDENCE_VIEWS = EVIDENCE / "views.jsonl"
EVIDENCE_MANIFEST = EVIDENCE / "manifest.json"
LEAKAGE_REPORT = EVIDENCE / "leakage-report.json"
HEALTH_REPORT = EVIDENCE / "health-report.json"

EVIDENCE_SPEC = DOCS / "evidence-spec.md"
EVIDENCE_DATASHEET = DOCS / "evidence-datasheet.md"

# ---------------------------------------------------------------------------
# What the preflight demands, and what it merely reports.
# ---------------------------------------------------------------------------

REQUIRED_DIRS: tuple[str, ...] = (
    "corpus",
    "enrich",
    "data/alerts",
    "data/detections",
    "data/raw",
    "docs",
    "tests",
)

REQUIRED_INPUTS: tuple[tuple[str, Path], ...] = (
    ("alerts (real)", ALERTS_REAL),
    ("alerts (look-alike)", ALERTS_LOOKALIKE),
    ("raw detections", DETECTIONS),
    ("selected Sigma rules", RULES_SELECTED),
    ("dataset manifest", MANIFEST_RAW),
    ("rule asset manifest", MANIFEST_RULES),
    ("Sigma rule asset", SIGMA_ZIP),
    ("ATT&CK release declaration", ATTACK_TOML),
)

OPTIONAL_INPUTS: tuple[tuple[str, Path], ...] = (
    ("frozen split", SPLIT),
)

ALERT_FILES: tuple[Path, ...] = (ALERTS_REAL, ALERTS_LOOKALIKE)


def relative(path: Path) -> str:
    """Path as written in this repo, for messages the user has to act on."""
    try:
        return path.resolve().relative_to(PROJECT_ROOT).as_posix()
    except ValueError:
        return str(path)
