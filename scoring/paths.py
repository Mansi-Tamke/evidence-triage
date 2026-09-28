"""Every file Module 5 reads or writes, in one place.

A `Paths` object is rooted at a project directory. The code always takes one as an argument,
so the tests can point every read at a temporary directory and never open the real
data/alerts/labels.jsonl (scoring spec, rule D2).
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent

# The four configurations (triage spec 7.1), then the one declared sensitivity variant
# (verifier spec T6). These are the names verifier/production.py gives its prediction files.
CONFIGURATIONS = ("bare", "evidence", "verified", "full")
LENIENT = ("verified-lenient", "full-lenient")
PREDICTION_NAMES = CONFIGURATIONS + LENIENT

# Scoring spec E2: a split is always named, and only these two are ever scored.
SCORED_SPLITS = ("dev", "test")


@dataclass(frozen=True)
class Paths:
    root: Path

    # ---- the corpus (Module 1) ----
    @property
    def alerts_dir(self) -> Path:
        return self.root / "data" / "alerts"

    @property
    def real(self) -> Path:
        return self.alerts_dir / "real.jsonl"

    @property
    def lookalike(self) -> Path:
        return self.alerts_dir / "lookalike.jsonl"

    @property
    def labels(self) -> Path:
        return self.alerts_dir / "labels.jsonl"

    @property
    def split(self) -> Path:
        return self.alerts_dir / "split.json"

    @property
    def quarantine(self) -> Path:
        return self.alerts_dir / "quarantine.json"

    @property
    def agreement(self) -> Path:
        return self.alerts_dir / "agreement.json"

    def exclusion_files(self) -> list[Path]:
        return sorted(self.alerts_dir.glob("exclusions-*.jsonl"))

    @property
    def baselines_summary(self) -> Path:
        return self.root / "data" / "baselines" / "summary.json"

    @property
    def score_py(self) -> Path:
        return self.root / "corpus" / "score.py"

    # ---- Module 4's output ----
    @property
    def decisions(self) -> Path:
        return self.root / "data" / "decisions"

    # ---- Module 5's own ----
    @property
    def results(self) -> Path:
        return self.root / "data" / "results"

    @property
    def spec(self) -> Path:
        return self.root / "docs" / "scoring-spec.md"

    @property
    def changelog(self) -> Path:
        return self.root / "docs" / "label-changelog.md"

    def relative(self, path: Path) -> str:
        try:
            return path.relative_to(self.root).as_posix()
        except ValueError:
            return str(path)


DEFAULT = Paths(PROJECT_ROOT)
