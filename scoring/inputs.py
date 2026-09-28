"""Load everything one split is scored from, and refuse anything the spec forbids.

  E2  the split is named, and is `dev` or `test` - never "all"
  E3  no quarantined alert is in the split: asserted, not assumed
      plus: the split field in labels.jsonl and the frozen split.json must agree alert by
      alert, because corpus/score.py reads the first and corpus/validate.py checks the second

The result is an `Inputs` object restricted to the split. Everything downstream - every table -
is computed from it, so nothing downstream can reach an alert outside the split by accident.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path

from scoring.paths import SCORED_SPLITS, Paths


class ScoringError(RuntimeError):
    """A rule of the scoring spec would be broken. The message names the rule."""


def load_jsonl(path: Path) -> list[dict]:
    if not path.is_file():
        return []
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()
            if line.strip()]


@dataclass
class Inputs:
    split: str
    alerts: dict[str, dict]                  # alert_id -> alert, this split only
    labels: dict[str, dict]                  # alert_id -> label record, this split only
    quarantined: frozenset[str]
    held_out_templates: tuple[str, ...]
    run_dir: Path | None = None
    decisions: list[dict] = field(default_factory=list)   # this split's alerts only

    @property
    def ids(self) -> frozenset[str]:
        return frozenset(self.alerts)


def load(paths: Paths, split: str, run_dir: Path | None = None) -> Inputs:
    if split not in SCORED_SPLITS:
        raise ScoringError(f"E2: the split must be one of {SCORED_SPLITS}, got {split!r}")
    if not paths.split.is_file():
        raise ScoringError("PRE4: no data/alerts/split.json - run `python -m corpus split`")

    from corpus.quarantine import quarantined_ids
    quarantined = quarantined_ids(paths.quarantine)
    frozen = json.loads(paths.split.read_text(encoding="utf-8"))
    assignment: dict[str, str] = frozen["assignment"]

    all_alerts = {a["alert_id"]: a for a in load_jsonl(paths.real) + load_jsonl(paths.lookalike)}
    all_labels = {r["alert_id"]: r for r in load_jsonl(paths.labels)}

    in_labels = {i for i, r in all_labels.items() if r.get("split") == split}
    in_frozen = {i for i, side in assignment.items() if side == split and i in all_labels}
    if in_labels != in_frozen:
        differ = sorted(in_labels ^ in_frozen)
        raise ScoringError(f"labels.jsonl and split.json disagree on {len(differ)} alert(s) in "
                           f"{split}, first {differ[0]} - re-run `python -m corpus split`")

    leaked = sorted(in_labels & quarantined)
    if leaked:
        raise ScoringError(f"E3: {len(leaked)} quarantined alert(s) carry split {split!r}, "
                           f"first {leaked[0]} - no metric may be computed over them")
    unknown = sorted(in_labels - set(all_alerts))
    if unknown:
        raise ScoringError(f"{len(unknown)} label(s) in {split} name no alert, first {unknown[0]}")

    # Kept in FILE order (real.jsonl, then lookalike.jsonl), exactly the order corpus/score.py
    # and corpus/baselines.py use. The bootstrap resamples by position and the random baseline
    # draws in sequence, so any other order would give different intervals than the scorer.
    inputs = Inputs(split=split,
                    alerts={i: a for i, a in all_alerts.items() if i in in_labels},
                    labels={i: all_labels[i] for i in all_alerts if i in in_labels},
                    quarantined=quarantined,
                    held_out_templates=tuple(frozen.get("held_out_templates", [])),
                    run_dir=run_dir)
    if run_dir is not None:
        inputs.decisions = [d for d in load_jsonl(run_dir / "decisions.jsonl")
                            if d["alert_id"] in inputs.ids]
    return inputs
