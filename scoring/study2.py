"""Study 2 (docs/study2-spec.md): which runs belong to it, and Table S2-1.

Table S2-1 was declared in study 2 spec section 7 before any Study 2 output existed. It is
computed only for a Study 2 run; a Study 1 result is byte-for-byte what it was.

    for each comparison: coverage of both arms, precision (malicious) of both with its 95%
    bootstrap interval, and the DIFFERENCE in precision with a 95% PAIRED bootstrap interval -
    resample alerts, compute both precisions on the same resample, take the difference;
    2,000 resamples, seed 20260920 (corpus/score.py's own constants).

Every count and precision comes from corpus/score.py (rule E1): `metrics` on the same outcome
lists Table 3 is built from. The one thing defined here is the paired resampling, because the
scorer's `bootstrap_interval` resamples a single list and a difference needs two lists resampled
together.

Hypotheses (spec 7): H1 precision(verified) > precision(evidence); H2 precision(full) >=
precision(verified); H3 precision(evidence) > precision(bare). One is called SUPPORTED only when
the paired interval of its difference lies wholly above zero. An interval wholly below zero is
reported as the opposite direction, because calling it "not distinguishable" would be false.
Anything else is "not distinguishable at this sample size". Nothing is ever called significant
from a point estimate alone.
"""

from __future__ import annotations

import json
import random
from pathlib import Path

from corpus import score as corpus_score

from scoring import measure
from scoring.inputs import Inputs, ScoringError
from scoring.paths import CONFIGURATIONS, Paths

STUDY_2_PROMPT_VERSION = "t5"

# (key, after, before, hypothesis or None). The first two rows are the table as declared; the
# other two are the comparisons H2 and H3 need.
COMPARISONS: tuple[tuple[str, str, str, str | None], ...] = (
    ("verified_vs_evidence", "verified", "evidence", "H1"),
    ("full_vs_evidence", "full", "evidence", None),
    ("full_vs_verified", "full", "verified", "H2"),
    ("evidence_vs_bare", "evidence", "bare", "H3"),
)


def prompt_version(paths: Paths, run_id: str) -> str | None:
    """The prompt a decision run was produced from, read from Module 3's run manifest."""
    manifest = paths.root / "data" / "runs" / run_id / "manifest.json"
    if not manifest.is_file():
        return None
    return (json.loads(manifest.read_text(encoding="utf-8")).get("prompt") or {}).get("version")


def is_study_2(paths: Paths, run_dir: Path) -> bool:
    return prompt_version(paths, run_dir.name) == STUDY_2_PROMPT_VERSION


def _precision(outcomes: list) -> float | None:
    return corpus_score.metrics(outcomes)["precision"]


def paired_difference(after: list, before: list) -> dict | None:
    """95% percentile paired bootstrap of precision(after) - precision(before).

    `after` and `before` are outcome lists over the SAME alerts in the SAME order (both come from
    corpus/score.py's build_outcomes over one split's alerts), so index i is one alert in both.
    Returns None when the point difference is undefined, or when fewer than half the resamples
    define it - the same "not estimable" rule as corpus/score.py's bootstrap_interval.
    """
    if [o.alert_id for o in after] != [o.alert_id for o in before]:
        raise ScoringError("S2-1: the two arms are not over the same alerts in the same order")
    a, b = _precision(after), _precision(before)
    if a is None or b is None or len(after) < 2:
        return None
    rng = random.Random(corpus_score.BOOTSTRAP_SEED)
    n = len(after)
    samples = []
    for _ in range(corpus_score.BOOTSTRAP_SAMPLES):
        picks = [rng.randrange(n) for _ in range(n)]
        pa = _precision([after[i] for i in picks])
        pb = _precision([before[i] for i in picks])
        if pa is not None and pb is not None:
            samples.append(pa - pb)
    if len(samples) < corpus_score.BOOTSTRAP_SAMPLES // 2:
        return None
    samples.sort()
    low = samples[int(0.025 * len(samples))]
    high = samples[min(int(0.975 * len(samples)), len(samples) - 1)]
    return {"point": round(a - b, measure.ROUND), "ci95_low": round(low, measure.ROUND),
            "ci95_high": round(high, measure.ROUND), "samples": corpus_score.BOOTSTRAP_SAMPLES,
            "seed": corpus_score.BOOTSTRAP_SEED, "defined_resamples": len(samples)}


def verdict(difference: dict | None) -> str:
    if difference is None:
        return "not estimable"
    if difference["ci95_low"] > 0:
        return "supported"
    if difference["ci95_high"] < 0:
        return "opposite direction"
    return "not distinguishable at this sample size"


def withdrawn(after: list, before: list) -> dict:
    """Alerts decided in `before` and abstained in `after`, split by whether `before` was right."""
    out = {"withdrawn_correct": 0, "withdrawn_wrong": 0, "newly_committed": 0}
    for x, y in zip(after, before):
        if y.covered and not x.covered:
            out["withdrawn_correct" if y.correct else "withdrawn_wrong"] += 1
        elif x.covered and not y.covered:
            out["newly_committed"] += 1
    return out


def table_s2_1(inputs: Inputs) -> dict:
    if inputs.run_dir is None:
        raise ScoringError("Table S2-1 needs Module 4's predictions: no run directory was given")
    outcomes = {}
    for name in CONFIGURATIONS:
        predictions, _ = measure.read_prediction_file(
            inputs.run_dir / f"predictions-{name}.jsonl", name)
        outcomes[name] = measure.outcomes_for(inputs, predictions)
    arms = {name: {k: v for k, v in measure.row_from_outcomes(o).items()
                   if k in ("covered", "alerts", "confusion_on_covered", "rates", "ci95")}
            for name, o in outcomes.items()}
    rows = {}
    for key, after, before, hypothesis in COMPARISONS:
        difference = paired_difference(outcomes[after], outcomes[before])
        coverage_after = corpus_score.metrics(outcomes[after])["covered"]
        coverage_before = corpus_score.metrics(outcomes[before])["covered"]
        rows[key] = {
            "after": after, "before": before, "hypothesis": hypothesis,
            "coverage_given_up": coverage_before - coverage_after,
            "precision_difference": difference,
            "verdict": verdict(difference) if hypothesis else None,
            **withdrawn(outcomes[after], outcomes[before]),
        }
    return {"table": "S2-1", "split": inputs.split, "run_id": inputs.run_dir.name,
            "declared_in": "docs/study2-spec.md section 7", "arms": arms, "comparisons": rows}


def test_split_incomplete(inputs: Inputs) -> list[str]:
    """Study 2 spec R2: test is scored once, so it must not be scored before the batch reached
    every test alert. Returns the test alerts with no bare or no evidence decision."""
    have: dict[str, set[str]] = {}
    for d in inputs.decisions:
        have.setdefault(d["alert_id"], set()).add(d["configuration"])
    return sorted(a for a in inputs.ids if not {"bare", "evidence"} <= have.get(a, set()))
