# Evidence-Grounded LLM Framework for High-Precision Alert Triage in SOCs

Final-year B.Tech project (CSIT, Cyber Security), Symbiosis Skills and Professional University, 2026-27.
Mansi Tamke (PRN 2301106050), Pratiksha Paithankar. Guide: Mrs. Rachana R. Mudholkar.

An LLM triages SOC alerts but never has the last word: deterministic enrichment turns each alert
into numbered evidence, the model must cite evidence ids for every claim, a deterministic verifier
checks those citations, and an abstention policy escalates to a human instead of guessing.
Everything is measured against a labelled corpus, reporting coverage alongside precision.

## Modules

| Module | Scope | Status |
|---|---|---|
| M1 | Alert corpus, ground truth, scorer | Complete |
| M2 | Deterministic enrichment and evidence assembly | Complete |
| M3 | LLM triage with citation-bearing structured output | In progress |
| M4 | Grounding verifier and abstention policy | Planned |
| M5 | Evaluation, ablation, comparison, written chapters | Planned |

## Module 1 at a glance

- 15 pinned attack recordings (83,966 Windows events) from OTRF Security-Datasets, fetched by
  commit and locked by SHA-256.
- 2,076 Sigma rules from one pinned SigmaHQ release, selected by a written policy.
- 965 raw detections, normalised and deduplicated into 150 alerts.
- Ground truth labelled by two people against a protocol fixed before any data was seen, with
  Cohen's kappa and every disagreement reported.
- Look-alike twins that keep the alert's appearance and flip the deciding facts, each re-checked
  against its parent's own rule.
- A frozen dev/test split where no pair crosses sides and a quarter of templates are test-only.
- One scorer for the whole project, calibrated against trivial baselines.

See `docs/corpus-datasheet.md` for the full datasheet and `docs/labelling-protocol.md` for the
labelling rules.

## Setup (Windows, PowerShell)

    py -3.14 -m venv .venv
    .\.venv\Scripts\Activate.ps1
    python -m pip install -r requirements.txt
    python -m corpus check

## Commands

| Command | What it does |
|---|---|
| `python -m corpus check` | preflight: environment is ready |
| `python -m corpus fetch [--offline]` | pinned datasets, verified by checksum |
| `python -m corpus rules [--offline]` | pinned Sigma rules + selection policy |
| `python -m corpus detect` | run the rules over the events |
| `python -m corpus normalise` | detections to deduplicated alerts |
| `python -m corpus propose` | R1 label proposals |
| `python -m corpus review --labeller <name>` | interactive labelling |
| `python -m corpus merge` | merge labellers, Cohen's kappa, disagreements |
| `python -m corpus lookalike` | build look-alike twins |
| `python -m corpus split [--refreeze]` | build or verify the frozen split |
| `python -m corpus validate` | re-check every promise the corpus makes |
| `python -m corpus baselines --split test` | baselines + scorer calibration |
| `python -m corpus score --predictions <file> --split test` | score a system's verdicts |
| `python verify_corpus.py` | rebuild and re-check everything, end to end |

## Tests

    python -m pytest -q