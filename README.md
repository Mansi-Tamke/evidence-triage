# Evidence-Grounded LLM Framework for High-Precision Alert Triage in SOCs

Final-year B.Tech project (CSIT, Cyber Security), Symbiosis Skills and Professional University, 2026-27.

An LLM triages SOC alerts but never has the last word: deterministic enrichment turns each
alert into numbered evidence, the model must cite evidence ids for every claim, a deterministic
verifier checks those citations, and an abstention policy escalates to a human instead of guessing.

## Modules

| Module | Scope | Status |
|---|---|---|
| M1 | Alert corpus, ground truth, scorer | In progress |
| M2 | Deterministic enrichment and evidence assembly | Planned |
| M3 | LLM triage with citation-bearing structured output | Planned |
| M4 | Grounding verifier and abstention policy | Planned |
| M5 | Evaluation, ablation, comparison, written chapters | Planned |

## Setup (Windows, PowerShell)

    py -3.14 -m venv .venv
    .\.venv\Scripts\Activate.ps1
    python -m pip install -r requirements.txt
    python -m corpus check