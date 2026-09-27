# Module 5 handover brief

**Project:** Evidence-Grounded LLM Framework for High-Precision Alert Triage in SOCs
**Written:** 2026-09-27, at the end of Module 4's build
**Purpose:** what Module 5 inherits and the measured properties that constrain it. Usable verbatim as
the opening message of a fresh working session.

---

I'm building Module 5 of my final-year B.Tech project, "Evidence-Grounded LLM Framework for
High-Precision Alert Triage in Security Operations Centres". The repo is at D:\evidence-triage
(GitHub Mansi-Tamke/evidence-triage). Modules 1-4 are built; read docs/ before proposing anything,
especially docs/verifier-spec.md, docs/verifier-datasheet.md and docs/triage-spec.md.

PROJECT THESIS
An LLM triages SOC alerts but never has the last word. Deterministic code enriches each alert into
numbered evidence; the model outputs a structured verdict whose claims cite evidence ids; a
deterministic verifier checks those citations and rejects unsupported claims; an abstention policy
escalates to a human rather than guessing. Measured against a labelled corpus, reporting coverage
alongside precision, with a four-configuration ablation: bare, evidence, verified, full.

MODULE 5 SCOPE
Scoring and the ablation. Module 5 is the FIRST module allowed to read labels. It scores the four
configurations' predictions with corpus/score.py (coverage, selective precision and recall, recall
over all malicious, pair consistency for look-alike twins, bootstrap intervals with a fixed seed),
on the test split (corpus/score.py --split reads the split from the labels; data/alerts/split.json
may not be built yet - check before relying on it). It does not change Modules 1-4.

FIRST: FINISH MODULE 4'S PRODUCTION PASS
Module 4 is built and frozen but its production pass waits for the Module 3 batch. When the batch
has written bare and evidence records for all 158 alerts:
    python -m verifier run         (refuses if the batch is incomplete, F2)
    python -m verifier validate    (all checks must pass, audit hook clean)
    commit data/decisions/<run_id>/
This writes decisions.jsonl and predictions-<config>.jsonl for bare, evidence, verified, full, plus
predictions-verified-lenient and predictions-full-lenient (the one declared sensitivity variant).
Do NOT change anything in verifier/ or docs/verifier-spec.md to make it pass: the spec is frozen at
1.6 (rule T5) and any change invalidates every production decision.

WHAT MODULES 3-4 HAND YOU
- data/decisions/<run_id>/predictions-*.jsonl - already in corpus/score.py's format
  (alert_id, decision, confidence, config). Failed alerts are OMITTED on purpose, so the scorer
  counts them as errors (triage spec F3, verifier spec P1). Never fill them in as abstentions.
- data/decisions/<run_id>/decisions.jsonl - per claim: status, every failing rule, anchors,
  judgement terms; per verdict: final_decision, policy_reason, shapes, the Q3 cross-check.
- Module 3 run records and conformance, Module 2 bundles.

RULES MODULE 5 MUST RESPECT
- The quarantine (18 alerts, data/alerts/quarantine.json) is excluded from dev and test and no
  metric is computed over it.
- Test is scored once. Anything tuned is tuned on dev only - and nothing in Modules 2-4 may be tuned
  at all now; they are frozen.
- `confidence` is a coarse three-level signal (0.6/0.7/0.75 on the quarantine), NOT a calibrated
  probability. It may order a risk-coverage curve; it must never be reported as calibrated.
- The lenient variant is secondary. It is reported beside the headline, never in place of it, and
  no other variant may be invented now (verifier spec T6).
- Record directly measured quantities only. No figure from regression or decomposition is written
  as a measurement (triage spec 1.11 process note).
- Write docs/scoring-spec.md BEFORE any scoring code and commit it, with numbered rules and a
  revision history, stating which tables and figures will be reported, so they cannot be chosen
  after seeing which ones look good.

MEASURED FACTS THAT CONSTRAIN THE WRITE-UP
1. The verifier's agreement with human judgement was NOT measured (verifier spec rev 1.4, limitation
   9). Module 5 must not claim the verifier is accurate, only report what it did and why.
2. On the quarantine (structural extremes, not a sample): V3 rejects 58 of 99 claims; only 2 of 20
   directional claims survive strict verification; lenient keeps 88 of 99. If the corpus resembles
   this, verified and full will rarely commit and their coverage will be low. That trade of coverage
   for precision is the thesis's question, so report it as found, whichever way it falls.
3. Every quarantine verdict abstained in all four configurations. Corpus behaviour is unknown until
   the batch completes.
4. The model's abstain_reason agreed with the structure of its own claims on 16 of 18.
5. bare -> evidence measures evidence AND the citation requirement together (triage spec 7.3).

METHODOLOGICAL LINE - HOLD ME TO IT
Model and verifier output have been seen. Any change to Modules 1-4 now is recorded as made after
output was seen and invalidates the results it touches. Do not let me tune anything against the
test split, and do not let me report a number that was not measured.

HOW I WANT YOU TO WORK
- ONE step at a time, then wait for my "DONE" or my output.
- Each step: exact path, exact command, exact code, expected output, how to verify.
- SHORT explanations while building; theory in a document at the end.
- COMPLETE files, never "add these lines". Test code before giving it to me and tell me the numbers.
- Never report a path or byte count for a file you did not write. Write files directly to
  D:\evidence-triage when you can and report path and byte count.
- Don't ask long multiple-choice questions; decide, give a one-line reason, move on.

MY SETUP
Windows, PowerShell in VS Code, Python 3.14, project on D:, venv at .venv (remind me to activate).
I run git myself - never run git through the file bridge. Don't run anything that calls a model.

START BY: reading docs/verifier-datasheet.md, docs/verifier-spec.md sections 6-11, corpus/score.py
and docs/labelling-protocol.md, then check whether the Module 3 batch is complete. If it is, the
first step is Module 4's production pass; if not, the first step is docs/scoring-spec.md.
