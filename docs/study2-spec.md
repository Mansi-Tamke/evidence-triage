# Study 2 Specification — Forced Lean

**Project:** Evidence-Grounded LLM Framework for High-Precision Alert Triage in SOCs
**Study:** 2 (follow-up to the Module 5 result of 2026-09-30)
**Version:** 1.2 (see section 10)
**Written:** 2026-10-05, before any Study 2 code, prompt or model call existed
**Authors:** Mansi Tamke, Pratiksha Paithankar

This document fixes, before anything is built or run, what Study 2 changes, what it keeps
frozen, how it is developed, what it measures and how its result may be described. Its Git
commit timestamp is the evidence that these choices were made before any Study 2 output existed.

---

## 0. Declaration: designed after Study 1's result was seen

Study 1 (`data/results/t4-qwen3-4b-5c13b42cc24f/`, `docs/results-datasheet.md`) was scored once
on the test split. With prompt `t4`, `qwen3:4b` abstained on all 93 test alerts in all four
configurations, so precision was undefined everywhere and the verifier had no decision to act on.

Study 2 was designed **after that result was seen**. It is reported **beside** Study 1, never in
place of it. Nothing in Study 1's results, specifications or datasheets is edited.

What had been seen when this document was written: Study 1's aggregate test and dev results
(coverage 0 everywhere, the counts in the results datasheet), the quarantine verdicts, and the
labels (the labeller of record made them). What had **not** been seen: any Study 2 output.

## 1. The question

Study 1 could not answer the project's central question because the model never committed. Study 2
asks the same question under a design where commitment is not left to the model:

> **When a model must always lean malicious or benign, does checking its cited claims and
> withdrawing unsupported leans raise the precision of the decisions that remain, and at what cost
> in coverage?**

## 2. The one change: the model must lean

In Study 1 the model chose between `malicious`, `benign` and `abstain`, and the prompt told it that
declining was a legitimate answer. In Study 2:

**C1 — No model abstention.** `model_decision` is one of `malicious` or `benign`. `abstain` is
removed from the output schema, and constrained decoding enforces this.

**C2 — `abstain_reason` is removed** from the output schema, because the model can no longer
abstain. The derived reason (verifier spec section 7) is still computed from claim shape.

**C3 — The ROLE block is rewritten** so that it asks for the more likely reading of the alert, and
states that the model's lean will be checked against its cited evidence and withdrawn by the
system if the evidence does not support it. Abstention moves from the model to the policy, which
is where the project's design places it.

**C4 — Everything else in the instruction text is unchanged**: the claim contract, the six-claim
cap, the `confidence` definition and both citation-rules blocks. The `bare` / `evidence` diff stays
exactly one hunk, as in triage-spec section 7.3.

The new prompt version is `t5` and the new output schema is `s3`. Both are pinned by digest in
`llm/prompt.py` and `llm/schema.py` before the first Study 2 call, exactly as `t4` and `s2` were.

## 3. What stays frozen

| Frozen | Pinned by |
|---|---|
| Corpus, labels, dev/test split, quarantine | Study 1 manifests (`split.json`, `labels.jsonl`, `quarantine.json`) |
| Evidence bundles and views (Module 2) | `bundles.jsonl` `88d0d8240752`, `views.jsonl` `ebf605775afe` |
| Model | `qwen3:4b`, weights digest `359d7dd4bcda` |
| Decoding | temperature 0.0, top-p 1.0, seed 20260923, `num_ctx` 8192, 1,024 output tokens, constrained decoding on, thinking off |
| Verifier rules V1-V4 and policy P2-P5 (Module 4) | verifier spec 1.7, unchanged |
| Scoring (Module 5) | scoring spec 1.0 metrics M1-M8, bootstrap 2,000 resamples, seed 20260920 |
| Parser rules | unchanged, including the one-line `statement` rule (F5) |

No Module 1, 2, 4 or 5 file is changed except to let it read a second run id. Any other change
needed is a specification change, recorded in section 10 with its reason before it is used.

## 4. Configurations

The four configurations keep their Study 1 meaning:

| Configuration | View | Final decision |
|---|---|---|
| `bare` | bare | the model's lean stands (P2) |
| `evidence` | evidence | the model's lean stands (P2) |
| `verified` | evidence | lean withdrawn to `abstain` if no supported claim points towards it (P3) |
| `full` | evidence | also withdrawn on supported counter-evidence or tainted support (P4) |

So `bare` and `evidence` now have full coverage by construction. Any abstention in `verified` and
`full` is the system's, never the model's. The declared `lenient` variant (verifier spec T6) is
reported as secondary, as in Study 1.

## 5. Development (quarantine only)

**D1 — Prompt development uses the 18 quarantine alerts only.** No dev or test alert is sent to the
model under any Study 2 prompt until `t5` is frozen.

**D2 — What development may look at:** parse rate, failure kinds, and the distribution of leans,
`confidence` values and claim directions. The quarantine is unlabelled, so no accuracy figure can
be computed on it and none is.

**D3 — Freeze criteria.** `t5` is frozen when, on the quarantine, both arms parse at a rate of at
least 0.94 (17 of 18), and neither arm returns the same lean on all 18 alerts. A prompt that leans
one way on every alert is a constant, not an answer.

**D4 — At most three revisions** (`t5` draft, then up to two further drafts). Each revision and its
reason is recorded in `docs/triage-spec.md`'s revision history. If the third draft does not meet
D3, Study 2 stops and that is reported as its result.

## 6. Runs

**R1 — No dev result; the pipeline is rehearsed without one** (revision 1.2). The 10-alert dev
rehearsal of revision 1.1 is dropped, to save about 2 CPU hours. It had been started and was
stopped partway when this decision reached the person running it; the few dev records it wrote
stay in the run file, as every record does, and are **never scored or reported**. The Study 2
datasheet lists them. In place of the rehearsal, on 2026-10-10, in an isolated copy whose outputs
were not kept in the repository:

1. Module 4's production pass (`--study 2`) ran over the 72 quarantine records: audit clean, and
   `verifier validate` passed all ten checks on the 72 decisions it wrote. The quarantine is
   development data, so looking at it is allowed (D2).
2. Module 5 was exercised end to end on the test split with **synthetic** decisions: Study 1's test
   decision records with their leans replaced by a fixed pattern on the alert id, independent of
   any label. That produced every table including S2-1 and its report, and passed
   `scoring validate` (all eight checks). Its numbers measure nothing and were discarded.
3. With only quarantine decisions present, scoring test refused under R2 (93 of 93 test alerts
   missing) and wrote nothing, as intended.

The cost, stated plainly: no labelled Study 2 decision passes through Module 5 before test. A
defect that crashes scoring on test writes nothing, so it can be fixed and test scored without
breaking R2; a defect that gives wrong numbers without crashing is guarded only by the tests and
by `scoring validate`. Scoring dev for Study 2 is not attempted: with most dev alerts absent by
design, Table 2's completeness check refuses it, which the rehearsal also confirmed.

**R2 — Test, once.** All 93 test alerts, both views. Scored once by `python -m scoring`. No
directory such as `test-d5-*` may ever exist for Study 2.

**R3 — Calls.** `verified` and `full` reuse the `evidence` response from the cache (rule D3 of the
triage spec), so each alert needs two model calls. Expected: 36 quarantine calls (one draft was
enough) and 186 test calls, roughly 22 CPU hours at Study 1's measured rate of about 6 minutes per
call, plus whatever the stopped dev rehearsal had used. The harness is resumable, so runs may be split across sessions.

**R4 — Failures** are counted exactly as in Study 1: a record with no parsed verdict is an error,
never a decision, and is not retried (triage spec D9).

## 7. What is measured

All Study 1 tables (scoring spec section 6) are produced for Study 2 unchanged. In addition, one
table is declared here, before any output exists:

**Table S2-1 — the effect of verification.** For each of `verified` and `full` against `evidence`,
on test:

* coverage of each, and the coverage given up;
* precision (malicious) of each, with its 95% bootstrap interval;
* the difference in precision, with a 95% **paired** bootstrap interval: resample alerts, compute
  both precisions on the same resample, take the difference; 2,000 resamples, seed 20260920;
* the counts behind them: decisions withdrawn that were correct, and withdrawn that were wrong.

**Hypotheses, stated before the run:**

* **H1.** Precision(`verified`) > precision(`evidence`).
* **H2.** Precision(`full`) ≥ precision(`verified`).
* **H3.** Precision(`evidence`) > precision(`bare`): evidence helps the lean itself.

A hypothesis is called *supported* only when the paired interval of the difference excludes zero.
Otherwise the result is reported as *not distinguishable at this sample size*, never as support.
The `rule-severity` baseline (Study 1 test: precision 0.8462) is reported beside every row.

## 8. How the result may be described

**Can be said:** what `qwen3:4b` under prompt `t5` did on these 93 test alerts in each configuration,
and whether the verifier changed precision and coverage, with intervals.

**Cannot be said:** anything about other models, prompts or production SOCs; that the verifier is
accurate in the human sense (verifier spec 11.9); or that Study 2 replaces Study 1. Study 1's
finding, that this model under `t4` declined everything, stands as reported.

## 9. Outputs

| Path | Contents |
|---|---|
| `data/runs/t5-qwen3-4b-*/` | Study 2 run records |
| `data/decisions/t5-qwen3-4b-*/` | Module 4 decisions under the frozen verifier |
| `data/results/t5-qwen3-4b-*/dev/`, `.../test/` | Module 5 results |
| `docs/study2-datasheet.md` | what Study 2 found, written after test is scored once |

## 10. Revision history

| Version | Date | Change |
|---|---|---|
| 1.0 | 2026-10-05 | First version, written before any Study 2 code, prompt or model call. |
| 1.1 | 2026-10-05 | R1: the dev rehearsal is cut from all 47 dev alerts to a fixed subset of 10 (listed in R1), to save about 8 CPU hours; R3's call estimate updated to match. Dev was never a reported result, only a pipeline check, so no measurement changes. Made after the `t5` prompt and `s3` schema were committed (`02b99dc`) while the first quarantine run (`t5-qwen3-4b-0421dae44801`, step 4) was in progress. No Study 2 output had been read by anyone, and the change concerns only dev, which the quarantine run never touches. Stated so the commit timestamp is not read as earlier than it is. |
| 1.2 | 2026-10-10 | R1: the 10-alert dev rehearsal is dropped and replaced by the model-free rehearsal R1 now describes; R3 updated. Made after the quarantine pass had been seen and `t5` frozen, and after Modules 4-5 were wired to Study 2. The dev run had already been started and was stopped partway; its records are kept and never scored. No test alert had been sent to the model under `t5`. The rehearsal found one cosmetic defect (Table S2-1 rows printed in alphabetical rather than declared order), fixed in `scoring/report.py`; no rule changed. |
