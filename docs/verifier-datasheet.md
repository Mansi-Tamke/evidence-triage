# Verifier Datasheet

**Project:** Evidence-Grounded LLM Framework for High-Precision Alert Triage in SOCs
**Module:** 4 — grounding verifier and abstention policy
**Describes:** `verifier/`, `data/verifier/`, and (once the production pass has run)
`data/decisions/<run_id>/`
**Built:** 2026-09-27, against the frozen prompt `t4` and the pinned evidence layer of 158 alerts
**Authors:** Mansi Tamke, Pratiksha Paithankar

This is the companion to `docs/verifier-spec.md`. The specification says what the verifier is
*supposed* to be, and was committed (`7bb5e11`) before any verifier code existed. This document
says what was *actually built and measured*, including a measurement that was made and then
withdrawn, and why.

Every figure below is a direct count from `data/verifier/dev-decisions.jsonl` under specification
1.6, re-derivable with `python -m verifier dev run` and checked by `python -m verifier validate`.

**Status.** Complete. Built, tested (192 tests), frozen (spec 1.7, tables `e1b9a8b3…`, carried
forward unchanged from the 1.6 freeze), and run over the whole corpus: `python -m verifier run`
wrote `data/decisions/t4-qwen3-4b-5c13b42cc24f/`, and `python -m verifier validate` passed every
check on it with the audit hook clean. Section 2 describes the 18-alert quarantine, a set of
structural extremes and **not a sample of the corpus**; Section 7 gives the corpus pass.

---

## 1. What it does

For each verdict Module 3 recorded, Module 4 checks every claim against exactly the evidence items it
cites, and then decides.

| Check | Question | How |
|---|---|---|
| V1 integrity | do the cited items still hold? | every assertion re-evaluated with Module 2's own `enrich.evaluate` |
| V2 anchor grounding | is every specific value in the claim in what it cites? | 12 declared anchor classes (paths, accounts, numbers, quoted text…) matched against the cited statements |
| V3 no new judgement | does the claim add a verdict word the evidence does not use? | a published lexicon of 13 judgement families |
| V4 direction licensed | can the cited evidence bear the claim's direction at all? | rule intent, technique, prevalence and absence cannot; observed activity can |

A claim passing all four is *supported*; otherwise *rejected*, with every failing rule recorded.
**Supported means "passed these necessary conditions", never "proved correct"** (spec 4.2).

The policy then produces `final_decision` per configuration: `bare` and `evidence` keep the model's
decision; `verified` withdraws a decision no supported claim points to; `full` also withdraws over
supported counter-evidence or over a rejected claim on the decision's own side. Module 4 can only
lower coverage — tested exhaustively over every verdict of up to three claims.

## 2. The verifier on the quarantine

18 verdicts, 99 claims, all 18 verdicts abstained by the model.

| | Count |
|---|---|
| Claims supported / rejected | 39 / 60 |
| Rejected by V1 / V2 / V3 / V4 (any reason) | 0 / 7 / 58 / 5 |
| …as the primary reason | 0 / 7 / 52 / 1 |
| Claims with no anchor at all (V2 passes vacuously) | 50 of 99 |
| Supported under the declared `lenient` variant (no V3) | 88 of 99 |
| Directional claims supported | 2 of 20 (1 of 13 benign, 1 of 7 malicious) |
| Context claims supported | 37 of 79 |
| Cited items no grounded anchor landed in (V6, recorded only) | 151 of 224 citations |
| Final decisions, every configuration | abstain 18 of 18 |
| Model's abstain reason agrees with the structure of its own claims (Q3) | 16 of 18 |

Judgement terms that caused V3 rejections, by family: malicious 25, legitimate 23, common 18,
normal 11, anomalous 4, benign 3, adversary 2, suspicious 2, rare 1. Exemptions applied: 18 terms in
a disjunction ("malicious or benign"), 12 because a cited item uses the same family.

**What to read into this, and what not.** V3 is almost the whole verifier on this model: it
rejects 58 of 99 claims, and without it (the `lenient` variant) 88 pass. Only 2 of the 20
directional claims survive, so if the corpus resembles the quarantine, `verified` and `full` will
rarely commit. That is a quarantine observation about structural extremes and must not be quoted as
a corpus result. The Q3 figure, 16 of 18, independently reproduces the one Module 3 recorded in
triage spec revision 1.12 from separate code.

## 3. The human check that was withdrawn

The specification required a human judgement of the 99 claims *before* the verifier ran (T2), to
measure how often a human agrees with it (T3). What happened, in order:

1. A second annotator was planned; the authors reduced it to one before any judgement was imported (rev 1.2).
2. The first import recorded 99 supported, 0 unsupported. It contradicted the Module 4 brief's own
   examples of overreach, was withdrawn, and was re-made before the verifier ever ran (rev 1.3).
3. After the first run, reading the disagreements showed the second reference could not serve as a
   yardstick either: the brief's two named overreach claims were judged supported, and the comments
   on the four unsupported judgements repeated the example comments from the judging instructions
   rather than describing those claims. The figures computed against it are withdrawn; its author
   could no longer judge blind, and no second annotator was available. **T3 was withdrawn** (rev 1.4).

**Consequence: this project does not measure how often the verifier agrees with a human analyst.**
Every rejection is recorded with the rule and the words that caused it, so any reader can audit any
rejection, but there is no validity figure. `dev-compare.json` keeps the withdrawn figures as a
record; `python -m verifier dev compare` now refuses to produce new ones.

## 4. Changes made after output was seen

| Rev | Change | Measured against a reference? |
|---|---|---|
| 1.1 | A6/A8 missed values ending a sentence | no — found by a synthetic test before any verifier run |
| 1.2 | T2 reduced to one annotator | — |
| 1.3 | first reference withdrawn and re-made before the first run | — |
| 1.4 | reference withdrawn from T3; T3 withdrawn; V3 defect recorded | — |
| 1.5 | V3 exempts "malicious or benign" disjunctions (V3 rejections 67 → 58) | **no** — made on principle, reported as a count of what changed, not an improvement |
| 1.6 | freeze declared before any non-quarantine record was read | — |
| 1.7 | P8 clarified: production uses own `verified`/`full` records; no behaviour or table changed | — |

## 5. What guarantees the result

- **No labels.** Module 4 is forbidden every label file, the metadata oracle, both raw alert files,
  the split, and in production the quarantine list. `python -m verifier validate` proves it with an
  audit hook watching 11 paths.
- **Re-derivable.** The gate rebuilds every decision record from the run record, the pinned bundle
  and the pinned tables, compares byte for byte, and re-runs the policy with `confidence`, the
  model's abstain reason and `notes` replaced to show none of them matters.
- **Frozen.** The production pass refuses any spec version or tables digest other than 1.6 /
  `e1b9a8b3…`.

## 6. Limitations (full list: spec Section 11)

1. Necessary conditions, not entailment: a claim quoting the right values and misreading them passes.
2. Paraphrase escapes V2; half the quarantine claims have no anchor.
3. The judgement lexicon is finite and English.
4. V3 grades something the frozen prompt never asked the model to avoid.
5. A verdict is at most six claims; the verifier checks the argument written down.
6. P4's conflict and taint rules are strict by design.
7. Every figure here is from 18 structural extremes.
8. The one human reference was made by an author of the rules.
9. **The verifier's agreement with human judgement was not measured.**

## 7. The production pass over the corpus

158 alerts, four configurations, 632 decision records, under frozen spec 1.7.

| Configuration | Final decisions |
|---|---|
| `bare` | abstain 158 |
| `evidence` | abstain 155, failure `schema_invalid` 3 |
| `verified` | abstain 155, failure `schema_invalid` 3 |
| `full` | abstain 155, failure `schema_invalid` 3 |

**The model abstained on every alert it answered, in every configuration.** Module 4 can only turn a
decision into an abstention (rule P5), so it had no decision to act on: `evidence`, `verified` and
`full` are identical at the level of final decisions, and coverage is zero in all four. That is the
behaviour of this model on this corpus, recorded as found. It is not a defect of Module 4 and no
part of Modules 2–4 was changed in response to it. The verifier's work is recorded per claim in
`decisions.jsonl`, and that claim level is the only place its effect can be reported. The three
failures are the model's own malformed output; they have no decision and are omitted from the
prediction files, so the scorer counts them as errors (rule P1).

The gate re-derived all 632 records, checked blindness to confidence, abstain reason and notes on
the 623 that carry a decision, confirmed the three evidence-view configurations share one cache
key on all 158 alerts, and watched 11 forbidden paths with none opened.

