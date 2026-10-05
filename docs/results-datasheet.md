# Results Datasheet

**Project:** Evidence-Grounded LLM Framework for High-Precision Alert Triage in SOCs
**Module:** 5 — scoring and the four-configuration ablation
**Describes:** `data/results/t4-qwen3-4b-5c13b42cc24f/test/` (the result) and `.../dev/` (the rehearsal)
**Written:** 2026-09-30, after the test split was scored once
**Authors:** Mansi Tamke, Pratiksha Paithankar

This is the companion to `docs/scoring-spec.md`. The specification fixed, before any split was
scored, what would be measured and which tables would be reported. This document states what was
found. Every figure below is a count read from `results.json` of the test split and re-derived by
`python -m scoring validate` (8 checks, all passed on dev and test). Where a figure is from dev it
says so. Nothing here is estimated, fitted or extrapolated (scoring spec C6).

---

## 1. The result in one paragraph

On the 93 test alerts, **the model abstained on every alert it answered, in all four
configurations.** Coverage is 0 of 93 for `bare`, `evidence`, `verified` and `full`; precision,
benign-decision precision and recall on covered alerts are therefore undefined (0 / 0) everywhere,
and recall over all malicious alerts is 0 of 65. `evidence`, `verified` and `full` each have 2
alerts with no prediction (the model's own `schema_invalid` output), counted as errors. Because the
model committed on nothing, the verifier and the abstention policy had no decision to withdraw: the
policy reason on all 91 checked verdicts is `model_abstained`. The ablation therefore cannot measure
the verifier's effect on precision on this corpus with this model. The rules-only baseline,
`rule-severity`, decides every test alert with malicious precision 0.8462 (44 / 52). The dev
rehearsal showed the same pattern (coverage 0 of 47 in every configuration).

## 2. What was scored

| | Count |
|---|---|
| test alerts | 93 (65 malicious, 28 benign; malicious share 0.6989) |
| real / look-alike | 88 / 5 |
| look-alike pairs | 5 (3 from the held-out template LT-04) |
| dev alerts (rehearsal) | 47 (32 malicious, 15 benign) |
| quarantine, never scored | 18 |
| exclusions | 0 |
| labelling agreement | not measured: one labeller (labelling protocol 1.2), kappa null |

Model `qwen3:4b`, prompt `t4`, temperature 0, one run per alert (run
`t4-qwen3-4b-5c13b42cc24f`); verifier spec 1.7; scoring spec 1.0; split test hash
`c31337c89e1d8c57`.

## 3. Headline (Tables 3 and 4, test)

| configuration | covered | abstained | missing | precision | recall (all malicious) | errors incl. missing |
|---|---|---|---|---|---|---|
| bare | 0 / 93 | 93 | 0 | undefined (0 / 0) | 0 (0 / 65) | 0 |
| evidence | 0 / 93 | 91 | 2 | undefined (0 / 0) | 0 (0 / 65) | 2 |
| verified | 0 / 93 | 91 | 2 | undefined (0 / 0) | 0 (0 / 65) | 2 |
| full | 0 / 93 | 91 | 2 | undefined (0 / 0) | 0 (0 / 65) | 2 |
| verified-lenient *(secondary)* | 0 / 93 | 91 | 2 | undefined (0 / 0) | 0 (0 / 65) | 2 |
| full-lenient *(secondary)* | 0 / 93 | 91 | 2 | undefined (0 / 0) | 0 (0 / 65) | 2 |

Bootstrap intervals for precision, benign-decision precision and recall on covered alerts are not
estimable: no resample contains a committed decision.

## 4. Baselines (Table 5, test)

| baseline | coverage | precision (malicious) | benign-decision precision | recall (all malicious) |
|---|---|---|---|---|
| all-malicious | 93 / 93 | 0.6989 (65 / 93) [0.6129, 0.7957] | undefined (0 / 0) | 1 (65 / 65) |
| all-benign | 93 / 93 | undefined (0 / 0) | 0.3011 (28 / 93) | 0 (0 / 65) |
| always-abstain | 0 / 93 | undefined (0 / 0) | undefined (0 / 0) | 0 (0 / 65) |
| random | 93 / 93 | 0.6792 (36 / 53) | 0.275 (11 / 40) | 0.5538 (36 / 65) |
| **rule-severity** | 93 / 93 | **0.8462 (44 / 52)** [0.7451, 0.9362] | 0.4878 (20 / 41) | 0.6769 (44 / 65) |

Every configuration of the system is, at the level of final decisions, identical to
`always-abstain`, except that three configurations also have 2 errors.

## 5. What each step changed (Tables 6-9, test)

* **Table 6, transitions.** No alert was committed in any configuration, so no step withdrew, kept or
  newly committed any decision. Every alert is `abstained` or `missing` throughout.
* **Table 7, pairs.** 5 pairs; both correct 0 / 5, same decision for both 0 / 5, pairs with an
  abstention 5 / 5. The look-alike test could not be applied, because nothing was decided.
* **Table 8, slices.** Coverage 0 on every slice (real 0 / 88, look-alike 0 / 5, held-out template
  0 / 3, seen template 0 / 2).
* **Table 9, confidence.** No covered alert, so no count by confidence; the risk-coverage curve is
  not available. `confidence` is not a calibrated probability (scoring spec M8).

## 6. What the verifier did (Table 10, test)

Label-free counts over the 91 test verdicts the verifier checked. The verifier's agreement with
human judgement was not measured (verifier spec 11.9): "rejected" means "failed rule Vn", never
"was wrong".

| | Count |
|---|---|
| claims | 518 |
| supported / rejected | 197 / 321 |
| supported under the declared `lenient` variant (secondary) | 454 |
| claims with no anchor (V2 passes vacuously) | 245 |
| rejected by V1 / V2 / V3 / V4, any reason | 0 / 36 / 305 / 28 |
| ... as the primary reason | 0 / 36 / 277 / 8 |
| benign-pointing claims supported | 12 of 87 (lenient 63) |
| malicious-pointing claims supported | 5 of 32 (lenient 17) |
| context claims supported | 180 of 399 (lenient 374) |
| model's abstain reason agrees with its own claims (Q3) | 77 of 91 |

Judgement terms causing V3 rejections, by family: malicious 123, legitimate 114, common 93,
normal 53, benign 25, anomalous 12, evasive 9, rare 6, suspicious 6, compromise 2. V3 exemptions
applied: cited 94, disjunction 14, quoted 7.

Shape of each verdict (Q1): over all claims, descriptive 51, one-sided benign 23, conflicting 13,
one-sided malicious 4; over supported claims only, descriptive 79, one-sided benign 7, one-sided
malicious 5.

**What this shows, and what it does not.** V3 (no new judgement) is again the verifier's dominant
rule, as it was on the quarantine: 305 of 321 rejections involve it. Under `lenient` 454 of 518
claims pass. Because the model decided nothing, none of this changed any final decision on test.
This datasheet does **not** compare the shapes above with the labels: no such table was declared
in the scoring spec, and a comparison chosen after seeing the result is exactly what the spec
forbids (D3).

## 7. How the results may be described (scoring spec Section 7)

**Can be said.** With `qwen3:4b`, prompt `t4`, temperature 0, one run per alert, on this corpus of
93 test alerts: the model declined to decide every alert, in every configuration; the verifier and
policy therefore had nothing to act on; the rules-only baseline decided every alert with malicious
precision 0.8462 (44 / 52). The system did not make a single wrong decision, and did not make a
single decision.

**Cannot be said.**

* That the verifier improves precision, or harms it. This run cannot measure either (C4).
* That the verifier is accurate (C1).
* That evidence helps or hurts relative to `bare` (C2): both decided nothing.
* Anything about LLM triage in general, other models, other prompts, or production SOCs (C5).
* That the result would change with a different prompt or model. That was not measured.

## 8. Why this is the finding, and what was not done about it

The spec required the result to be reported whichever way it fell (C4). The quarantine had already
shown every verdict abstaining (verifier datasheet, Section 2); the corpus confirmed it at scale
(verifier datasheet, Section 7). **Nothing in Modules 1-4 was changed after dev or test was
scored**, and no prompt, threshold or model was changed to make the system commit, because a change
made after seeing the result would turn the test split into a tuning set.

A follow-up that asks why the model abstains, or whether another model commits, is a legitimate
next study. It would need its own specification written before it is run, would be labelled as
designed after this result was seen, and would be reported beside this result, never in place of
it.

## 9. Declarations

* **PRE3, labels blind to model output.** The labeller of record, Mansi Tamke, declares that no
  label was set, checked or changed by looking at model output or verifier decisions, and that the
  82 labels made with the project guide on 2026-09-29/30 were made without opening
  `data/runs/`, `data/decisions/` or `data/verifier/` (labelling protocol revision 1.3).
* **Test scored once** (D4). `data/results/t4-qwen3-4b-5c13b42cc24f/test/` was written by one run;
  no `test-d5-*` directory exists; no label changed after the split was frozen
  (`docs/label-changelog.md` absent).

## 10. Limitations

1. **One model, one prompt, one run, on a CPU-only laptop.** Nothing here generalises beyond them.
2. **Zero coverage makes every precision-based comparison impossible.** The ablation's central
   question could not be answered with this model.
3. **Labels are one labeller's judgement** (with guide support for 82 of 138); no agreement figure.
4. **The benign class is small** (28 of 93 on test) and partly hand-built.
5. **The verifier's validity was not measured** (verifier spec 11.9).
6. **Small numbers:** 93 test alerts, 5 test pairs.

## 11. Reproducing

```
python -m scoring check
python -m scoring validate
```

`manifest.json` in each result directory records the SHA-256 of every input: `labels.jsonl`
(`49953c6a327671e7…`), `split.json` (`aa060e6977089fc4…`), `quarantine.json`
(`323a39e70d26115b…`), `corpus/score.py` (`539eadc87cac00d8…`), `docs/scoring-spec.md`
(`87892fdeb825b2b5…`), `decisions.jsonl` (`396b598cc1f87ea7…`) and all six prediction files.

## 12. Revision history

| Version | Date | Change |
|---|---|---|
| 1.0 | 2026-09-30 | Written after test was scored once (commit `0c9bf0e`). All figures from `results.json`; `scoring validate` passed on dev and test. |
