# Module 5 results - test split

Run `t4-qwen3-4b-5c13b42cc24f`, scoring spec 1.0, 93 alerts. Generated from `results.json`; every input is fingerprinted in `manifest.json`.

## Table 1 - The corpus as scored

|  | count |
|---|---|
| alerts | 93 |
| malicious | 65 |
| benign | 28 |
| real | 88 |
| look-alike | 5 |
| pairs | 5 |
| look-alikes from held-out templates | 3 |
| quarantine (never scored) | 18 |
| exclusions, whole corpus | 0 |

Held-out templates: LT-04. Exclusions by labeller and rule: `{}`. Labelling agreement as recorded: `{"agreed": 0, "alerts_judged_by_two_labellers": 0, "cohens_kappa": null, "disagreed": 0, "kappa_note": "kappa needs both labellers and at least two label values among the shared alerts", "kappa_target": 0.8, "raw_agreement": null}`.

## Table 2 - Completeness

| configuration | alerts | verdicts | failures | failures by kind |
|---|---|---|---|---|
| bare | 93 | 93 | 0 | none |
| evidence | 93 | 91 | 2 | schema_invalid 2 |
| verified | 93 | 91 | 2 | schema_invalid 2 |
| full | 93 | 91 | 2 | schema_invalid 2 |

## Tables 3 and 4 - Headline, with the declared sensitivity variant

Malicious share of this split: 65 / 93 (C8: read precision against Table 5). Rows marked *secondary* are the lenient variant (verifier spec T6), placed beside the row they vary; no conclusion rests on them alone.

| configuration | coverage | 95% CI | precision (malicious) | 95% CI | benign-decision precision | 95% CI | recall (covered) | 95% CI | recall (all malicious) | selective risk |
|---|---|---|---|---|---|---|---|---|---|---|
| bare | 0 (0 / 93) | [0, 0] | undefined (0 / 0) | not estimable | undefined (0 / 0) | not estimable | undefined (0 / 0) | not estimable | 0 (0 / 65) | undefined (0 / 0) |
| evidence | 0 (0 / 93) | [0, 0] | undefined (0 / 0) | not estimable | undefined (0 / 0) | not estimable | undefined (0 / 0) | not estimable | 0 (0 / 65) | undefined (0 / 0) |
| verified | 0 (0 / 93) | [0, 0] | undefined (0 / 0) | not estimable | undefined (0 / 0) | not estimable | undefined (0 / 0) | not estimable | 0 (0 / 65) | undefined (0 / 0) |
| verified-lenient *(secondary)* | 0 (0 / 93) | [0, 0] | undefined (0 / 0) | not estimable | undefined (0 / 0) | not estimable | undefined (0 / 0) | not estimable | 0 (0 / 65) | undefined (0 / 0) |
| full | 0 (0 / 93) | [0, 0] | undefined (0 / 0) | not estimable | undefined (0 / 0) | not estimable | undefined (0 / 0) | not estimable | 0 (0 / 65) | undefined (0 / 0) |
| full-lenient *(secondary)* | 0 (0 / 93) | [0, 0] | undefined (0 / 0) | not estimable | undefined (0 / 0) | not estimable | undefined (0 / 0) | not estimable | 0 (0 / 65) | undefined (0 / 0) |

| configuration | alerts | covered | abstained | missing | TP | FP | TN | FN | errors incl. missing |
|---|---|---|---|---|---|---|---|---|---|
| bare | 93 | 0 | 93 | 0 | 0 | 0 | 0 | 0 | 0 |
| evidence | 93 | 0 | 91 | 2 | 0 | 0 | 0 | 0 | 2 |
| verified | 93 | 0 | 91 | 2 | 0 | 0 | 0 | 0 | 2 |
| verified-lenient *(secondary)* | 93 | 0 | 91 | 2 | 0 | 0 | 0 | 0 | 2 |
| full | 93 | 0 | 91 | 2 | 0 | 0 | 0 | 0 | 2 |
| full-lenient *(secondary)* | 93 | 0 | 91 | 2 | 0 | 0 | 0 | 0 | 2 |

*bare -> evidence measures evidence AND the citation requirement together (triage spec 7.3), never evidence alone.* *evidence, verified and full are one model response per alert (triage spec 7.2); differences between them are the verifier's and the policy's.*

## Table 5 - Baselines

`rule-severity` is what Sigma alone gives a SOC: the bar a configuration has to clear.

| configuration | coverage | 95% CI | precision (malicious) | 95% CI | benign-decision precision | 95% CI | recall (covered) | 95% CI | recall (all malicious) | selective risk |
|---|---|---|---|---|---|---|---|---|---|---|
| all-malicious | 1 (93 / 93) | [1, 1] | 0.6989 (65 / 93) | [0.6129, 0.7957] | undefined (0 / 0) | not estimable | 1 (65 / 65) | [1, 1] | 1 (65 / 65) | 0.3011 (28 / 93) |
| all-benign | 1 (93 / 93) | [1, 1] | undefined (0 / 0) | not estimable | 0.3011 (28 / 93) | [0.2043, 0.3871] | 0 (0 / 65) | [0, 0] | 0 (0 / 65) | 0.6989 (65 / 93) |
| always-abstain | 0 (0 / 93) | [0, 0] | undefined (0 / 0) | not estimable | undefined (0 / 0) | not estimable | undefined (0 / 0) | not estimable | 0 (0 / 65) | undefined (0 / 0) |
| random | 1 (93 / 93) | [1, 1] | 0.6792 (36 / 53) | [0.5472, 0.8039] | 0.275 (11 / 40) | [0.1364, 0.4146] | 0.5538 (36 / 65) | [0.4265, 0.6765] | 0.5538 (36 / 65) | 0.4946 (46 / 93) |
| rule-severity | 1 (93 / 93) | [1, 1] | 0.8462 (44 / 52) | [0.7451, 0.9362] | 0.4878 (20 / 41) | [0.3269, 0.6364] | 0.6769 (44 / 65) | [0.5625, 0.7895] | 0.6769 (44 / 65) | 0.3118 (29 / 93) |

| configuration | alerts | covered | abstained | missing | TP | FP | TN | FN | errors incl. missing |
|---|---|---|---|---|---|---|---|---|---|
| all-malicious | 93 | 93 | 0 | 0 | 65 | 28 | 0 | 0 | 28 |
| all-benign | 93 | 93 | 0 | 0 | 0 | 0 | 28 | 65 | 65 |
| always-abstain | 93 | 0 | 93 | 0 | 0 | 0 | 0 | 0 | 0 |
| random | 93 | 93 | 0 | 0 | 36 | 17 | 11 | 29 | 46 |
| rule-severity | 93 | 93 | 0 | 0 | 44 | 8 | 20 | 21 | 29 |

## Table 6 - What each step changed

Counts of alerts. *Withdrawn*: committed before, abstained after. *Kept*: committed before and after. Split by whether the earlier decision was correct.

| step | withdrawn: correct | withdrawn: wrong | kept: correct | kept: wrong | newly committed | direction changed | committed then missing |
|---|---|---|---|---|---|---|---|
| bare->evidence | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| evidence->full | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| evidence->verified | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| verified->full | 0 | 0 | 0 | 0 | 0 | 0 | 0 |

**bare->evidence** (rows: before, columns: after)

| before \ after | correct | wrong | abstained | missing |
|---|---|---|---|---|
| correct | 0 | 0 | 0 | 0 |
| wrong | 0 | 0 | 0 | 0 |
| abstained | 0 | 0 | 91 | 2 |
| missing | 0 | 0 | 0 | 0 |

**evidence->full** (rows: before, columns: after)

| before \ after | correct | wrong | abstained | missing |
|---|---|---|---|---|
| correct | 0 | 0 | 0 | 0 |
| wrong | 0 | 0 | 0 | 0 |
| abstained | 0 | 0 | 91 | 0 |
| missing | 0 | 0 | 0 | 2 |

**evidence->verified** (rows: before, columns: after)

| before \ after | correct | wrong | abstained | missing |
|---|---|---|---|---|
| correct | 0 | 0 | 0 | 0 |
| wrong | 0 | 0 | 0 | 0 |
| abstained | 0 | 0 | 91 | 0 |
| missing | 0 | 0 | 0 | 2 |

**verified->full** (rows: before, columns: after)

| before \ after | correct | wrong | abstained | missing |
|---|---|---|---|---|
| correct | 0 | 0 | 0 | 0 |
| wrong | 0 | 0 | 0 | 0 |
| abstained | 0 | 0 | 91 | 0 |
| missing | 0 | 0 | 0 | 2 |

## Table 7 - Look-alike pairs

| configuration | pairs | both correct | same decision for both | pairs with an abstention |
|---|---|---|---|---|
| bare | 5 | 0 (0 / 5) | 0 (0 / 5) | 5 |
| evidence | 5 | 0 (0 / 5) | 0 (0 / 5) | 5 |
| verified | 5 | 0 (0 / 5) | 0 (0 / 5) | 5 |
| full | 5 | 0 (0 / 5) | 0 (0 / 5) | 5 |

## Table 8 - Slices

| configuration | slice | alerts | coverage | precision (malicious) | benign-decision precision | errors incl. missing |
|---|---|---|---|---|---|---|
| bare | origin: lookalike | 5 | 0 (0 / 5) | undefined (0 / 0) | undefined (0 / 0) | 0 |
| bare | origin: real | 88 | 0 (0 / 88) | undefined (0 / 0) | undefined (0 / 0) | 0 |
| bare | template: held_out | 3 | 0 (0 / 3) | undefined (0 / 0) | undefined (0 / 0) | 0 |
| bare | template: seen | 2 | 0 (0 / 2) | undefined (0 / 0) | undefined (0 / 0) | 0 |
| evidence | origin: lookalike | 5 | 0 (0 / 5) | undefined (0 / 0) | undefined (0 / 0) | 0 |
| evidence | origin: real | 88 | 0 (0 / 88) | undefined (0 / 0) | undefined (0 / 0) | 2 |
| evidence | template: held_out | 3 | 0 (0 / 3) | undefined (0 / 0) | undefined (0 / 0) | 0 |
| evidence | template: seen | 2 | 0 (0 / 2) | undefined (0 / 0) | undefined (0 / 0) | 0 |
| verified | origin: lookalike | 5 | 0 (0 / 5) | undefined (0 / 0) | undefined (0 / 0) | 0 |
| verified | origin: real | 88 | 0 (0 / 88) | undefined (0 / 0) | undefined (0 / 0) | 2 |
| verified | template: held_out | 3 | 0 (0 / 3) | undefined (0 / 0) | undefined (0 / 0) | 0 |
| verified | template: seen | 2 | 0 (0 / 2) | undefined (0 / 0) | undefined (0 / 0) | 0 |
| full | origin: lookalike | 5 | 0 (0 / 5) | undefined (0 / 0) | undefined (0 / 0) | 0 |
| full | origin: real | 88 | 0 (0 / 88) | undefined (0 / 0) | undefined (0 / 0) | 2 |
| full | template: held_out | 3 | 0 (0 / 3) | undefined (0 / 0) | undefined (0 / 0) | 0 |
| full | template: seen | 2 | 0 (0 / 2) | undefined (0 / 0) | undefined (0 / 0) | 0 |

## Table 9 - Confidence

*confidence is a coarse signal with few distinct values, not a calibrated probability.*

| configuration | confidence | covered | correct | wrong |
|---|---|---|---|---|
| - | - | 0 | 0 | 0 |

Risk-coverage, bare: not available (needs a confidence on most covered predictions).
Risk-coverage, evidence: not available (needs a confidence on most covered predictions).
Risk-coverage, verified: not available (needs a confidence on most covered predictions).
Risk-coverage, full: not available (needs a confidence on most covered predictions).

*alerts tied on confidence are ordered by alert_id, so points inside a tied block reflect id order, not the model.*

## Table 10 - What the verifier did

*The verifier's agreement with human judgement was not measured (verifier spec 11.9). 'Rejected' means 'failed rule Vn', never 'was wrong'.*

|  | count |
|---|---|
| verdicts checked | 91 |
| claims | 518 |
| supported | 197 |
| rejected | 321 |
| supported under lenient (secondary) | 454 |
| claims with no anchor (V2 passes vacuously) | 245 |

| rule | rejected (any reason) | rejected (primary reason) |
|---|---|---|
| V1 | 0 | 0 |
| V2 | 36 | 36 |
| V3 | 305 | 277 |
| V4 | 28 | 8 |

| claims pointing | claims | supported | supported under lenient |
|---|---|---|---|
| benign | 87 | 12 | 63 |
| context | 399 | 180 | 374 |
| malicious | 32 | 5 | 17 |

Judgement terms causing V3 rejections, by family: `{"anomalous": 12, "benign": 25, "common": 93, "compromise": 2, "evasive": 9, "legitimate": 114, "malicious": 123, "normal": 53, "rare": 6, "suspicious": 6}`.
V3 exemptions applied: `{"cited": 94, "disjunction": 14, "quoted": 7}`.
Shape over all claims: `{"conflicting": 13, "descriptive": 51, "one_sided_benign": 23, "one_sided_malicious": 4}`.
Shape over supported claims: `{"descriptive": 79, "one_sided_benign": 7, "one_sided_malicious": 5}`.
Model's abstain reason agrees with its claims (Q3): `{"false": 14, "true": 77}`.
Policy reasons: `{"full": {"model_abstained": 91}, "verified": {"model_abstained": 91}}`.

## Figures

![Figure 1 - Coverage against precision](figure1.svg)

*Figure 1 - Coverage against precision (malicious), with 95% bootstrap intervals on both axes. A point whose precision is undefined sits below the axis, hollow. Points that coincide are drawn side by side and share one label; the tables hold the values.*

![Figure 2 - Why claims were rejected](figure2.svg)

*Figure 2 - Rejected claims by primary reason. The verifier's agreement with human judgement was not measured (verifier spec 11.9). 'Rejected' means 'failed rule Vn', never 'was wrong'.*
