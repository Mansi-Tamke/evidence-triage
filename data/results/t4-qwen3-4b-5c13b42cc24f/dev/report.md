# Module 5 results - dev split

Run `t4-qwen3-4b-5c13b42cc24f`, scoring spec 1.0, 47 alerts. Generated from `results.json`; every input is fingerprinted in `manifest.json`.

**This is the dev split: a rehearsal of the pipeline, secondary to test (scoring spec D1).**

## Table 1 - The corpus as scored

|  | count |
|---|---|
| alerts | 47 |
| malicious | 32 |
| benign | 15 |
| real | 44 |
| look-alike | 3 |
| pairs | 3 |
| look-alikes from held-out templates | 0 |
| quarantine (never scored) | 18 |
| exclusions, whole corpus | 0 |

Held-out templates: LT-04. Exclusions by labeller and rule: `{}`. Labelling agreement as recorded: `{"agreed": 0, "alerts_judged_by_two_labellers": 0, "cohens_kappa": null, "disagreed": 0, "kappa_note": "kappa needs both labellers and at least two label values among the shared alerts", "kappa_target": 0.8, "raw_agreement": null}`.

## Table 2 - Completeness

| configuration | alerts | verdicts | failures | failures by kind |
|---|---|---|---|---|
| bare | 47 | 47 | 0 | none |
| evidence | 47 | 46 | 1 | schema_invalid 1 |
| verified | 47 | 46 | 1 | schema_invalid 1 |
| full | 47 | 46 | 1 | schema_invalid 1 |

## Tables 3 and 4 - Headline, with the declared sensitivity variant

Malicious share of this split: 32 / 47 (C8: read precision against Table 5). Rows marked *secondary* are the lenient variant (verifier spec T6), placed beside the row they vary; no conclusion rests on them alone.

| configuration | coverage | 95% CI | precision (malicious) | 95% CI | benign-decision precision | 95% CI | recall (covered) | 95% CI | recall (all malicious) | selective risk |
|---|---|---|---|---|---|---|---|---|---|---|
| bare | 0 (0 / 47) | [0, 0] | undefined (0 / 0) | not estimable | undefined (0 / 0) | not estimable | undefined (0 / 0) | not estimable | 0 (0 / 32) | undefined (0 / 0) |
| evidence | 0 (0 / 47) | [0, 0] | undefined (0 / 0) | not estimable | undefined (0 / 0) | not estimable | undefined (0 / 0) | not estimable | 0 (0 / 32) | undefined (0 / 0) |
| verified | 0 (0 / 47) | [0, 0] | undefined (0 / 0) | not estimable | undefined (0 / 0) | not estimable | undefined (0 / 0) | not estimable | 0 (0 / 32) | undefined (0 / 0) |
| verified-lenient *(secondary)* | 0 (0 / 47) | [0, 0] | undefined (0 / 0) | not estimable | undefined (0 / 0) | not estimable | undefined (0 / 0) | not estimable | 0 (0 / 32) | undefined (0 / 0) |
| full | 0 (0 / 47) | [0, 0] | undefined (0 / 0) | not estimable | undefined (0 / 0) | not estimable | undefined (0 / 0) | not estimable | 0 (0 / 32) | undefined (0 / 0) |
| full-lenient *(secondary)* | 0 (0 / 47) | [0, 0] | undefined (0 / 0) | not estimable | undefined (0 / 0) | not estimable | undefined (0 / 0) | not estimable | 0 (0 / 32) | undefined (0 / 0) |

| configuration | alerts | covered | abstained | missing | TP | FP | TN | FN | errors incl. missing |
|---|---|---|---|---|---|---|---|---|---|
| bare | 47 | 0 | 47 | 0 | 0 | 0 | 0 | 0 | 0 |
| evidence | 47 | 0 | 46 | 1 | 0 | 0 | 0 | 0 | 1 |
| verified | 47 | 0 | 46 | 1 | 0 | 0 | 0 | 0 | 1 |
| verified-lenient *(secondary)* | 47 | 0 | 46 | 1 | 0 | 0 | 0 | 0 | 1 |
| full | 47 | 0 | 46 | 1 | 0 | 0 | 0 | 0 | 1 |
| full-lenient *(secondary)* | 47 | 0 | 46 | 1 | 0 | 0 | 0 | 0 | 1 |

*bare -> evidence measures evidence AND the citation requirement together (triage spec 7.3), never evidence alone.* *evidence, verified and full are one model response per alert (triage spec 7.2); differences between them are the verifier's and the policy's.*

## Table 5 - Baselines

`rule-severity` is what Sigma alone gives a SOC: the bar a configuration has to clear.

| configuration | coverage | 95% CI | precision (malicious) | 95% CI | benign-decision precision | 95% CI | recall (covered) | 95% CI | recall (all malicious) | selective risk |
|---|---|---|---|---|---|---|---|---|---|---|
| all-malicious | 1 (47 / 47) | [1, 1] | 0.6809 (32 / 47) | [0.5532, 0.8085] | undefined (0 / 0) | not estimable | 1 (32 / 32) | [1, 1] | 1 (32 / 32) | 0.3191 (15 / 47) |
| all-benign | 1 (47 / 47) | [1, 1] | undefined (0 / 0) | not estimable | 0.3191 (15 / 47) | [0.1915, 0.4468] | 0 (0 / 32) | [0, 0] | 0 (0 / 32) | 0.6809 (32 / 47) |
| always-abstain | 0 (0 / 47) | [0, 0] | undefined (0 / 0) | not estimable | undefined (0 / 0) | not estimable | undefined (0 / 0) | not estimable | 0 (0 / 32) | undefined (0 / 0) |
| random | 1 (47 / 47) | [1, 1] | 0.7037 (19 / 27) | [0.5357, 0.8696] | 0.35 (7 / 20) | [0.1429, 0.5789] | 0.5938 (19 / 32) | [0.4286, 0.7667] | 0.5938 (19 / 32) | 0.4468 (21 / 47) |
| rule-severity | 1 (47 / 47) | [1, 1] | 0.8947 (17 / 19) | [0.7368, 1] | 0.4643 (13 / 28) | [0.2857, 0.6552] | 0.5312 (17 / 32) | [0.3462, 0.7037] | 0.5312 (17 / 32) | 0.3617 (17 / 47) |

| configuration | alerts | covered | abstained | missing | TP | FP | TN | FN | errors incl. missing |
|---|---|---|---|---|---|---|---|---|---|
| all-malicious | 47 | 47 | 0 | 0 | 32 | 15 | 0 | 0 | 15 |
| all-benign | 47 | 47 | 0 | 0 | 0 | 0 | 15 | 32 | 32 |
| always-abstain | 47 | 0 | 47 | 0 | 0 | 0 | 0 | 0 | 0 |
| random | 47 | 47 | 0 | 0 | 19 | 8 | 7 | 13 | 21 |
| rule-severity | 47 | 47 | 0 | 0 | 17 | 2 | 13 | 15 | 17 |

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
| abstained | 0 | 0 | 46 | 1 |
| missing | 0 | 0 | 0 | 0 |

**evidence->full** (rows: before, columns: after)

| before \ after | correct | wrong | abstained | missing |
|---|---|---|---|---|
| correct | 0 | 0 | 0 | 0 |
| wrong | 0 | 0 | 0 | 0 |
| abstained | 0 | 0 | 46 | 0 |
| missing | 0 | 0 | 0 | 1 |

**evidence->verified** (rows: before, columns: after)

| before \ after | correct | wrong | abstained | missing |
|---|---|---|---|---|
| correct | 0 | 0 | 0 | 0 |
| wrong | 0 | 0 | 0 | 0 |
| abstained | 0 | 0 | 46 | 0 |
| missing | 0 | 0 | 0 | 1 |

**verified->full** (rows: before, columns: after)

| before \ after | correct | wrong | abstained | missing |
|---|---|---|---|---|
| correct | 0 | 0 | 0 | 0 |
| wrong | 0 | 0 | 0 | 0 |
| abstained | 0 | 0 | 46 | 0 |
| missing | 0 | 0 | 0 | 1 |

## Table 7 - Look-alike pairs

| configuration | pairs | both correct | same decision for both | pairs with an abstention |
|---|---|---|---|---|
| bare | 3 | 0 (0 / 3) | 0 (0 / 3) | 3 |
| evidence | 3 | 0 (0 / 3) | 0 (0 / 3) | 3 |
| verified | 3 | 0 (0 / 3) | 0 (0 / 3) | 3 |
| full | 3 | 0 (0 / 3) | 0 (0 / 3) | 3 |

## Table 8 - Slices

| configuration | slice | alerts | coverage | precision (malicious) | benign-decision precision | errors incl. missing |
|---|---|---|---|---|---|---|
| bare | origin: lookalike | 3 | 0 (0 / 3) | undefined (0 / 0) | undefined (0 / 0) | 0 |
| bare | origin: real | 44 | 0 (0 / 44) | undefined (0 / 0) | undefined (0 / 0) | 0 |
| bare | template: held_out | 0 | undefined (0 / 0) | undefined (0 / 0) | undefined (0 / 0) | 0 |
| bare | template: seen | 3 | 0 (0 / 3) | undefined (0 / 0) | undefined (0 / 0) | 0 |
| evidence | origin: lookalike | 3 | 0 (0 / 3) | undefined (0 / 0) | undefined (0 / 0) | 0 |
| evidence | origin: real | 44 | 0 (0 / 44) | undefined (0 / 0) | undefined (0 / 0) | 1 |
| evidence | template: held_out | 0 | undefined (0 / 0) | undefined (0 / 0) | undefined (0 / 0) | 0 |
| evidence | template: seen | 3 | 0 (0 / 3) | undefined (0 / 0) | undefined (0 / 0) | 0 |
| verified | origin: lookalike | 3 | 0 (0 / 3) | undefined (0 / 0) | undefined (0 / 0) | 0 |
| verified | origin: real | 44 | 0 (0 / 44) | undefined (0 / 0) | undefined (0 / 0) | 1 |
| verified | template: held_out | 0 | undefined (0 / 0) | undefined (0 / 0) | undefined (0 / 0) | 0 |
| verified | template: seen | 3 | 0 (0 / 3) | undefined (0 / 0) | undefined (0 / 0) | 0 |
| full | origin: lookalike | 3 | 0 (0 / 3) | undefined (0 / 0) | undefined (0 / 0) | 0 |
| full | origin: real | 44 | 0 (0 / 44) | undefined (0 / 0) | undefined (0 / 0) | 1 |
| full | template: held_out | 0 | undefined (0 / 0) | undefined (0 / 0) | undefined (0 / 0) | 0 |
| full | template: seen | 3 | 0 (0 / 3) | undefined (0 / 0) | undefined (0 / 0) | 0 |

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
| verdicts checked | 46 |
| claims | 264 |
| supported | 107 |
| rejected | 157 |
| supported under lenient (secondary) | 224 |
| claims with no anchor (V2 passes vacuously) | 121 |

| rule | rejected (any reason) | rejected (primary reason) |
|---|---|---|
| V1 | 0 | 0 |
| V2 | 25 | 25 |
| V3 | 147 | 127 |
| V4 | 18 | 5 |

| claims pointing | claims | supported | supported under lenient |
|---|---|---|---|
| benign | 49 | 10 | 37 |
| context | 203 | 95 | 182 |
| malicious | 12 | 2 | 5 |

Judgement terms causing V3 rejections, by family: `{"adversary": 2, "anomalous": 4, "benign": 9, "common": 45, "compromise": 1, "evasive": 3, "legitimate": 57, "malicious": 63, "normal": 21, "rare": 6, "suspicious": 7}`.
V3 exemptions applied: `{"cited": 51, "disjunction": 8, "quoted": 4}`.
Shape over all claims: `{"conflicting": 7, "descriptive": 24, "one_sided_benign": 13, "one_sided_malicious": 2}`.
Shape over supported claims: `{"descriptive": 37, "one_sided_benign": 7, "one_sided_malicious": 2}`.
Model's abstain reason agrees with its claims (Q3): `{"false": 4, "true": 42}`.
Policy reasons: `{"full": {"model_abstained": 46}, "verified": {"model_abstained": 46}}`.

## Figures

![Figure 1 - Coverage against precision](figure1.svg)

*Figure 1 - Coverage against precision (malicious), with 95% bootstrap intervals on both axes. A point whose precision is undefined sits below the axis, hollow. Points that coincide are drawn side by side and share one label; the tables hold the values.*

![Figure 2 - Why claims were rejected](figure2.svg)

*Figure 2 - Rejected claims by primary reason. The verifier's agreement with human judgement was not measured (verifier spec 11.9). 'Rejected' means 'failed rule Vn', never 'was wrong'.*
