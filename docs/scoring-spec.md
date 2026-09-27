# Scoring Specification

**Project:** Evidence-Grounded LLM Framework for High-Precision Alert Triage in SOCs
**Module:** 5 — scoring and the four-configuration ablation
**Version:** 1.0 (see Section 11)
**Written:** 2026-09-27, before any scoring code existed, before the split was built, and before any
label had been joined to any prediction
**Authors:** Mansi Tamke, Pratiksha Paithankar

This is the fifth document that constrains the project before its results exist. The four before it
govern the answer key (`docs/labelling-protocol.md`), what the system may know
(`docs/evidence-spec.md`), what the model is asked (`docs/triage-spec.md`) and what the system
finally decides (`docs/verifier-spec.md`). This one governs **how those decisions are counted, and
which counts are reported**. Its Git commit timestamp is the evidence that the tables and figures
were chosen before anyone could see which of them look good.

Like the verifier specification, it is written after model output was seen, on the quarantine.
Section 11's first entry states exactly what had and had not been seen.

---

## 1. Purpose

Module 5 is the first module allowed to read labels. It joins the predictions Module 4 exported to
the ground truth, on the test split, once, and reports what it finds. It changes nothing in
Modules 1-4 and tunes nothing: every parameter that could have been tuned is frozen upstream, and
Module 5 declares none of its own (rule D1).

## 2. Scope

**In scope.** The four configurations (`bare`, `evidence`, `verified`, `full`), the one declared
sensitivity variant (`verified-lenient`, `full-lenient`, verifier spec T6), the five trivial
baselines of `corpus/baselines.py`, and descriptive counts of what the verifier did, all on the
`dev` and `test` splits.

**Out of scope.** Any new configuration, variant, threshold, prompt, rule or table. Any measurement
of whether the verifier agrees with a human (verifier spec 1.4 withdrew it; rule C1). Any figure
computed over the quarantine.

## 3. Preconditions

Scoring code may be written once this document is committed. **No split may be scored** until all of
the following hold, and `python -m scoring` checks every one it can check mechanically and refuses
to run otherwise.

**PRE1 — This specification is committed first.** No file under `scoring/` exists in any commit
earlier than the commit that adds this document.

**PRE2 — Labelling is complete.** `python -m corpus validate` reports label coverage PASS: every
alert outside the quarantine carries a label or a logged exclusion.

**PRE3 — The remaining labels are made blind to model output.** At the time of writing 82 alerts
outside the quarantine are unlabelled, and the Module 3 batch is writing model output for alerts
outside the quarantine. Until an alert's label is recorded, no labeller opens anything under
`data/runs/`, `data/decisions/` or `data/verifier/` concerning it, nor the output of any command
that prints a verdict. This cannot be checked by code. It is a declaration each labeller makes in
the results datasheet, alongside the date their last label was recorded; a labeller who cannot make
it says so, and the affected alerts are listed there.

**PRE4 — The split is built and frozen.** `data/alerts/split.json` exists, `python -m corpus split`
verifies it (exit 0), and every label record carries `dev`, `test` or `quarantine`. The split is
built from labels and group hashes only (`corpus/split.py`); no prediction is an input to it.

**PRE5 — Module 4's production pass has run and passed.** `data/decisions/<run_id>/` holds
`decisions.jsonl` and the six prediction files, `python -m verifier validate` passed on it, and it
is committed. Module 5 reads the committed run and records its `run_id`.

**PRE6 — The scorer is calibrated on `dev`.** `python -m corpus baselines --split dev` exits 0. A
failure of any arithmetic check stops Module 5. The one statistical check (the seeded coin flip
within 0.15 of the malicious share) can fail on a small split by chance; if it alone fails, that is
recorded with the observed values and scoring continues.

**PRE7 — Label changes follow the protocol.** Any label changed after the split is frozen is logged
in `docs/label-changelog.md` under protocol Section 11, and rule D5 applies.

## 4. What is scored

**E1 — The scorer is `corpus/score.py`, unchanged.** It was written in Module 1, before any model
existed, and its measurement rules are the project's. Module 5 imports it as a library
(`score`, `metrics`, `bootstrap_interval`, `pair_consistency`) and does not edit, copy or
re-implement any metric it defines. Its SHA-256 is recorded with every result.

**E2 — Always by split, never "all".** Every call names `dev` or `test`. Calling the scorer with no
split would include quarantined alerts that happen to carry a label, which Section 8a.3 of the
labelling protocol forbids.

**E3 — The quarantine is asserted absent, not assumed absent.** For every scored file, no id in
`data/alerts/quarantine.json` appears among the scored outcomes. A result file in which one does is
not written.

**E4 — The prediction files are Module 4's, byte for byte.** Module 5 reads
`data/decisions/<run_id>/predictions-<name>.jsonl` and records each file's SHA-256. It never adds,
removes or edits a prediction. In particular a failed alert stays missing, and the scorer counts it
as an error (triage spec F3, verifier spec P1); it is never filled in as an abstention.

**E5 — Each file's `config` field must match its file name.** A mismatch stops scoring.

**E6 — Outputs go to `data/results/<run_id>/<split>/`**, never into `data/decisions/`, so Module 4's
committed directory is never touched. Module 5 calls `score()` directly rather than
`python -m corpus score`, because the command writes its output beside the predictions file.

**E7 — The unit is the alert.** Every configuration is scored on the same set of alerts: the split.

## 5. Metrics

Every metric below is either produced by `corpus/score.py` or is a ratio of two counts it
produces. Nothing is fitted, modelled or decomposed.

**M1 — From `score.py`, reported as it defines them:** alerts, covered, coverage, abstained,
missing predictions, the confusion counts on covered alerts (TP, FP, TN, FN), precision
(malicious is the positive class), recall on covered alerts, recall over every malicious alert,
false positive rate, selective risk, and errors including missing.

**M2 — Benign-decision precision, TN / (TN + FN).** A SOC's saving comes from alerts it is safe to
close, and `score.py`'s precision says nothing about them. This is the same ratio for the other
direction, computed from `score.py`'s own confusion counts.

**M3 — Every rate is reported with its numerator and denominator.** "0.83 (5 / 6)", never "0.83".

**M4 — A rate with a zero denominator is "undefined (0 / 0)".** It is never written as 0 or 1 and
never omitted from a table. A configuration that covers no alert has undefined precision, and the
table says so.

**M5 — Intervals.** 95% percentile bootstrap intervals, from `score.bootstrap_interval`
(2,000 resamples of alerts, seed 20260920), for precision, benign-decision precision, recall on
covered alerts and coverage. Where it returns nothing (fewer than half the resamples define the
statistic), the table says "not estimable". No other interval method is used.

**M6 — Not reported: F1.** `score.py` returns no F1 when precision is exactly 0, where F1 is 0, so
it would be silently missing in exactly the case that matters; and F1 averages away the coverage
trade this project is about. It is left in the scorer's output files and not quoted.

**M7 — No hypothesis tests.** The test split will hold roughly 90 alerts and a configuration may
commit on only a handful of them. No p-value is computed and the word "significant" is not used.
Two configurations are compared by their counts and their intervals, and overlapping intervals are
stated as overlapping.

**M8 — `confidence` orders, never measures.** It is a three-level signal (verifier spec P6, triage
spec 1.12), not a probability. It is used in Table 9 and in `score.py`'s risk-coverage curve, and
nowhere else. It is never called calibrated, and no calibration metric (ECE, Brier, reliability
diagram) is computed, because computing one would present it as a probability.

## 6. What is reported

These tables and figures, and no others, are the results of Module 5. Each is produced for `test`
(the result) and for `dev` (Appendix, labelled dev, secondary). A table may show that something is
empty or undefined; it may not be dropped for that reason.

**Table 1 — The corpus as scored.** Per split: alerts, malicious, benign, real, look-alike, pairs,
look-alikes from held-out templates; the quarantine's size (18) as a count only; exclusions and
their reasons; the labelling agreement exactly as `data/alerts/agreement.json` records it, including
a null kappa if that is what it records.

**Table 2 — Completeness.** Per configuration, on the split: alerts, verdicts, failures by kind
(triage spec F1). Taken from `decisions.jsonl`. Verdicts plus failures equal alerts (F2), or the
table is not written.

**Table 3 — The headline.** One row per configuration, `bare`, `evidence`, `verified`, `full`: every
M1 quantity, M2, and the M5 intervals.

**Table 4 — The declared sensitivity variant.** `verified-lenient` and `full-lenient`, the same
columns as Table 3, placed directly beside the `verified` and `full` rows they vary. Secondary:
no conclusion rests on it alone (verifier spec T6).

**Table 5 — Baselines.** The five baselines of `corpus/baselines.py`, the same columns as Table 3.
`rule-severity` is what Sigma alone gives a SOC and is the bar a configuration has to clear.

**Table 6 — Transitions: what each step changed.** For each adjacent step, `bare → evidence`,
`evidence → verified`, `verified → full`, and for `evidence → full` overall, a cross-tabulation of
every alert's outcome in the earlier configuration (correct, wrong, abstained, missing) against the
later one. From it, the two counts the thesis turns on: **of the decisions the step withdrew, how
many had been correct and how many wrong**, beside the same split among the decisions it kept.
These are counts of alerts, not a rate of anything.

**Table 7 — Look-alike pairs.** Per configuration, from `score.pair_consistency`: pairs scored, both
correct, same decision for both, pairs with an abstention. With so few pairs this table is counts;
its rates are quoted only with M3.

**Table 8 — Slices.** Per configuration: real vs look-alike alerts, and seen-template vs
held-out-template look-alikes (labelling protocol 8.4). Rule level is in the Appendix only.

**Table 9 — Confidence.** Per configuration, covered alerts by each distinct `confidence` value:
count, correct, wrong. `score.py`'s risk-coverage curve is reported beneath it where the scorer
marks it available, with the statement that alerts tied on confidence are ordered by `alert_id`, so
points inside a tied block reflect id order and not the model.

**Table 10 — What the verifier did.** Label-free, from `decisions.jsonl`, on the split's alerts:
claims supported and rejected; rejections by rule, any reason and primary reason; claims with no
anchor; directional claims supported, by direction; judgement terms causing V3 rejections, by
family; `policy_reason` counts for `verified` and `full`; `shape_all` and `shape_supported`; the Q3
cross-check (`reason_agrees`). The same counts under `lenient` where they differ.

**Figure 1 — Coverage against precision.** One point per configuration, variant and baseline, on
test, with the M5 intervals as bars on both axes. A configuration whose precision is undefined is
drawn on the coverage axis and marked, not dropped.

**Figure 2 — Why claims were rejected.** Table 10's primary reasons, one bar per rule, for the
split's evidence verdicts.

## 7. How the results are described

**C1 — The verifier is not called accurate.** Its agreement with human judgement was not measured
(verifier spec 11.9). The write-up says what it rejected, by which rule, and what that did to the
decisions. "Rejected" means "failed rule Vn", never "was wrong".

**C2 — `bare → evidence` measures evidence and the citation requirement together** (triage spec
7.3). It is never described as the effect of evidence alone.

**C3 — `evidence`, `verified` and `full` are one model response per alert** (triage spec 7.2).
Differences between them are the verifier's and the policy's, and the write-up may say so; a
difference involving `bare` also contains a different prompt.

**C4 — The result is reported whichever way it falls.** If `verified` and `full` commit on few or no
test alerts, that is the finding: the coverage paid for the precision, read from Tables 3 and 6. If
they commit and their precision is no higher, that is the finding. No outcome is described as the
one expected.

**C5 — Scope of every claim.** One model (`qwen3:4b`), one prompt (`t4`), temperature 0, one run per
alert, one corpus of lab recordings and hand-built twins, roughly 90 test alerts. No result is
described as a property of LLM triage in general or of a production SOC.

**C6 — Measured quantities only** (triage spec 1.11 process note, verifier spec T7). No figure
obtained by regression, decomposition or extrapolation is written as a result. A result that was not
measured is not estimated in its place.

**C7 — The quarantine contributes no number.** Quarantine observations from the Module 4 datasheet
may be cited as quarantine observations, never beside or in place of a test figure.

**C8 — Class balance is stated beside every precision.** If the malicious share is high,
`all-malicious` scores a high precision by arithmetic, and Table 3 is read against Table 5.

## 8. Discipline

**D1 — Module 5 has no tunable parameter.** Bootstrap seed and sample count, the positive class and
the coverage points are `score.py`'s. Nothing is chosen by looking at `dev`, so `dev` exists here as
a rehearsal of the pipeline, not a tuning set.

**D2 — The order is fixed.** (1) This document committed. (2) Scoring code written and tested on
synthetic fixtures only; no test reads `data/alerts/labels.jsonl`. (3) PRE2-PRE6. (4) `dev` scored,
every table produced. (5) `test` scored, once.

**D3 — After `dev` is scored, nothing in Section 6 changes.** A defect in the scoring code found on
`dev` may be fixed; it is recorded in Section 11 with what had been seen. No table or figure is
added, removed or redefined.

**D4 — `test` is scored once, mechanically.** `python -m scoring test` refuses to run if
`data/results/<run_id>/test/` exists. The first run records the SHA-256 of `labels.jsonl`,
`split.json`, `quarantine.json`, `score.py`, this document and every prediction file.

**D5 — The one permitted re-score.** If a label is corrected under protocol Section 11 after `test`
was scored, `test` is re-scored into a new directory, both results are kept, and the write-up
reports both with the changelog entry. Nothing else reopens `test`.

**D6 — Modules 1-4 are not changed to improve a Module 5 number.** A defect found in them while
scoring is recorded as found after output was seen, and the verifier spec T5 and Section 12 rules
decide what it invalidates.

## 9. Verification

`python -m scoring validate` re-derives each result directory as a stranger would:

1. every input hash recorded in the result matches the file on disk;
2. every Table 3-5 figure re-derives from `score()` on the recorded prediction file;
3. every M2 figure equals TN / (TN + FN) of the recorded confusion counts;
4. no quarantined id is among the outcomes (E3);
5. Table 2's verdicts plus failures equal the split's alert count (F2);
6. Table 6's cells sum to the split's alert count, for every transition;
7. Table 10's counts re-derive from `decisions.jsonl` restricted to the split;
8. the output is byte-identical on a second run.

## 10. Known limitations

1. **Small numbers.** About 90 test alerts, and `verified` and `full` may commit on few. Intervals
   will be wide and some rates undefined; that is reported, not smoothed.
2. **Few benign alerts.** The benign class comes from background activity and eight twins, so
   benign-decision precision rests on few alerts and the pair tables on fewer.
3. **One model, one prompt, one run.** No variance across runs is measured here.
4. **`confidence` has three levels.** Table 9 and the curve can say little.
5. **The verifier's validity is unmeasured**, so Tables 6 and 10 say what it did, not whether it was
   right to.
6. **Labels are one team's judgement.** Their agreement is whatever `agreement.json` records.
7. **Labelling finished after model output existed.** PRE3 is a declaration, not a mechanism.

## 11. Revision history

| Version | Date | Change |
|---|---|---|
| 1.0 | 2026-09-27 | Initial specification, written before any file under `scoring/` existed. **State at the time of writing.** No label had been joined to any prediction. No production decision existed: `data/decisions/` was empty. The split had not been built (`data/alerts/split.json` absent; all 64 label records `unassigned`). 64 of 140 scoreable alerts were labelled (56 real, 8 look-alike); the class counts of those 64 (malicious 56, benign 8) were seen, in `data/alerts/validation.json`. The Module 3 batch (`t4-qwen3-4b-5c13b42cc24f`) held 66 records: `bare` 18 and `evidence` 18 for the quarantine, and `evidence` 30 for alerts outside it; the records outside the quarantine were counted by configuration and quarantine membership and **not opened**. Model and verifier output on the quarantine had been seen, as recorded in the verifier spec and datasheet. |
