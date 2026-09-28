# Module 5 — Theory: how the results are measured, and why this way

**Project:** Evidence-Grounded LLM Framework for High-Precision Alert Triage in SOCs
**Module:** 5 — scoring and the four-configuration ablation
**Companion to:** `docs/scoring-spec.md` (the rules) and the `scoring/` package (the code)
**Authors:** Mansi Tamke, Pratiksha Paithankar

This document explains the ideas behind Module 5 from first principles. It contains **no results**:
it was written before any split was scored, and every example number in it is from a made-up
six-alert corpus used in the tests, marked as such. Rule numbers in brackets (E3, M2, D4 …) point to
`docs/scoring-spec.md`.

---

## 1. What Module 5 is for

Modules 1–4 built a pipeline that ends in a decision for every alert: `malicious`, `benign` or
`abstain`. None of them was allowed to look at the correct answers. Module 5 is the first module that
may. Its job is to compare decisions with correct answers and report **how often the system was
right, how often it declined to decide, and what each part of the system changed** — honestly,
including when the answer is disappointing.

"Honestly" is a technical requirement, not a mood. A results chapter can mislead without a single
false number, by choosing which numbers to show after seeing them, by tuning on the data it reports,
or by quietly treating crashes as caution. Most of Module 5's design exists to make those mistakes
impossible rather than merely discouraged.

## 2. Why the rules were written before the code

`docs/scoring-spec.md` was committed (commit `0137222`) before any scoring code existed and before
the split was built. It lists every table and figure that will be reported (Section 6). This is
**pre-registration**: because the list is fixed and timestamped, nobody — including the authors — can
later drop a table because it looks bad or add one because it looks good. After the dev split is
scored, the list cannot change at all (D3).

## 3. The three kinds of alert: dev, test and quarantine

| Set | What it is for | Scored? |
|---|---|---|
| **quarantine** (18 alerts) | spent on developing the Module 3 prompt and the Module 4 verifier; model output was seen and things were changed in response | **never** (E3) |
| **dev** (about one third) | a rehearsal: run the whole scoring pipeline once to find defects in the code | yes, reported as secondary |
| **test** (about two thirds) | the result | yes, **once** (D4) |

**Why the quarantine can never be scored.** An alert is "spent" once someone has seen the model's
output on it and changed the system in response. A score on a spent alert measures how well the
system was fitted to that alert, not how well it works. The code checks this three times: when the
split is loaded, when outcomes are built, and in the finished output file.

**Why test is scored only once.** If test could be scored, looked at, and scored again after a
change, then test would silently become a tuning set. `python -m scoring score --split test` refuses
to run if a test result already exists (exit code 10). The one exception (D5) is a label shown to be
wrong under the labelling protocol and logged in `docs/label-changelog.md`; the re-score goes to a new
folder and both results are reported.

**Why dev exists if nothing is tuned.** Modules 2–4 are frozen, and Module 5 has no parameter of its
own (D1). Dev is scored first purely to find bugs in the scoring pipeline on data whose result does
not matter, before the one test run.

## 4. The confusion matrix

Every committed decision (malicious or benign) is compared with the label. With `malicious` as the
**positive class**:

| | label: malicious | label: benign |
|---|---|---|
| **decision: malicious** | TP — true positive: a real attack escalated | FP — false positive: an analyst's time wasted |
| **decision: benign** | FN — false negative: **an attack closed as harmless** | TN — true negative: noise correctly closed |

In a SOC the two errors are not equally bad. A false positive costs time; a false negative can cost
the organisation. Keep that asymmetry in mind for every metric below.

## 5. Abstention, coverage and "selective" metrics

The system may say `abstain`: "I will not decide this one; send it to a human." An abstention is
**not a label and never counted as right or wrong**. Instead it lowers **coverage**:

    coverage = covered alerts / all alerts        (covered = decided malicious or benign)

Precision and recall are then computed **only over the covered alerts** — these are called
*selective* metrics, because they describe the alerts the system selected to answer:

    precision (malicious)  = TP / (TP + FP)    "when it escalates, how often is it right?"
    recall (covered)       = TP / (TP + FN)    "of the attacks it decided on, how many did it catch?"
    selective risk         = (FP + FN) / covered   "how often is a committed decision wrong?"

**The trap, and how it is closed.** A system that abstains on everything difficult can show
excellent selective precision while doing almost nothing. So two more figures are always reported
beside it:

    recall (all malicious) = TP / every malicious alert in the split

Here an abstention on an attack counts as a miss. The gap between "recall (covered)" and "recall (all
malicious)" is **the price of abstaining**, in attacks not decided. And coverage itself is always in
the same row. A high precision is never quoted without its coverage.

**Missing is not abstaining (E4).** If the model's response could not be parsed, the alert has no
prediction at all. `corpus/score.py` counts that as an **error**, never an abstention, and
Module 4 deliberately leaves such alerts out of its prediction files so that this happens. Otherwise
a system that crashed on hard alerts would look cautious. The column "errors incl. missing" counts
FP + FN + missing.

## 6. Benign-decision precision (M2)

`score.py` reports precision for the malicious side only. But the saving a SOC hopes for comes from
alerts it can **safely close**. So Module 5 adds the mirror image:

    benign-decision precision = TN / (TN + FN)    "when it closes an alert, how often is that safe?"

Every FN in the denominator is an attack that was closed. This is the only metric Module 5 defines
itself, and it is a ratio of counts `score.py` already produces.

## 7. Why every rate carries its fraction (M3, M4)

The test split holds roughly 90 alerts, and a strict configuration may commit on only a handful.
"Precision 1.0" could mean 45 of 45 or 1 of 1; these are very different findings. So every rate is
written with its numerator and denominator: `0.6667 (4 / 6)`.

When the denominator is zero — for example, precision for a configuration that never said
`malicious` — the rate is **undefined**, written `undefined (0 / 0)`. It is never written as 0 (which
would say "always wrong") or 1 (which would say "always right"). A table may show that something is
empty; it may never drop the row.

## 8. Class balance, and why baselines matter (C8)

If most alerts in the test split are malicious, a system that escalates **everything** gets high
precision by arithmetic alone: its precision equals the malicious share. So every precision in the
report sits beside the split's malicious share, and Table 5 reports five trivial baselines scored the
same way:

| Baseline | What it does | Why it is there |
|---|---|---|
| all-malicious | escalate everything | precision = malicious share, recall 1 — the "never miss" extreme |
| all-benign | close everything | the "never bother an analyst" extreme |
| always-abstain | decide nothing | coverage 0 |
| random | a seeded coin flip | the floor any system must clear |
| rule-severity | high/critical Sigma rules → malicious | **what a SOC already gets from Sigma alone** — the bar an LLM must clear to earn its place |

These baselines also check the scorer itself: an all-malicious precision that did not equal the
malicious share would mean `score.py` was wrong (PRE6, run on dev).

## 9. Uncertainty: bootstrap intervals (M5)

With about 90 alerts, a single number is fragile: a few different alerts would give a different
precision. A **95% bootstrap interval** shows how fragile.

How it works, in plain terms:

1. Take the split's alerts and draw a new list of the same length, **with replacement** (some
   alerts appear twice, some not at all).
2. Compute the metric on that list.
3. Repeat 2,000 times, sort the 2,000 values, and report the values at the 2.5% and 97.5% marks.

The interval is the range the metric wanders over when the alerts are shuffled around. A **fixed
seed** (20260920, from `score.py`) makes the "random" draws identical on every run, so the interval
reproduces exactly on any machine. If fewer than half the resamples even define the metric (e.g.
precision when almost nothing is committed), the interval is **not estimable** and the report says so.

**Why no p-values or "significant" (M7).** With this few alerts, a hypothesis test would be
unreliable and would invite over-reading. Two configurations are compared by their counts and their
intervals, and overlapping intervals are described as overlapping.

## 10. The ablation: what each configuration isolates

An **ablation** removes one component at a time to see what it contributes.

| Configuration | What changes from the one before | What the difference measures |
|---|---|---|
| bare | — | the LLM alone on the raw alert |
| evidence | numbered evidence **and** a citation requirement | both together (C2) — this design cannot separate them |
| verified | the verifier withdraws decisions no supported claim backs | what checking citations buys |
| full | the abstention policy also withdraws on conflict or tainted support | what the policy buys |

**One response, three configurations (C3).** `evidence`, `verified` and `full` use the *same* model
response for each alert; they differ only in what deterministic code does afterwards. So any
difference between them is caused by the verifier and the policy, never by the model behaving
differently. `bare` uses a different prompt, so a difference involving `bare` includes the prompt
change too.

**Monotone by construction.** Module 4 can only withdraw a decision, never create or flip one. So
coverage can only fall from `evidence` to `verified` to `full`. The question is whether what it
withdraws are mostly the wrong decisions.

## 11. Table 6: reading the transitions

Precision alone cannot say *why* `full` differs from `evidence`. Table 6 follows each alert from one
configuration to the next and puts it in one of four boxes each time: correct, wrong, abstained,
missing.

* **Withdrawn** — committed before, abstained after. Split by whether the earlier decision was
  correct or wrong.
* **Kept** — committed before and after, split the same way.

*Made-up example (from the tests, not a result):* `evidence` commits on five alerts, three right and
two wrong. `full` withdraws one right and two wrong, and keeps two right and none wrong. Reading:
the withdrawal removed every wrong decision, at the cost of one correct one and of coverage.

These are **counts of alerts**, directly observed. They are the most direct test of the thesis
("does the verifier preferentially remove wrong decisions?"), and they involve no estimate at all.

## 12. Pairs, slices and held-out templates

**Look-alike pairs (Table 7).** Each look-alike was hand-built from a real alert, changing only the
facts that decide the label, so the two have opposite labels. Getting **both** right shows the
system reads the deciding facts; giving **both the same decision** is the failure the corpus was
built to expose — judging by surface appearance.

**Slices (Table 8).** The same metrics for real vs look-alike alerts, and for look-alikes from
templates seen in dev vs templates held out for test only. The held-out slice asks whether anything
learned on dev generalises to templates never seen. With few look-alikes, these are counts first.

## 13. Confidence, and why it is not a probability (M8)

The model reports a `confidence` with each verdict. On the quarantine it took only three values
(0.6, 0.7, 0.75), and nothing tested whether "0.75" means "right 75% of the time". So it is treated
as an **ordering signal only**, never a probability, and no calibration metric is computed —
computing one would present it as a probability.

Table 9 counts covered alerts, correct and wrong, at each confidence value. `score.py`'s
**risk-coverage curve** answers "if the system only answered its most confident alerts, how often
would it be wrong?". With three levels, many alerts tie; ties are ordered by alert ID, so points
inside a tied block reflect ID order, not the model. The report says so beside the curve.

## 14. Table 10: what the verifier did — and what it cannot tell you (C1)

The verifier checks four **necessary conditions** for each claim (V1 integrity, V2 anchors, V3 no new
judgement, V4 direction licensed). A claim that passes all four is "supported", which means *it
passed these checks*, not *it is true*. Table 10 counts supported and rejected claims, which rule
rejected them, and which judgement words caused V3 rejections.

**What it cannot tell you.** Whether a rejection was *right* needs an independent human judgement of
the same claims. That measurement was planned, withdrawn (verifier spec revision 1.4), and never
made. So this project **does not know how often the verifier agrees with a human analyst**, and the
write-up never calls it accurate. "Rejected" always means "failed rule Vn".

As a check on the counting code only, Table 10's code was run on Module 4's quarantine decisions and
reproduced every figure in `docs/verifier-datasheet.md` Section 2. That is a test, not a result: the
quarantine contributes no reported number (C7).

## 15. The one sensitivity analysis: lenient (Table 4)

A **sensitivity analysis** asks how much a result depends on one design choice. The verifier spec
declared exactly one in advance: **lenient**, which ignores V3. It shows what the judgement-word rule
costs in coverage. It is reported beside `verified` and `full`, marked secondary, and no conclusion
rests on it alone. No other variant may be invented now, because a variant chosen after seeing
results is a way of finding a number that looks good.

## 16. Reproducibility: fingerprints, determinism and the validator

* **Fingerprints.** `manifest.json` records the SHA-256 hash of every input: labels, split,
  quarantine list, `score.py`, the spec, `decisions.jsonl` and every prediction file. Changing one
  byte of any of them changes its hash.
* **Determinism.** `results.json` has sorted keys and no timestamps; scoring the same inputs twice
  gives byte-identical files. The git commit records when.
* **The validator.** `python -m scoring validate` re-derives each result as an outsider would:
  hashes unchanged; Tables 3–5 re-computed through a different path in `score.py` (on files);
  M2 recomputed from its counts; quarantine absent; Tables 2 and 6 sum to the split; Table 10
  rebuilt from the decisions; and every output file byte-identical when rebuilt.
* **Measured quantities only (C6).** Every number is a count or a ratio of counts. Nothing comes
  from a regression, a decomposition or an extrapolation.

## 17. How to read one row of Table 3

*Made-up example from the tests (six alerts):*

    evidence | coverage 0.6667 (4 / 6) | precision 0.5 (1 / 2) | benign-decision precision 0.5 (1 / 2)
             | recall (covered) 0.5 (1 / 2) | recall (all malicious) 0.25 (1 / 4)
             | TP 1  FP 1  TN 1  FN 1 | abstained 1 | missing 1 | errors incl. missing 3

Read it as: *of six alerts, it decided four, declined one, and failed on one. Of its two
escalations, one was an attack. Of its two closures, one was safe — the other closed an attack. It
caught one of the four attacks in the split. Three alerts ended in an error of some kind.*

## 18. What these results can and cannot claim (C4, C5)

**Can:** on this corpus, with this model (`qwen3:4b`), this prompt (`t4`), at temperature 0, one run
per alert, here is how often each configuration decided, how often it was right when it did, and
which decisions each step withdrew.

**Cannot:** that LLM triage works in general, that it would work in a production SOC, that the
verifier is accurate, or that `confidence` is a probability. And whichever way the result falls —
including `verified` and `full` committing on few or no alerts — it is reported as found. That trade
of coverage for precision *is* the thesis's question.

## 19. Glossary

| Term | Meaning |
|---|---|
| abstain | the system declines to decide and escalates to a human |
| ablation | removing one component at a time to measure what it contributes |
| bootstrap | estimating uncertainty by resampling the data with replacement |
| coverage | share of alerts the system decided |
| deterministic | same inputs, same output, every time |
| pre-registration | fixing what will be measured and reported before seeing results |
| quarantine | alerts spent on development, never scored |
| selective metric | a metric computed only over the alerts the system decided |
| SHA-256 | a fingerprint of a file; any change to the file changes it |
| sensitivity analysis | re-computing a result with one design choice varied |
