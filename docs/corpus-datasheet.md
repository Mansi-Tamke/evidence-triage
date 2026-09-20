# Corpus Datasheet

**Corpus:** SOC alert triage corpus for the Evidence-Grounded LLM Framework
**Built by:** Mansi Tamke, Pratiksha Paithankar — B.Tech CSIT (Cyber Security), Symbiosis Skills
and Professional University, academic year 2026-27
**Rebuild command:** `python verify_corpus.py`

This datasheet follows the structure of *Datasheets for Datasets* (Gebru et al.). Every figure it
quotes is produced by the pipeline itself and can be regenerated; none of them are typed in by hand.

---

## 1. Motivation

**Why was this corpus created?**
To measure whether an LLM that must cite evidence, have its citations checked by deterministic code,
and abstain when the evidence is thin, triages SOC alerts more precisely than the alternatives — and
to make that measurement honest. Published triage results are usually reported on alerts that are
obviously malicious, which makes precision look high and says nothing about the cases that cost a
SOC its time.

**What gap does it fill?**
Public alert datasets are almost entirely attack data. A corpus that contains only attacks cannot
measure false positives. This one deliberately contains benign activity recorded alongside the
attacks, plus hand-built look-alikes that share an alert's appearance and differ only in the facts
that decide the verdict.

## 2. Composition

**What does an instance represent?**
One alert: one detection rule matching one event, as defined by `Alert` in `corpus/models.py`.
An alert carries the rule that fired, a UTC timestamp, host, user, an analyst-visible event view,
and provenance back to the exact source record. It carries **no label**: the ground truth lives in a
separate file, and `python -m corpus validate` fails if any ground-truth field appears in an alert.

**How many instances are there?**
See `data/alerts/validation.json` for the live counts. The pipeline that produces them:

| Stage | Evidence file |
|---|---|
| 83,966 Windows events from 15 pinned attack recordings | `data/manifest-raw.json` |
| 2,076 Sigma rules selected from one pinned release | `data/rules-selected.json` |
| 965 raw detections from 73 rules | `data/detections/summary.json` |
| 150 normalised alerts after deduplication and the volume cap | `data/alerts/normalisation-summary.json` |
| Look-alike twins built from labelled parents | `data/alerts/lookalike-summary.json` |
| Ground truth, agreement and disagreements | `data/alerts/agreement.json` |
| Frozen dev/test split | `data/alerts/split.json` |

**Is any data missing?**
Yes, and deliberately. Two Sigma rules could not be evaluated (SQLite refuses their expression
depth) and are named in `data/detections/summary.json`. Forty-eight fields named by rules appear in
no event in this corpus and are listed there too. Alerts that could not be decided under the
protocol are excluded with a written reason in `data/alerts/exclusions-<labeller>.jsonl`.

**Does the corpus contain confidential or personal data?**
No. Every source recording is public, MIT-licensed lab data from OTRF Security-Datasets, with
fictional hosts and users (`WORKSTATION5`, `pgustavo`, `wardog`). No data from any real organisation
is included.

## 3. Collection process

**How was the data acquired?**
`python -m corpus fetch` downloads 15 dataset archives from **one fixed commit** of the
OTRF Security-Datasets repository (`d9d40ef123d2c87d5d3df28c96bcab4f0faccc87`), records the SHA-256
of every file, and refuses to proceed if any byte differs on a later run.

**How were alerts produced from it?**
`python -m corpus detect` runs the selected Sigma rules over the events with pySigma (pinned
versions, recorded in `data/detections/summary.json`) translated to SQLite queries. Matching follows
Sigma semantics rather than SQL defaults: case-insensitive comparison, a field absent from an event
treated as absent rather than as SQL NULL, and rules naming fields no event carries still run.

**Who collected it, and over what timeframe?**
The source recordings were captured by the Open Threat Research Forge between 2019 and 2023. The
corpus was assembled in September 2026.

## 4. Preprocessing and labelling

**What was done to the raw data?**
Collector and transport fields were removed from the event view. The rendered `Message` field is
dropped where structured fields carry the content and **kept** where they do not (PowerShell and some
Security events), because there it is the only content. Values longer than 2,000 characters are
truncated with a visible marker.

**How were duplicates and volume handled?**
Alert identifiers are derived from content (SHA-256 of rule, timestamp, host and event view), so
identical activity cannot enter twice. At most five alerts are kept per (rule, dataset) pair — the
earliest in the log — because one noisy rule fired 476 times and would otherwise dominate every
accuracy figure. Every dropped detection is counted in `data/alerts/normalisation-summary.json`.

**How were labels assigned?**
Under `docs/labelling-protocol.md`, which was written and committed **before any data was
downloaded**; its commit timestamp is the pre-registration evidence. Labels are binary
(malicious / benign). Abstention is a system output, never a label.

- Rule R1 (the alert matches an attack step the dataset documents) is applied by deterministic
  signals and confirmed by a human; `python -m corpus propose` records the reasoning.
- Everything else is decided by a human against rules R2–R4, with a written rationale naming the
  field values that decided it. The review tool offers only the rules that fit the chosen label, so
  "benign because R3" cannot be recorded.
- Conflicting or undecidable alerts are excluded under R5/R6, with reasons.

**Who labelled it, and how was quality checked?**
Two labellers working independently in separate files. Cohen's kappa and every disagreement are
reported in `data/alerts/agreement.json`; disagreements are never resolved silently. Rationales
that contradict their own label, or that repeat the tool's menu text, are flagged.

**How were the look-alikes built?**
Five templates (`corpus/lookalike.py`), each declaring which one to three fields it changes and why
that flips the verdict. Two guards: the parent's own Sigma rule is re-run against the twin and a
twin the rule would not have produced is rejected; and the generator reports a failure if fewer than
30% of twins are malicious, so "look-alike" cannot become a synonym for "benign".

## 5. Uses

**What is it for?**
Measuring alert triage: precision and recall on covered alerts, coverage and abstention rate,
pair consistency on look-alikes, and risk–coverage behaviour. The measurement rules are implemented
once, in `corpus/score.py`, and are calibrated against trivial baselines by
`python -m corpus baselines`.

**What should it not be used for?**
Training a detector. It is a small, deliberately curated evaluation set, not a representative sample
of SOC traffic. Absolute figures should not be read as SOC-wide performance; the corpus supports
comparison between configurations measured on the same alerts.

**What are its known limitations?**
- Windows endpoint telemetry only; no network, cloud or identity alerts.
- Attack activity comes from lab simulations, not live intrusions.
- The benign class is drawn from background activity inside attack recordings plus hand-built
  twins, so it under-represents the sheer variety of benign activity in a real SOC.
- Look-alike templates are authored by the same people who label, a bias mitigated by holding a
  quarter of templates out of the development set entirely.

## 6. Distribution and licensing

Source recordings: MIT (OTRF Security-Datasets). Detection rules: Detection Rule License 1.1
(SigmaHQ) — rule content is referenced by id and path, and the rule release is fetched by checksum
rather than vendored. Derived files in this repository (alerts, labels, splits, summaries) are the
authors' own work and are submitted as part of the project.

Large raw archives are **not** committed; `data/manifest-raw.json` lets anyone reproduce them
byte-for-byte with `python -m corpus fetch`.

## 7. Maintenance

The corpus rebuilds from its pinned sources with `python verify_corpus.py`. Labels may only change
after the test set is frozen to correct a demonstrable error against the protocol, logged in
`docs/label-changelog.md` with the reason and whether any model output for that alert had been seen;
every affected result is then recomputed and the change disclosed.

## 8. Current build

Paste the output of `python verify_corpus.py` here after each rebuild, so the datasheet always
states the figures of a specific, reproducible build.

```
(verify_corpus.py output)
```