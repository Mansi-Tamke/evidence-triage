# Labelling Protocol

**Project:** Evidence-Grounded LLM Framework for High-Precision Alert Triage in SOCs
**Version:** 1.0
**Written:** 2026-09-16, before any dataset was downloaded or any alert was viewed
**Authors:** Mansi Tamke, Pratiksha Paithankar

This protocol is fixed before data collection. Its Git commit timestamp is the evidence that the
rules were not shaped to fit model output. Any later change follows Section 8.

---

## 1. Purpose

Every alert in the corpus receives exactly one ground-truth label. The labels are the reference
against which every system configuration in this project is scored, so they must be:

- **decided by written rules**, not by impression;
- **traceable**, with each label carrying its source and a rationale;
- **independent of any model**: no label is ever set, checked or changed by looking at LLM output.

## 2. Unit of labelling

The unit is **one alert**: one detection-rule match on one event, as stored in the `Alert` record
(`corpus/models.py`). A label is about that alert only, not the wider incident it may belong to.

## 3. Label values

| Label | Meaning |
|---|---|
| `malicious` | The activity that triggered the alert is part of an adversary action (simulated attacks count as adversary actions). An analyst should escalate it. |
| `benign` | The activity is legitimate: administration, software behaviour, user activity or test noise. An analyst should close it. |

The ground truth is **binary**. There is no "unknown" or "abstain" label. Abstention is a possible
system *output*, scored as "not covered", never a ground-truth value. An alert that cannot be decided
under Section 5 is excluded (Section 6), not given a third label.

## 4. Label sources

Every label records one of three sources in `label_source`:

| Source | When it may be used | Evidence required in `rationale` |
|---|---|---|
| `dataset_metadata` | The dataset's own documentation describes this exact activity as the attack step: the same host, the same process or command, and a timestamp inside the documented attack window. | Dataset name, the documented step it matches, and the matching field(s). |
| `manual_review` | The alert comes from a real dataset but the documentation does not settle it, e.g. background activity recorded alongside a simulated attack. | Which Section 5 rule decided it, and the field values that triggered that rule. |
| `lookalike_template` | The alert was built by a look-alike template (Section 7). The template fixes the label by construction. | Template id and the deciding fact(s) the template changed. |

**Important:** an alert is **not** malicious just because it comes from an attack dataset. Attack
recordings also contain normal background activity, and a Sigma rule firing on that background is
labelled under `manual_review`, usually as `benign`.

## 5. Decision rules

Apply the rules in order. The first rule that decides the alert is the one recorded in the rationale.

**R1 - Documented attack step.** The alert matches an attack step described in the dataset
documentation (same host, process or command, inside the attack window) → `malicious`.

**R2 - Documented legitimate activity.** The alert matches activity the dataset or template
explicitly documents as legitimate → `benign`.

**R3 - Deciding facts.** Otherwise decide from observable facts only. An alert is `malicious` if
at least one of these indicators holds and no stronger benign explanation (R4) applies:

- execution from a user-writable location (Temp, Downloads, AppData, Public) of a binary that normally lives in a system path;
- a parent-child process relationship with no legitimate purpose (e.g. an Office application spawning a shell);
- obfuscated or encoded command content that decodes to download, execution or credential access;
- access to credential stores or LSASS memory by a process that is not a known security or backup product;
- network connection to an external destination immediately following a suspicious execution on the same host;
- persistence created (service, scheduled task, Run key) pointing at a user-writable path.

**R4 - Legitimate explanation.** The alert is `benign` if the triggering behaviour is fully
explained by a documented legitimate context visible in the alert or its documented context sources:

- the responsible process is a signed management, deployment, backup or security agent running from its install path;
- the account is a documented service or administrative account acting within its documented role;
- the destination is an internal or documented update/management endpoint;
- the activity falls inside a documented maintenance or deployment window on the affected host.

**R5 - Conflict.** If R3 and R4 both apply and the documented context does not resolve the conflict,
the alert is **excluded** (Section 6). It is never labelled by guessing.

**R6 - No oracle facts.** A label may only rest on information that exists in the alert or in the
context sources the system will be given in Module 2. A label that depends on knowledge the system
can never access (e.g. "we know the red team did this") is not allowed unless that fact is in the
dataset documentation used by R1.

## 6. Exclusions

An alert is excluded, and not labelled, when R5 applies, when a record is corrupt or incomplete, or
when it duplicates an alert already in the corpus. Every exclusion is logged in
`data/alerts/exclusions.jsonl` with the alert id, the reason and the rule applied. The number of
exclusions and their reasons are reported in the corpus datasheet. Excluding many hard cases would
make results look better than they are, so the exclusion rate is itself a reported figure.

## 7. Look-alike construction

A look-alike is a hand-built alert that shares a real alert's surface appearance (same detection
rule, same kind of command, same host and user vocabulary) but differs in the **deciding facts**
from Section 5, so that its correct label is the opposite of the real alert it was derived from.

1. **Every look-alike is derived from one real alert** (`provenance.derived_from`) and is paired with it
   under a shared `pair_id`. A pair always contains exactly two alerts with opposite labels.
2. **Both directions are required.** Templates must produce benign twins of malicious alerts *and*
   malicious twins of benign alerts. At least 30% of look-alikes must be malicious, so that
   "is it a look-alike?" never predicts the label.
3. **Change only the deciding facts.** A template states in writing which one to three fields it
   changes and which Section 5 rule the change triggers. Everything else stays as in the parent alert.
4. **The same rule still fires.** The look-alike must still match the detection rule of its parent.
   A look-alike the rule would not have produced is not a realistic alert.
5. **No artefacts.** Hostnames, usernames, paths, timestamp formats and field names are taken from the
   parent dataset's own vocabulary. No placeholder values (`test`, `example`, `foo`, `lookalike`).
6. **Templates are written before the split** (Step 1.10) and are not edited after the test set is frozen.

## 8. Split rules

1. The corpus is split into `dev` (about one third) and `test` (about two thirds).
2. **Pairs never cross the split.** Both members of a pair go to the same side.
3. The split is stratified by label and by origin, so both sides keep a similar class balance.
4. At least a quarter of look-alike templates are used **only** in `test`, giving a held-out-template
   slice that is reported separately. This tests whether prompts tuned on `dev` generalise beyond the
   templates they were tuned on.
5. After the split is frozen, its SHA-256 hash is stored in the corpus manifest. Prompts, thresholds
   and enrichment rules are developed and tuned on `dev` only. Nobody reads `test` alerts while
   developing Modules 2-4.

## 9. Keeping the answer away from the system

The label file and the alert file are stored separately. Additionally, the fields `origin` and
`provenance` are **never shown to the model or used by enrichment**. Module 2 builds the model-facing
view without them and a test enforces it. The scorer is the only component that joins alerts to labels.

## 10. Quality control

1. **Second labeller.** A second team member independently labels every `manual_review` alert and a
   random 20% sample of `dataset_metadata` alerts, without seeing the first label.
2. **Agreement.** Cohen's kappa is computed and reported. Target: kappa ≥ 0.80. Below that, the
   disagreeing cases are reviewed, the rule wording that caused them is clarified in a new protocol
   version, and the affected alerts are relabelled, all before the test set is frozen.
3. **Disagreements** are resolved by discussion against these rules. The pre-discussion labels of both
   labellers are kept for the kappa calculation.

## 11. Changes after the test set is frozen

A label may change after freezing only to correct a demonstrable error against this protocol. Each
change is logged in `docs/label-changelog.md` with: date, alert id, old label, new label, the rule
that shows the error, and **whether any model output for that alert had been seen**. Every reported
result is re-computed after a label change, and the number of post-freeze changes is disclosed.

## 12. Revision history

| Version | Date | Change |
|---|---|---|
| 1.0 | 2026-09-16 | Initial protocol, written before data collection. |