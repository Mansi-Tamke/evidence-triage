# Verifier Specification

**Project:** Evidence-Grounded LLM Framework for High-Precision Alert Triage in SOCs
**Module:** 4 — grounding verifier and abstention policy
**Version:** 1.7 (see Section 13)
**Written:** 2026-09-27, before any verifier code existed and before the verifier had been run on
any verdict
**Authors:** Mansi Tamke, Pratiksha Paithankar

This specification is fixed before the verifier exists. Its Git commit timestamp is the evidence that
the support criteria were not shaped to fit what the verifier happened to accept or reject. Any later
change follows Section 12.

It is the fourth document that constrains this project before its results exist:
`docs/labelling-protocol.md` governs the answer key, `docs/evidence-spec.md` governs what the system
is allowed to know, `docs/triage-spec.md` governs what the model is asked and how its answer is
recorded, and this one governs **which of the model's claims the system believes, and what the system
finally decides.**

**Unlike the three before it, this document is written after model output was seen.** Section 13's
first entry states exactly what had been seen. It is not a document that can claim ignorance of the
model's behaviour; it can only claim that the verifier's criteria were fixed before the verifier was
measured against anything, and that nothing outside the quarantine was read.

---

## 1. Purpose

Module 4 takes one recorded verdict and produces one **decision record**: for every claim, whether
the system accepts it and why not if not; and for the alert, a `final_decision`.

It must satisfy four properties, and every rule below serves one of them:

| Property | Meaning |
|---|---|
| **Independent** | The verifier never calls a model, never reads the model's `confidence`, `abstain_reason` or `notes` as an input, and never reads a label. What it believes about a claim is computed from the claim's words, the items it cites, and the alert those items were derived from. |
| **Conservative** | Module 4 can only lower coverage. `final_decision` is always either the model's own decision or `abstain`. It never turns an abstention into a decision and never turns `malicious` into `benign` or back. |
| **Explained** | Every rejected claim carries the rule that rejected it and the exact words or items that failed. Every policy abstention carries the rule that produced it. A rejection nobody can read is a rejection nobody can audit. |
| **Re-derivable** | The decision records are a pure function of Module 3's run records, Module 2's bundles, the pinned reference data and this specification's tables. Re-running produces byte-identical output. |

## 2. Scope

**In scope.** Re-checking cited evidence; deciding, claim by claim, whether each claim is supported
by the items it cites; applying a deterministic policy per configuration; deriving an abstention
reason from the claims' own structure; exporting predictions in `corpus/score.py`'s format.

**Out of scope, deliberately.**

1. **No scoring.** No precision, no coverage, no comparison with a label. Module 4 does not open a
   label file (Section 3). That is Module 5.
2. **No model call, of any kind.** Not to judge a claim, not to paraphrase one, not as a tie-break.
   A verifier that asked a model whether a model was right would put the grounding check inside the
   component being graded, which is the conflation `docs/triage-spec.md` section 2.1 exists to avoid.
3. **No repair.** A rejected claim is not rewritten, shortened or re-cited into validity. A failed
   run record stays failed (rule P1).
4. **No change to Modules 1–3.** Module 4 reads their pinned output. If a fault is found upstream it
   is fixed there, under that module's own change rule and recorded as made after model output was
   seen, and every Module 4 output computed from the old records is recomputed or withdrawn.

## 3. Inputs, and what is forbidden

**G1 — Module 4 reads only these.**

| Path | What for |
|---|---|
| `data/runs/<run_id>/records.jsonl` | the verdicts, under the frozen prompt `t4` only |
| `data/runs/<run_id>/manifest.json` | which prompt, model and parameters the run used |
| `data/evidence/bundles.jsonl` | the items a claim cites, their kinds, statements and assertions, and the `SafeAlert` they were derived from |
| `data/evidence/manifest.json` | what the bundles file must hash to |
| `data/reference/*.json` via `data/manifest-enrich.json` | the reference store assertions resolve `ref.` subjects against |
| `data/alerts/quarantine.json` | **development tooling only** (rule G3) |

Records under prompts `t1`–`t3` are pilots. Module 4 does not process them.

**G2 — Forbidden inputs.** `verifier/paths.py:FORBIDDEN_INPUTS` contains every path in
`llm/paths.py:FORBIDDEN_INPUTS`, imported rather than copied so the two lists cannot drift, plus one:

| Path | Why |
|---|---|
| everything in `llm/paths.py:FORBIDDEN_INPUTS` | the answer key, the oracle behind it, and the origin of an alert (`docs/triage-spec.md` section 12) |
| `data/alerts/split.json` | a verifier that could tell development alerts from test alerts could behave differently on them. Module 5 reads the split; Module 4 has no use for it. |

**G3 — The quarantine list is a development input, never a production one.** `quarantine.json` is
opened by the development command (`python -m verifier dev`) to select which alerts development may
look at, and by nothing else. The production pass (`python -m verifier run`) must not open it, and the
audit in G4 lists it alongside the forbidden inputs for that pass. Quarantine membership never appears
in a decision record (rule X1).

**G4 — Proved, not asserted.** A Python audit hook, installed through `sys.addaudithook` before any
file is read, records every file opened during a real production pass and fails the gate if any path
in G2 or G3 was among them, naming the calling frame. As in Module 3, the hook is evidentiary rather
than preventive; that is why it reports which file and which line.

## 4. What "supported" means

### 4.1 The problem this definition has to solve

Module 2's evidence carries no judgement, by design (`docs/evidence-spec.md` section 2.4): no item
says that anything is suspicious, normal, legitimate or malicious. It follows that **no evidence item
can ever entail that an alert is malicious or benign.** If "supported" meant "the cited items prove
the claim", every directional claim would fail by construction, the system could never commit, and
the verifier would be measuring nothing.

A claim therefore has two layers, and they are tested differently:

| Layer | What it is | What a deterministic verifier can do |
|---|---|---|
| **Fact** | what the claim says the evidence shows: a value, a name, a path, a count | **check it**, against the words the model was shown |
| **Inference** | what the claim says the fact means, and which way it points | **bound it**: refuse inference the evidence does not license, without pretending to prove the inference that remains |

### 4.2 The definition

**A claim is SUPPORTED if and only if it passes all four checks V1–V4 (Section 5). Otherwise it is
REJECTED, and the decision record names every check it failed.**

**What "supported" does not mean.** V1–V4 are necessary conditions for support, not a proof of
entailment. A claim can quote exactly the right values from exactly the right items and still misread
them — invert a negation, confuse which of two sessions is interactive — and pass. Such a claim is
invisible to any check in this specification. So every result built on this verifier is reported as
**"passed the verifier"** and never as "shown to be correct" or "proved grounded", and Section 9
measures how often the verifier and a human reader disagree.

### 4.3 The chain the checks rest on

    claim words  --V2, V3-->  statements of the cited items   (what the model read)
    cited items  --V1------>  their assertions                (evidence spec rule A5: statement = assertions)
    assertions   --V1------>  the SafeAlert and the reference store

V2 and V3 compare the claim with the **statements** of the cited items, because the statement is what
the model was shown; a claim cannot be grounded in an assertion the model never read. V1 then re-checks
that each statement's assertions still hold, which is what ties the model's words back to the alert.

## 5. The claim checks

A claim is checked against **exactly** the items it cites and no others (`docs/triage-spec.md` rule
R5). An item cited by a different claim of the same verdict is not part of this claim's basis.

Claims in the `bare` configuration cite nothing (triage spec section 7.3) and are not checked; see P2.

### V1 — Integrity: every cited item still holds

For each cited evidence id, the item is taken from `bundles.jsonl` for that alert, and **every one of
its assertions** is re-evaluated with `enrich.evaluate.evaluate` against the bundle's `SafeAlert` and
the pinned reference store. One false assertion rejects the claim, with reason `V1` and the failing
assertion's subject.

This uses Module 2's own evaluator deliberately, so "this assertion holds" has one definition in the
project. A V1 failure is not expected, because Module 2's rule A3 made every assertion true at build
time; a V1 failure therefore means a bundle, a reference file or the evaluator changed under a run,
and it is reported as a fault as well as a rejection.

### V2 — Anchor grounding: every checkable value in the claim appears in what it cites

The claim's statement is scanned for **anchors**: spans that name a specific, checkable value. Every
anchor must be found in the statements of the cited items. One anchor not found rejects the claim,
with reason `V2` and the anchor text.

**Table A — anchor classes.** Extracted in this order. A span taken by an earlier class is not
scanned again by a later one, so one value is never two anchors.

| Order | Class | Shape | Example |
|---|---|---|---|
| A1 | `quoted` | text between `"` `"`, `“` `”`, `` ` `` `` ` ``, or `'` `'` where the opening `'` follows the start, whitespace or `(` and the closing `'` precedes the end, whitespace or punctuation; 1 to 300 characters inside | `'test'` |
| A2 | `url` | `http://` or `https://` followed by non-whitespace | |
| A3 | `path` | a drive path `X:\...` or a UNC path `\\...`, up to whitespace | `C:\Windows\System32\...` |
| A4 | `account` | `NAME\NAME` where each side is letters, digits, `.`, `-`, `_` or `$` | `THESHIRE\pgustavo` |
| A5 | `sid` | `S-1-` followed by dash-separated integers | `S-1-5-18` |
| A6 | `ipv4` | four dot-separated groups of one to three digits | |
| A7 | `hex` | `0x` followed by hexadecimal digits | `0x1010` |
| A8 | `attack_id` | `T` + four digits, optionally `.` + three digits; or `TA` + four digits | `T1059.001` |
| A9 | `filename` | a name ending in an extension from Table A-ext | `powershell.exe` |
| A10 | `switch` | `-` or `--` followed by a letter and then letters or digits, not preceded by a letter, digit or `-` | `-NoP` |
| A11 | `evidence_id` | `E` + digits, as a whole word | `E12` |
| A12 | `number` | digits, optionally grouped by `,` or with one decimal part, as a whole word | `4,559`, `0` |

**Table A-ext — file extensions recognised by A9:** `exe dll sys drv ocx cpl scr com ps1 psm1 psd1
bat cmd vbs vbe js jse wsf hta msi msu msp lnk inf reg zip rar 7z cab iso img dmp doc docx docm xls
xlsx xlsm ppt pptx pdf rtf txt log csv json xml ini dat tmp`.

**Matching.** Both the anchor and the concatenated statements of the cited items are normalised by:
N1 case folding; N2 collapsing whitespace runs to one space; N3 collapsing every run of backslashes to
one; N4 removing a `,` between digits; N5 stripping trailing `.`, `,`, `;`, `:`, `)` from the anchor.
Then:

- a `number` anchor is grounded if it equals, as a number, some `number` token in the cited
  statements (so `1` is not found inside `12`, and `4,559` equals `4559`);
- an `evidence_id` anchor is grounded if it is one of the claim's own cited ids;
- every other anchor is grounded if its normalised text is a substring of the normalised cited
  statements.

**A claim with no anchors passes V2 vacuously.** It is recorded as `anchored: false`, and the share of
unanchored claims is reported (Section 9), because a verifier that accepts most claims on a vacuous
pass is a weaker verifier than its acceptance rate suggests.

**Why V2 exists.** Rule R5 says a claim's citations are its complete basis. A claim that names a value
found only in an item it did not cite is resting on evidence it did not declare, and a claim that
names a value found in no item at all is inventing it. Both are the fact-layer failure this project
is built to catch, and neither is visible to Module 3, which checks only that cited ids exist.

### V3 — No new judgement

The claim's statement may not contain a **judgement term** from Table J unless a term of the **same
family** appears in the statement of at least one cited item. One such term rejects the claim, with
reason `V3` and the term.

A judgement term inside a `quoted` anchor (A1) is exempt from V3, because the quotation is already
checked by V2 and a quotation of a rule title such as "Suspicious Execution of ..." is a fact about
what the rule is called.

Negation does not exempt a term: "not malicious" is a judgement exactly as "malicious" is.

*A disjunction of the two directions is exempt (revision 1.5).* A term of the `malicious` family
joined by "or" to a term of the `benign` family, in either order — "malicious or benign",
"benign or malicious" — names both possibilities in order to say the evidence does not choose
between them. That asserts neither direction; it is the reasoning of abstention, not overreach.
Both terms of such a disjunction are exempt as `disjunction`. The exemption is deliberately
narrow: "not malicious", "does not indicate malicious intent", "no evidence of malicious
activity" and every other single-direction phrasing are still judgements. The pattern is part of
the pinned tables (X3).

**Table J — judgement terms, by family.** Whole words, case-folded, listed as explicit forms rather
than as stems or patterns; a contract written with a wildcard is where a word quietly escapes.

| Family | Forms |
|---|---|
| `malicious` | malicious, maliciously, malice, malware |
| `adversary` | attacker, attackers, adversary, adversaries, adversarial, intruder, intruders, threat, threats |
| `compromise` | compromise, compromised, compromising |
| `suspicious` | suspicious, suspiciously, suspicion |
| `anomalous` | anomalous, anomaly, anomalies, abnormal, abnormally, unusual, unusually, atypical |
| `rare` | rare, rarely, uncommon, uncommonly |
| `legitimate` | legitimate, legitimately, illegitimate, legit |
| `benign` | benign, harmless, innocuous |
| `normal` | normal, normally, typical, typically, routine, routinely, expected, ordinary |
| `common` | common, commonly |
| `safe` | safe, safely, trusted, trustworthy, untrusted |
| `authorised` | authorised, authorized, unauthorised, unauthorized |
| `evasive` | evasion, evasive, evade, evades, evading, obfuscate, obfuscated, obfuscation, stealth, stealthy, conceal, concealed, concealment, disguise, disguised |

**What the table deliberately omits.** ATT&CK concepts (`execution`, `credential access`,
`persistence`): K3 items name them, and a claim repeating a tactic is a fact about the rule's tags,
checked by V4 rather than V3. Words that describe mechanism rather than worth (`hidden`, `encoded`,
`elevated`, `remote`): K4 and K6 statements use several of them, and they state what happened, not
whether it was acceptable. Hedges (`likely`, `may`, `could`): they weaken a claim rather than extend
it.

**Why V3 exists, and what it costs.** The model's direction belongs in the claim's `supports` field,
where V4 checks whether the cited evidence can bear it. A judgement written into the statement itself
— "typical for legitimate administrative tasks", "normal activity patterns" — is inference presented
in the grammar of a finding, and it is the overreach this project exists to catch. **The frozen prompt
`t4` never told the model to keep judgement out of its statements.** V3 therefore grades the output
against the evidence rather than against the instructions, and it may reject a large share of the
directional claims the model makes. That outcome is a result, not a defect to be tuned away, and rule
T6 declares in advance the one sensitivity analysis that shows what V3 costs.

### V4 — Direction licensed by evidence kind

Applies only to a claim whose `supports` is `malicious` or `benign`. At least one cited item must be
of a kind that **can** bear a direction under Table K. If none is, the claim is rejected with reason
`V4` and the kinds it cited.

**Table K — which evidence kinds may license a direction.**

| Kind | Licenses a direction | Why |
|---|---|---|
| K1 `rule_intent` | **no** | The rule that fired is why the alert exists. Citing what the rule looks for as evidence that it found it is circular. |
| K2 `rule_reliability` | yes | The rule author's own level, status and documented false positives are evidence about how often this rule is right, in both directions. |
| K3 `technique` | **no** | The ATT&CK mapping is the rule author's claim about the rule (evidence spec K3 limit), so it is circular for the same reason as K1. |
| K4 `process_identity` | yes | observed activity |
| K5 `process_lineage` | yes | observed activity |
| K6 `command_line` | yes | observed activity |
| K7 `file_path` | yes | observed activity |
| K8 `network_indicator` | yes | observed activity |
| K9 `account_context` | yes | observed activity |
| K10 `host_context` | yes | observed activity |
| K11 `prevalence` | **no** | "Widespread" means widespread across fifteen attack scenarios (evidence spec K11 limit). It is a statement about common software, not about the legitimacy of this activity, and the spec says so in the item's own policy disclosure. |
| K12 `absence` | **no** | Negative evidence exists so that thinness can be stated and cited (evidence spec K12). It is an input to abstention, not a reason to lean either way. |

A directional claim may cite K1, K3, K11 or K12 items **alongside** a licensing item; V4 only requires
that one licensing item is present. `context` claims are not subject to V4.

### V5 — Every check runs, and the order of reasons is fixed

All four checks run on every claim, and every failure is recorded, so that Section 9 can report each
check's own rejection count. The **primary** reason is the first failure in the order V1, V2, V3, V4:
fault before fact, fact before inference, the statement's words before the claim's direction.

### V6 — Recorded, not rejected: citations the claim does not use

A cited item that none of the claim's grounded anchors was found in is recorded as `unengaged`.
It does not reject the claim. Citing more than a claim needs is not overreach, and R5 already makes
the cited set the claim's complete basis, so over-citing narrows nothing the verifier relies on. The
count is a measured property, reported with the citation breadth Module 3 already measured.

## 6. The decision policy

The four configurations of `docs/triage-spec.md` section 7.1 differ here, and only here.

**P1 — A failed run record has no decision.** A record carrying `failure` produces a decision record
that carries the same failure and no `final_decision`. It is never turned into an abstention (triage
spec F3): a crash must not be able to look cautious. Exported predictions omit it, and
`corpus/score.py` counts the missing prediction as an error.

**P2 — `bare` and `evidence`: the model's decision stands, by declaration.** `final_decision =
model_decision`, `verifier_applied = false`, `policy_applied = false`. Claims are not checked. This
is triage spec rule S4, recorded rather than assumed.

**P3 — `verified`: the verifier runs and unsupported decisions are withdrawn.** Every claim is
checked. Then:

- if `model_decision` is `abstain`, `final_decision` is `abstain`;
- if `model_decision` is `malicious` or `benign` and at least one SUPPORTED claim has `supports`
  equal to it, `final_decision = model_decision`;
- otherwise `final_decision = abstain` with `policy_reason = decision_unsupported`.

**P4 — `full`: the verifier runs and the abstention policy decides.** `final_decision =
model_decision` if and only if all four hold:

1. `model_decision` is `malicious` or `benign`;
2. at least one SUPPORTED claim points the same way;
3. no SUPPORTED claim points the opposite way;
4. no REJECTED claim points the same way.

Otherwise `final_decision = abstain`, and `policy_reason` is the first condition that failed, in the
order: `model_abstained`, `decision_unsupported`, `conflicting_support`, `tainted_support`.

*Why condition 3.* Surviving evidence on both sides is the structural definition of conflict, and a
system that commits over its own accepted counter-evidence is guessing. *Why condition 4.* A decision
whose own argument contained a claim the verifier refused is an argument that reached its conclusion
partly by overreach; accepting the decision because its other claims happened to survive would reward
the model for padding. Both conditions are deliberately strict and neither has a threshold to tune.

**P5 — Monotone.** In every configuration `final_decision` is either `model_decision` or `abstain`.
Module 4 never promotes an abstention to a decision and never reverses a direction. A test asserts it
over every decision record.

**P6 — `confidence` is carried, never consumed.** It is copied unchanged into the decision record and
the exported prediction, because `corpus/score.py` uses it to order the risk-coverage curve. No policy
rule reads it. Triage spec revision 1.12 measured it as a coarse three-level signal and not a
calibrated probability, and Module 5 must say so wherever it appears. A test re-runs the policy with
every confidence replaced and asserts that no `final_decision` changes.

**P7 — The model's `abstain_reason` and `notes` are never inputs.** The same test replaces both and
asserts that no `final_decision` and no claim status changes.

**P8 — Verification is per response, policy is per configuration.** `verified` and `full` share one
cache entry with `evidence` for each alert (triage spec 7.2), so they carry byte-identical verdicts.
The claim checks are computed once per distinct `response_sha256` and applied to every configuration
that uses the verifier. Where a run holds only `evidence` records for an alert, as the quarantine pass
does, the `verified` and `full` decisions are derived from that record's verdict and marked
`derived_from_configuration = evidence`, which is legitimate only because 7.2 makes the verdicts
identical, and the gate re-checks that the cache keys agree.

*Which record a decision is built from (revision 1.7).* The **production pass** builds each
`verified` and `full` decision from that configuration's own run record whenever the run holds
one, and `derived_from_configuration` is then null: a decision should trace to the record it
describes, and gate item 1 checks exactly that. It derives from the `evidence` record only where
no own record exists. The **development run** always derives from the `evidence` record, because
it examines each response once. Both routes give the same verdict, because the three records share
one cache key and one response, and gate item 7 re-checks that on every alert.

## 7. The abstention reason, derived

**Q1 — Shape is derived from the claims' own `supports` values.** For every verdict, two shapes are
computed:

| Shape | Condition |
|---|---|
| `conflicting` | at least one `malicious` and at least one `benign` claim |
| `one_sided_malicious` | at least one `malicious`, no `benign` |
| `one_sided_benign` | at least one `benign`, no `malicious` |
| `descriptive` | only `context` claims |

`shape_all` is computed over every claim, which reproduces the label-free test recorded in triage
spec revision 1.12. `shape_supported` is computed over SUPPORTED claims only and is the one the policy
reflects.

**Q2 — The derived reason.** `conflicting` maps to `conflicting_evidence`; every other shape maps to
`insufficient_evidence`. `outside_scope` is never derived: nothing in a claim's structure can show
that an alert is outside the model's scope.

**Q3 — The model's reason is a cross-check, not an input.** When the model abstained, its
`abstain_reason` is compared with the reason derived from `shape_all`, and the record carries
`reason_agrees` as `true`, `false`, or `not_comparable` when the model said `outside_scope`. A
disagreement is a recorded signal about the model, reported in Module 5, and it changes nothing about
the decision (P7).

## 8. The decision record

One object per run record, written to `data/decisions/<run_id>/decisions.jsonl`, in the same order as
`records.jsonl`.

| Group | Fields |
|---|---|
| identity | `alert_id`, `configuration`, `run_index`, `derived_from_configuration` |
| provenance of the input | `run_record_identity_sha256`, `cache_key`, `response_sha256`, `bundle_hash` |
| versions | `verifier_spec_version`, `tables_sha256` |
| outcome | `failure` or (`model_decision`, `final_decision`, `policy_reason`, `confidence`) |
| flags | `verifier_applied`, `policy_applied` |
| claims | per claim: `claim_id`, `supports`, `cites`, `status`, `primary_reason`, `reasons`, `anchors` (each with class, text, grounded), `judgement_terms` (each with family, exempt), `licensing_kinds`, `unengaged` |
| structure | `shape_all`, `shape_supported`, `derived_reason`, `model_abstain_reason`, `reason_agrees` |

**X1 — Inherited unchanged from triage spec section 11.** No decision record contains `origin`,
`provenance`, a label, split membership or quarantine membership — not in a field, not in a log line,
not in a filename. Checked as both a key and a substring by the gate.

**X2 — Exactly one of `failure` and `final_decision`.** Never both, never neither (P1).

**X3 — `tables_sha256` pins Tables A, A-ext, J and K.** It is the SHA-256 of their canonical JSON
form as declared in code. `verifier/tables.py:PINNED_TABLES_SHA256` records the digest for each
specification version, and a test fails if the tables change without a new version being declared,
the same mechanism as prompt rule P6.

**X4 — Deterministic.** Two runs over the same inputs produce byte-identical `decisions.jsonl`. No
timestamps inside a record; the run manifest carries those.

**X5 — Predictions are exported, not scored.** One prediction file per configuration, in exactly the
format `corpus/score.py` documents: `alert_id`, `decision` (= `final_decision`), `confidence`,
`config`.

## 9. Development discipline

**T1 — All development happens on the quarantine, and only on it.** The development command selects
the 18 quarantined alerts from the `t4` run and ignores every other record in the file. This matters
concretely: the full-corpus batch appends to the same `records.jsonl`, and at the time of writing it
already holds 6 records for alerts outside the quarantine. They were counted and not opened.

**T2 — A human reference judgement, made before the verifier is run.** Before the verifier is run on
any verdict, **one annotator (Mansi Tamke)** judges each of the 99 claims in the 18 quarantine
`evidence` verdicts as `supported` or `unsupported`, against one written question: *is everything
this statement asserts either stated in the cited items or a direction the cited items can bear?*
The annotator works without verifier output and writes `data/verifier/reference-mansi.jsonl`, which
is the reference. A reference may be withdrawn and re-made only before the first verifier run on
the quarantine (recorded in `data/verifier/dev-run.json`), and every withdrawal is recorded in
Section 13 with the withdrawn file's commit; after that run the reference is final.

*Since revision 1.4, T3 is withdrawn.* The reference made under this rule was withdrawn from T3
after the first run (Section 13, revision 1.4), no second, blind judgement will be made, and the
reference's author cannot re-judge blind, having seen verifier output. The verifier's agreement
with human judgement is therefore not measured, and Section 11 says so. T4 changes, if any, are
made on stated principle and recorded as such; none can be reported as improving agreement. These are judgements about claims, not labels of alerts; no label file is involved.

*A second annotator is optional and, if added, is reported as secondary.* A sheet was issued to
Pratiksha Paithankar at step 4.4 and is not required. If it is completed later, it is imported only
by its author's own judging — never filled in by anyone else — and its import date is recorded
against the date the verifier was first run on the quarantine. A second judgement made after that
date is reported with that fact stated, as a check on the reference rather than a replacement for
it, together with raw agreement and Cohen's kappa. The reference itself is never revised to agree
with it.

**T3 — The verifier is measured against the reference.** On the 99 claims, against
`reference-mansi.jsonl`: how many the verifier
rejects that the reference calls supported, and how many it accepts that the reference calls
unsupported, reported per check. This is the verifier's validity figure. It rests on 99 claims from
18 structural extremes and is reported as directional evidence about the verifier, never as a rate
that generalises to the corpus.

**T4 — Tables may change only on the quarantine and only before the freeze.** A change to Tables A, J
or K after T3 is a revision recorded in Section 13 with the T3 figures before and after it. A change
may be motivated only by quarantine claims.

**T5 — The freeze is mechanical.** Before `python -m verifier run` reads any record outside the
quarantine, the specification version and `tables_sha256` are pinned, and the production pass
refuses to run if the tables in code do not hash to the pinned digest. After the freeze a change to
any rule or table invalidates every decision record produced under the old version; it does not
amend them.

**T6 — One sensitivity analysis, declared now.** The decision records carry every check's outcome
per claim, so a variant can be computed without re-running anything. Exactly one is declared:
**`lenient`**, in which a claim is supported if it passes V1, V2 and V4, ignoring V3. It shows what
the judgement-term rule costs in coverage. It is reported as secondary, beside the headline and never
in place of it. No other variant may be reported unless it is declared in a revision of this document
before any record outside the quarantine has been read by Module 4.

**T7 — Measured quantities only.** Figures recorded in Section 13 are counts and rates directly
observed on stated records. No figure obtained by regression, decomposition or extrapolation is
recorded as a measurement (the process note in triage spec revision 1.11).

## 10. Verification

`python -m verifier run` is a producer and trusts itself. `python -m verifier validate` is the gate
and reads the decision records as a stranger would.

1. **Every decision record traces to a run record** by identity hash, cache key and response hash.
2. **Every claim check re-derives**: the gate re-runs V1–V4 from the bundle and the tables and
   compares every status, reason and anchor.
3. **Every final decision re-derives** from the claim statuses under P2–P4.
4. **Monotone** (P5) over every record.
5. **Blind to confidence, abstain reason and notes** (P6, P7), by replacement.
6. **Failures pass through and are never decisions** (P1, X2); verdicts plus failures equal records.
7. **The three evidence configurations agree** on cache key and claim statuses per alert (P8).
8. **The tables hash to the pinned digest** (X3, T5).
9. **No forbidden input was opened**, through the audit hook of G4, and no record contains a
   forbidden field name (X1).
10. **Byte-identical on a second run** (X4).

**What the gate cannot check:** whether a claim that passed V1–V4 is a fair reading of its evidence.
That is what T2 and T3 measure, on the quarantine, by hand.

## 11. Known limitations

1. **Necessary conditions, not entailment.** A claim that quotes the right values and misreads them
   passes (Section 4.2). The T3 figure is the only estimate of how often.
2. **Paraphrase escapes V2.** "Ran with high privileges" names no anchor, so it is checked by V3 and
   V4 only. Unanchored claims pass V2 vacuously, and their share is reported.
3. **The judgement lexicon is finite and English.** "Nothing to worry about" carries a judgement and
   contains no term in Table J. The table is published so that the gap can be audited.
4. **V3 grades something the prompt did not ask for** (Section 5, V3). Coverage under `verified` and
   `full` may be low for that reason, and T6's `lenient` variant shows by how much.
5. **A verdict is a sample.** Claims are capped at six (triage spec S5) and the cap bound on most
   quarantine alerts, so the verifier checks the argument the model wrote down, not all the reasoning
   it did.
6. **P4's conditions 3 and 4 are strict by design.** They trade coverage for precision with no
   threshold, and that trade is what Module 5 measures.
7. **The validity figure is small and biased.** 99 claims from 18 alerts selected as structural
   extremes. It says whether the verifier behaves sensibly, not how it performs on the corpus.
8. **The reference is one person's judgement.** Under revision 1.2 the T2 reference was made by
   a single annotator who is also an author of the verifier's rules, so it is not independent of
   them in the way a second, uninvolved annotator would be, and no inter-annotator agreement
   supports it. The annotator was asked to judge as an analyst rather than by applying V1–V4, which
   reduces the dependence without removing it.
9. **The verifier's agreement with human judgement was not measured.** The T2 reference was
   withdrawn after the first run (revision 1.4) and no blind replacement exists, so T3 was never
   carried out. What the verifier rejects is fully recorded and explained per claim, and every
   rejection can be audited by a reader, but no figure in this project says how often a human
   analyst would agree with it.

## 12. Changes to this specification

A change after this version is recorded in Section 13 with the date, the rule affected, what had been
seen when it was made, and whether any record outside the quarantine had been read by Module 4 at the
time. Before the freeze of T5, changes follow T4. After it, every decision record produced under the
old version is re-derived or withdrawn, and any Module 5 figure computed from them is recomputed or
withdrawn.

## 13. Revision history

| Version | Date | Change |
|---|---|---|
| 1.7 | 2026-09-29 | **Rule P8 clarified: the production pass builds `verified` and `full` decisions from their own run records when they exist.** P8 had described only the case the quarantine produced — `evidence` records alone, so `verified` and `full` derived from them — and left unstated what happens when a run also records `verified` and `full`. The full-corpus batch does: 158 records in each of the four configurations, with 3 failures in each of `evidence`, `verified` and `full`. `verifier/production.py` already used a configuration's own record when present (written at step 4.10a), so **no code behaviour changes**; the specification now says so, and the development run is stated to derive always. Found when `tests/test_verifier_production.py` failed on the completed batch: the test copied every quarantine record into its fixture and assumed only `evidence` existed. The test is split into two, one for each route, and a new assertion checks that the three evidence-view configurations share one cache key per alert. Why the own record is preferred: a decision should trace to the run record it describes (gate item 1), and deriving where an own record exists would make `derived_from_configuration` claim a provenance the run did not need. Since the choice cannot change any verdict — the three records share one response — it cannot change any score. **The freeze is carried forward:** no rule's effect and no table changed, the tables digest for 1.7 equals 1.6's (`e1b9a8b3…`), and `FROZEN_SPEC_VERSION` moves to 1.7 so that rule X3's version check still binds. No production decision record existed when this was made (`data/decisions/` held none), so none is invalidated; the development decisions are re-labelled by re-running `dev run`, which reproduces identical claim checks. Model and verifier output HAD been seen at the time of this change. |
| 1.6 | 2026-09-27 | **The freeze of rule T5 is declared.** Tables A, A-ext, J (with the revision 1.5 disjunction pattern) and K are frozen at the digest `e1b9a8b3070cdfa03e59bd4ae5366a74de065f7030f5db76921e2f5f6fc8a5a6`, unchanged from 1.5, and `verifier/production.py:FROZEN_SPEC_VERSION` is set to `1.6`; the production pass refuses to run under any other version or digest. **Declared before Module 4 had read any run record outside the quarantine.** At the time of this change the Module 3 full-corpus batch was still running; Module 4 had counted the records in the run file by alert id and configuration to confirm the batch's progress, and had opened the content of none outside the quarantine. From this revision, a change to any rule or table invalidates every production decision record made under 1.6 (rule T5): it does not amend them, and the gate refuses records whose version is not the code's. The T6 `lenient` variant remains the only declared variant. Model and verifier output on the quarantine HAD been seen at the time of this change; no verifier output outside the quarantine had been produced. |
| 1.5 | 2026-09-27 | **V3 no longer rejects a disjunction of the two directions.** Fixes the defect recorded in revision 1.4: "…the evidence does not confirm whether this activity is malicious or benign" was rejected as a new judgement, though it asserts neither direction and is the reasoning of abstention. A `malicious`-family term joined by "or" to a `benign`-family term, in either order, is now exempt as `disjunction`; the pattern is added to the pinned tables, moving the digest to `e1b9a8b3…`. **Made after verifier output had been seen, on the stated principle, and not measured:** T3 is withdrawn, so there is no reference to say whether the change improves anything, and no figure may be reported as its effect on agreement. It was kept narrow on purpose, to the one construction whose meaning is unambiguous — both directions named, neither chosen — rather than widened to every hedge that appeared in the quarantine, which would be fitting V3 to this model's phrasing. The change in V3's rejection count on the quarantine is recorded when the development run is repeated under 1.5, as a count of what changed and not as an improvement. Model and verifier output HAD been seen at the time of this change. |
| 1.4 | 2026-09-27 | **The T2 reference is withdrawn from the T3 measurement, and T3 is withdrawn.** The first verifier run on the quarantine (`dev-run.json`, first run 2026-09-27T14:24:55Z) was compared with `reference-mansi.jsonl` as T3 requires, and reading the 65 disagreements showed the reference cannot serve as a yardstick: the two claims the Module 4 brief itself names as overreach (sheet rows 4 and 47, "typical for legitimate administrative tasks" and "indicating normal activity patterns") are judged supported, and the comments on the four claims judged unsupported do not describe those claims — three read "misreads E12" on claims (rows 17, 41, 96) that do not cite E12, one reads "adds 'legitimate'" on a claim without the word — and repeat the three example comments given in the judging instructions. The figures computed against it (strict 34/99 agreement, 9/14 unsupported caught, 9/69 rejections agreed; lenient 78/99, 2/14, 2/11), committed in `dev-compare.json`, are **withdrawn** and are not a measurement of the verifier; the file stays in the repository as the record of what was computed and why it was set aside. The reference cannot be re-made by its author, who has now seen verifier output: a second judgement by her would not be blind, and would be a measurement of the verifier by someone who knows its answers. The authors decided that no second, blind judgement will be made by Pratiksha Paithankar, whose sheet stays in the repository blank. **T3 is therefore withdrawn: the verifier's agreement with human judgement is not measured in this project,** and new limitation 9 says so. **Recorded now and not acted on:** reading the disagreements also showed a defect in V3 independent of any reference. At least nine rejected claims — sheet rows 23–28, 31, 55 and 93, identified by reading them, not by a rule — assert that the evidence does NOT establish either direction ("…so the activity cannot be confirmed to be malicious or benign"), which is the reasoning of abstention rather than overreach; V3 rejects them only because rule V3 says negation does not exempt a term, a rule written for "this is not malicious" and too broad for "this cannot be determined". It is not fixed in this revision; any fix is a separate revision, made on the stated principle rather than measured against a reference, because there is none. Every count in this entry is a direct count from `dev-decisions.jsonl`, `reference-mansi.jsonl` or the listed sheet rows; no table changed, and the tables digest for 1.4 equals 1.1's. Verifier output HAD been seen at the time of this change. |
| 1.3 | 2026-09-27 | **The first T2 reference was withdrawn and replaced, before the verifier had been run on any verdict.** The first import of `reference-mansi.jsonl`, committed in `becc425`, recorded **99 supported and 0 unsupported**. That cannot be squared with the Module 4 brief, which names two quarantine claims as overreach — the integrity-level-and-session claim on `A-006da83ff040` concluding "common for legitimate administrative tasks", and a claim concluding "normal activity patterns" from two event counts — and a reference that accepts every claim would score every rejection the verifier makes as a verifier error. The annotator cleared the judgement column and re-judged all 99 rows; the second import records **85 supported and 14 unsupported**, against the same issued sheet (sha256 `0299e6546db7…`). The first file is withdrawn and is not used by any measurement; it stays in Git history at `becc425` so the replacement can be audited rather than taken on trust. The replacement is permitted by T2 as written, because T2 requires only that the reference precede the first verifier run, and no verifier run had happened: `data/verifier/dev-run.json`, which the first successful run writes and never overwrites, did not exist at the time. Rule T2 is reworded to make the principle explicit. A code fault was fixed alongside, with no rule change: the import wrote the reference with `write_text`, which on Windows turns each line ending into CRLF, so a record file differed by platform; it now writes bytes, and the replacement file has LF endings. No table changed; the tables digest for 1.3 equals 1.1's. Model output had been seen at the time of this change, exactly as recorded for 1.0 and no more; no verifier output had been seen. |
| 1.2 | 2026-09-27 | **Rule T2 reduced from two annotators to one.** The authors decided that the second, independent judgement would not be made at this time; rather than leave T2 unmet or have one person fill both sheets — which would report one opinion twice as inter-annotator agreement — the rule now names a single annotator, and T3 measures the verifier against that one reference. What is lost is stated in new limitation 8: no agreement figure, and a reference made by an author of the rules it tests. Pratiksha Paithankar's sheet, issued blank at step 4.4, is kept unchanged in the repository as a record of what was issued, and T2 now says how it is reported if it is completed later. Made before any judgement had been imported and before the verifier had been run on any verdict. No table changed; the tables digest for 1.2 equals 1.1's. Model output had been seen at the time of this change, exactly as recorded for 1.0 and no more. |
| 1.1 | 2026-09-27 | **Table A patterns A6 (`ipv4`) and A8 (`attack_id`) corrected: both failed to find a value that ends a sentence.** Their closing look-ahead refused any following full stop, meant to stop `1.2.3.4.5` or `T1003.0015` from yielding a partial match, and so also refused `...to 10.9.9.9.` and `...tagged T1003.` — a claim ending in an address or a technique id would have carried no anchor for it and passed V2 vacuously on that value. Both now refuse a following digit or a full stop followed by a digit, and nothing else. The other ten classes were checked against the same sentence-final form and were already correct; a test now asserts it for all twelve. Found by a synthetic test written at step 4.5, before the verifier had been run on any verdict; no claim of any model was used to find or fix it. The wording of Table A is unchanged, because the prose already said "as a whole word" and the pattern did not implement it. Tables digest moves from `f1f57025…` (1.0) to `a57882e5…` (1.1), both pinned in `verifier/tables.py`. Model output had been seen at the time of this change, exactly as recorded for 1.0 and no more. |
| 1.0 | 2026-09-27 | Initial specification, written before any verifier code existed and before the verifier had been run on any verdict. Defines support as four necessary conditions (V1 integrity, V2 anchor grounding, V3 no new judgement, V4 direction licensed by evidence kind), a monotone per-configuration policy (P1–P8) that never reads `confidence`, `abstain_reason` or `notes`, an abstention reason derived from the claims' own structure (Q1–Q3), a human reference judgement made before the verifier is measured (T2), and one pre-declared sensitivity analysis (T6). **Model output HAD been seen at the time of this change**, and exactly what is stated here. Seen: the aggregate measurements of the 18-alert `t4` quarantine pass recorded in triage spec revisions 1.12 and 1.13 and the Module 4 brief, including two overreach examples quoted in the brief; and the full `evidence` verdict for one quarantined alert, `A-006da83ff040`, with its bundle, read while working out the definition. That verdict contains the words `legitimate`, `typical` and `commonly` and one claim resting on K1 alone and one on K11 alone; Tables J and K were written from the evidence specification's own limits rather than from that verdict, but they were written by people who had read it, and this is recorded rather than claimed otherwise. Directly counted from the quarantine `evidence` records: 18 verdicts, 99 claims, 79 `context`, 13 `benign`, 7 `malicious`. Not seen: any verdict of any alert outside the quarantine. The `t4` records file held 6 such records when this was written; they were counted by alert id against `quarantine.json` and not opened. |
