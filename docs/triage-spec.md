# Triage Specification

**Project:** Evidence-Grounded LLM Framework for High-Precision Alert Triage in SOCs
**Module:** 3 — LLM triage with citation-bearing structured output
**Version:** 1.7 (see Section 15)
**Written:** 2026-09-23, before any prompt existed and before any model had seen an evidence bundle
**Authors:** Mansi Tamke, Pratiksha Paithankar

This specification is fixed before the prompt exists. Its Git commit timestamp is the evidence that
the output schema was not shaped to fit what a model happened to produce. Any later change follows
Section 14.

It is the third of three documents that constrain this project before its results exist:
`docs/labelling-protocol.md` governs the answer key, `docs/evidence-spec.md` governs what the system
is allowed to know, and this one governs what the model is asked and how its answer is recorded.

---

## 1. Purpose

Module 3 turns one **evidence bundle** into one **recorded verdict**: a structured object in which
every claim cites an evidence id, produced by a named model under a named prompt, stored so that the
whole run can be re-derived without calling a model again.

It must satisfy four properties, and every rule below serves one of them:

| Property | Meaning |
|---|---|
| **Structured** | The output is a schema-valid object, not prose to be interpreted later. What the model decided is read by a parser, never by a person. |
| **Cited** | Every claim names the evidence ids it rests on. A claim with no citation is a defect, not a style. |
| **Traceable** | Every verdict records the exact bundle hash, view digest, prompt hash, model id and parameters that produced it. A result nobody can trace to an input is not a result. |
| **Re-derivable** | The raw response is stored. Re-running produces byte-identical verdicts from the cache, with no model call and no cost. |

## 2. Scope

**In scope.** Build a prompt from a pinned view; call a model; parse and structurally validate the
response; record the run.

**Out of scope, deliberately.**

1. **No support checking.** Module 3 checks that a cited evidence id **exists** in the bundle. It does
   **not** check whether that item supports the claim — that is Module 4's verifier, which
   re-evaluates the item's assertions with `enrich.evaluate`. Conflating the two would put the
   grounding check inside the component being graded.
2. **No final decision.** Module 4's abstention policy may escalate over a model that was confident.
   Module 3 records `model_decision` and nothing else; `final_decision` is Module 4's field. The two
   are named differently so that no reader of a result can be unsure which one a number came from.
3. **No scoring.** No precision, no coverage, no comparison. Module 3 does not open a label file, and
   `data/alerts/labels*.jsonl` is declared forbidden to `llm/` (Section 12).
4. **No view construction.** Module 2 renders; Module 3 prompts. Module 3 reads `views.jsonl` and
   never re-derives a view, so a run is traceable to the exact characters that produced it.
5. **No repair.** A response that does not parse is recorded as a failure of a declared kind
   (Section 9) and the alert has no verdict. Module 3 never re-prompts, reformats, or hand-fixes a
   response into validity, because a repaired output is not the output the model gave.

## 3. Objects

To be defined in `llm/models.py`; this section fixes their meaning.

| Object | Meaning |
|---|---|
| `Claim` | One assertion the model makes about the alert, with the evidence ids it rests on. |
| `ModelVerdict` | What the model said: its decision, its confidence, its claims, and optional unscored notes. |
| `Params` | The generation settings a call was made with. Part of a run's identity. |
| `PromptSpec` | A prompt version, its assembled text, and its SHA-256. |
| `RunRecord` | One (alert, configuration, run index) triple: the verdict if it parsed, the failure kind if it did not, and every hash needed to re-derive it. |

### 3.1 Claim

| Field | Type | Rule |
|---|---|---|
| `claim_id` | `C1`, `C2`, … | **Assigned by the parser**, gapless, in the order the model listed the claims. The model is not asked for this field, and one supplied anyway is discarded. Renumbering is not repair: nothing cites a claim and no measurement reads a claim id, so a model that writes `C1` then `C5` has mis-typed an index rather than made a different argument. Asking for it would add a failure mode — a JSON grammar can require the shape `C<digits>` but cannot require gaplessness — in exchange for no information. |
| `statement` | string, 1–300 chars | One assertion, in the model's own words. |
| `cites` | list of evidence ids | Rule R1–R5 below. |
| `supports` | `malicious` \| `benign` \| `context` | Which way this claim points. `context` is for a claim that neither incriminates nor exonerates. |

The 300-character ceiling matches the evidence spec's ceiling on an evidence statement. A claim that
needs more room is more than one claim, and Module 4 could not check it as a unit.

### 3.2 ModelVerdict

| Field | Type | Rule |
|---|---|---|
| `model_decision` | `malicious` \| `benign` \| `abstain` | The same three values as `corpus.score`'s `DECISIONS`, so a prediction file needs no translation. |
| `confidence` | float 0.0–1.0 | Required. Used for the risk-coverage curve Module 1's scorer already computes. |
| `claims` | list of `Claim` | Rule S3, and at most `MAX_CLAIMS` — see S5. |
| `abstain_reason` | `insufficient_evidence` \| `conflicting_evidence` \| `outside_scope` \| `null` | Required when and only when `model_decision` is `abstain`. A closed set, so Module 4 can compare the model's reason with its own policy's reason rather than parsing prose. |
| `notes` | string, ≤ 1000 chars, optional | Free text. **Never verified, never scored, never on the decision path** (Section 3.3). |

**S1 — Every field is required unless listed optional.** A missing field is a schema failure, not a
default. A verdict with no confidence is not a cautious verdict; it is an unusable one.

**S2 — The schema is closed.** An unexpected field is a failure. A model that invents
`"severity": "high"` is telling us the prompt is unclear, and silently dropping it would hide that.

**S3 — At least one claim, always.** Including when abstaining: *why* there is not enough to decide is
itself a claim, and on the five thinnest bundles in this corpus it is a claim the K12 absence evidence
directly supports. An abstention with no claims is indistinguishable from a model that gave up, and
Module 5 has to be able to tell those apart.

**S5 — At most six claims, capped in the grammar and asked for in the prompt, but NOT enforced by
the validator.** Measured at step 3.11 and forced on the design rather than chosen: with no ceiling
the model produced roughly one claim per three evidence items, so an 18-item bundle drew 7 claims and
a 35-item bundle drew more than 14 and ran out of output budget mid-string after twenty minutes. The
median bundle is 24 items, so most evidence calls would have failed. Bundle size was driving
generation cost as well as prefill cost, and generation is the expensive half.

Six is also defensible without the budget argument: the 14-claim response was visibly redundant — two
of its claims said the rule's publication status is `test` — and a triage note naming the six things
that matter is closer to what an analyst writes than an enumeration of the bundle. Module 4 verifies
each claim, so six well-founded claims is not a weaker test of grounding than fourteen padded ones.

**The validator does not enforce it, and that is deliberate.** The cap exists to bound cost, and cost
is paid per token generated: by the time a validator sees a seventh claim the twenty minutes are
spent. Rejecting the verdict would convert work that is well-formed and fully citation-checked into a
failure record and buy nothing. So the grammar prevents the overrun where prevention is free, the
prompt asks for restraint, and if a runtime turns out not to enforce an array length the conformance
report's claims-per-verdict spread reports it on the next run. It also keeps records written under an
earlier cap readable.

**Capping claims is not capping citations.** A cap on citations would force a model to omit part of a
claim's basis, distorting exactly what Module 4 measures; `llm/schema.py` refuses to do it for that
reason. A cap on claims asks for prioritisation, which is an ordinary constraint on an analyst.

**S4 — `model_decision` is what the model said, never what the system concluded.** Module 3 writes no
`final_decision`. In the `bare` and `evidence` configurations the two are identical **by declaration**,
and that identity is stated in the run record rather than assumed by a later reader.

### 3.3 Why free-text notes exist, and what stops them mattering

`notes` is the one unstructured field, and this project exists to argue against unstructured reasoning
being taken at face value. It is kept for one reason: at step 3.11 a prompt has to be diagnosed, and a
transcript of decisions with no visible reasoning is very hard to diagnose.

Three rules keep it harmless. **Module 4 never verifies it.** **Module 5 never scores it, and no
reported figure is computed from it.** **It is excluded from the decision path by the schema** — the
decision is `model_decision`, the support is `claims`, and `notes` is neither. A reader of a Module 5
transcript may read it to understand what happened; nobody may cite it as evidence that the system
reasoned well.

## 4. Citation rules

**R1 — Every claim cites at least one evidence id,** in every configuration whose view contains
evidence. The `bare` configuration is the declared exception (Section 7.3).

**R2 — Every cited id must exist in that alert's bundle.** Bundles are `E1..En`, gapless, so
existence is an integer range check. A citation to `E41` on a 24-item bundle is a failure of kind
`unknown_evidence_id` (Section 9). Module 3 checks existence and nothing more.

**R3 — The budget disclosure is not citable.** A bundle that dropped evidence under the 40-item
ceiling renders a disclosure sentence into its view (evidence spec, rule B4). It carries no evidence
id, because it is a fact about the bundle rather than about the alert and no assertion could support
it. A citation that tries to reach it is an `unknown_evidence_id`. One alert in this corpus
(`A-5a3930fedb9f`) has such a disclosure, and it is in the quarantine set precisely so the parser
meets this case during development rather than during a scored run.

**R4 — Duplicates within one claim collapse; the same id may be cited by several claims.** Citing
`E7` twice in one claim is one citation. Two claims both resting on `E7` are two claims.

**R5 — A claim's citations are the complete basis it is offered on.** The model may not cite one item
and mean three. Module 4 will judge the claim against exactly the items named, so anything unnamed is
not part of the claim.

## 5. Decisions and abstention

Two different things can produce an abstention, and the schema keeps them apart because the
`verified` → `full` comparison in Section 8 is what measures the second one.

| | Who decides | Recorded as |
|---|---|---|
| The model declines | the model | `model_decision = abstain`, with `abstain_reason` |
| The policy escalates | Module 4's deterministic policy | `final_decision = abstain` (Module 4's field) |

**Abstain is not a label.** `corpus/score.py` already fixes the measurement rules: an abstention is
never counted right or wrong, it lowers coverage, and precision and recall over the covered alerts are
reported as selective metrics. Module 3 inherits those rules rather than restating them.

**A missing verdict is not an abstention.** If a response fails to parse, the alert has no prediction,
and `corpus/score.py` counts a missing prediction as an **error**. A system that crashes on hard
alerts must not be able to look cautious. This is why Section 9 makes failure a counted outcome rather
than an exception to be swallowed.

## 6. What the model is given

**P1 — The view is used verbatim, from `views.jsonl`.** The prompt contains the view's exact
characters, and the run record stores the view's recorded SHA-256. Module 3 never re-renders a view.

**P2 — The prompt contributes no alert facts.** Not a restatement, not a summary, not a hint. Every
fact about the alert reaches the model through the view and nowhere else, or the ablation is comparing
two descriptions of the alert as well as two evidence conditions. Enforced by a test asserting the
view appears byte-for-byte inside the prompt and that removing the view leaves no alert content.

**P3 — The prompt states no prior over the labels.** It does not say how many alerts are malicious,
that benign cases exist, that some alerts are synthetic, that look-alike twins were constructed, or
anything else about the corpus's composition. A prompt that said "roughly a third are benign" would be
handing over the shape of the answer key, and every number afterwards would measure that sentence.

**P4 — The prompt never mentions origin, provenance, or the quarantine.** Structurally it cannot see
them: `llm/paths.py` forbids the files that carry them. P4 states the intent the structure enforces.

**P7 — The prompt contains no evidence id.** Not in an example, not in an illustration of the
citation format, nowhere. This is the rule easiest to break by accident and hardest to notice
afterwards: the natural way to explain a citation is to show one — `"cites": ["E4", "E7"]` — and
a small model shown `E4` and `E7` in its instructions will reach for `E4` and `E7`. That would
not be a formatting artefact; it would be a grounding result quietly produced by the prompt. The
schema is therefore described field by field in words, no worked example is given at all, and
the output shape is guaranteed by constrained decoding instead. Enforced by a test scanning the
instruction text for anything matching an evidence id, and by a second test forbidding any JSON
literal there.

**P5 — The prompt is versioned and hashed.** `prompt_version` is a string that changes whenever the
text changes; `prompt_sha256` is over the assembled text. Both are recorded per run, and step 3.12
re-assembles the prompt and compares. A result whose prompt cannot be reproduced is not a result.

**P6 — The prompt is frozen before the recorded runs, and the freeze is mechanical.** Prompt
iteration happens on the quarantine set only (`docs/labelling-protocol.md` section 8a). The
version used for the runs in Section 8 is fixed before those runs start and does not change
during them. `llm/prompt.py:PINNED_INSTRUCTION_DIGESTS` records what each instruction variant
hashed to when its version was declared, and a test compares: editing the text without
declaring a new version fails. So a run record's `prompt_version` names one exact text rather
than whatever `prompt.py` happened to say that day.

## 7. Configurations

### 7.1 The four

Named rather than numbered, because claim ids are already `C1..Cn`.

| Configuration | View | Verifier | Abstention policy | What it isolates |
|---|---|---|---|---|
| `bare` | `bare` | no | no | an LLM alone on the raw alert |
| `evidence` | `evidence` | no | no | what derived, citable evidence buys |
| `verified` | `evidence` | yes | no | what independently checking the citations buys |
| `full` | `evidence` | yes | yes | the whole system |

### 7.2 Three of the four are the same model call

`verified` and `full` change what happens to the model's **output**, not what it is shown. With
temperature 0 and the cache keyed on content (Section 10), `evidence`, `verified` and `full` resolve to
the **same cache entry** for the same alert. So a full pass is **two** model calls per alert, not four.

This is not an optimisation; it is a property that has to be true. If those three configurations ever
produced different model output for one alert, the differences between their scores would include
model variance as well as the effect of the verifier. Step 3.12 therefore checks it: for every alert,
the three configurations must name one cache key.

### 7.3 The `bare` configuration needs a different prompt, and this is a limitation

The `bare` view contains no evidence ids. A prompt requiring every claim to cite one cannot be
satisfied — there is nothing to cite. Two options, both imperfect:

- keep the prompt identical, and `bare` fails by construction. That is not a baseline, it is a rigged
  comparison.
- permit an empty `cites` list in `bare`, which means the prompt differs.

**This specification takes the second, and states the cost plainly: the `bare` → `evidence`
comparison measures the effect of evidence *and* of the citation requirement together, not evidence
alone.** The two prompts differ only in the citation instruction and in nothing else; the exact diff
is published verbatim in `docs/triage-datasheet.md`, and `bare` is the only configuration in which
`cites` may be empty. A reader who wants the effect of evidence alone cannot get it from this design,
and should be told so rather than left to assume.

## 8. Runs

**Headline pass.** Every alert, both views, temperature 0, one run each: 158 × 2 = 316 model calls,
covering all four configurations.

**Determinism is checked, not assumed, and is not the same as variance.** At temperature 0 a repeated
call measures floating-point and batching non-determinism in the runtime, not the model's uncertainty.
So determinism is a **check** — a sample of alerts re-run and compared by response hash — and variance
is a **separate experiment** at a stated temperature above zero, over the development split only,
reported as a stability measurement and never as a headline number.

**Every run is resumable and cached.** A run that stops halfway resumes from the cache. Re-running a
completed pass makes no model calls at all.

## 9. Failure is a measured outcome

**F1 — A response that cannot be used is recorded, counted and reported.** Never retried, never
repaired, never swallowed. The taxonomy is closed:

| Kind | Meaning |
|---|---|
| `empty_response` | the backend returned nothing |
| `not_json` | the response is not parseable as JSON |
| `schema_invalid` | parses, but violates Section 3 |
| `unknown_evidence_id` | cites an id not in the bundle (R2, R3) |
| `claim_without_citation` | a claim with empty `cites` outside the `bare` configuration (R1) |
| `context_overflow` | the assembled prompt exceeded the context budget and **was never sent** (D5) |
| `backend_error` | the model backend failed |
| `timeout` | the call exceeded its deadline |

**F2 — The counts must sum.** For each configuration, verdicts plus failures equals the number of
alerts attempted. A failure taxonomy that does not account for every alert is hiding one.

**F5 — Constrained decoding guarantees shape, not values, so `schema_invalid` stays reachable.**
A local runtime turns a JSON schema into a context-free grammar, and a grammar can require that a
field is a number while being unable to require that the number lies between 0 and 1. Measured on
`qwen3:4b` with this project's own schema, which declares `minimum: 0.0, maximum: 1.0`: the model
returned `"confidence": -1.5` and the grammar accepted it. The strict, closed `ModelVerdict` is
therefore the gate, not a formality behind one — and any claim that constraining the output makes
the parse rate perfect is false. What constraining removes is the nuisance of malformed JSON, which
was never the research question; what it cannot remove is a value that is well-typed and wrong.
Enumerations, required fields and types are enforced; ranges, lengths and conditional requirements
are not. The unconstrained-decoding figure reported in the datasheet measures the first; this rule
records that the second is measured by the failure counts in every run.

**F4 — When several kinds apply, one is reported, and which one is fixed.** The precedence is
`empty_response`, `not_json`, `schema_invalid`, `unknown_evidence_id`, `claim_without_citation`
(`llm/parse.py:FAILURE_PRECEDENCE`). Earliest-blocking first, and a citation to an id that does
not exist is reported ahead of a claim that cites nothing, because inventing evidence is a
graver grounding failure than omitting a reference to it. Without a declared order the counts in
a conformance report would be a property of the order the checks happened to run in rather than
of the responses.

**F3 — A failed alert has no prediction.** Per Section 5, `corpus/score.py` counts that as an error.
Module 3 does not emit a placeholder abstention to make the numbers tidier.

## 10. Determinism and caching

**D1 — Parameters are pinned and recorded.** Temperature, top-p, seed, context length and the output
format constraint are fixed per configuration, hashed into `params_sha256`, and stored in every run
record. A parameter that is not recorded cannot be reproduced.

**D2 — The cache is content-addressed.** The key is `(prompt_sha256, model_id, model_digest,
params_sha256)` and nothing else.

**D3 — The cache key never contains `alert_id`, `origin`, quarantine membership, the view name, or a
configuration name.** Two calls with the same prompt, model and parameters are the same call. Keying
on `alert_id` would be harmless-looking and would silently break the property in Section 7.2 — the
three evidence configurations would no longer be able to share an entry, and nothing would notice.

**D4 — Raw responses are stored verbatim,** as the bytes the backend returned, with their SHA-256.
Parsing is re-derived from those bytes by `python -m llm validate`, not trusted from a previous run.

**D5 — The prompt must fit the context window, and this is a hard failure, checked twice.**
Before the call, the assembled prompt is measured against the pinned context length minus a
declared reserve for the output; over budget, the call is **not made** and the alert is recorded
as `context_overflow` with `called` false. After the call, the runtime's own reported
prompt-token count is compared against the same budget; over it, the response is **discarded**
and the alert is recorded as `context_overflow` with `called` true. Both are needed because the
pre-call measure is an estimate — a local runtime exposes no tokeniser before generation — and
because an over-long prompt is not refused by the runtime but silently truncated. Local runtimes silently drop the front of an over-long prompt, which would leave a
model citing evidence it was never shown, in a record that looks entirely normal. This is the failure
mode most likely to corrupt a result invisibly, so it is a refusal rather than a warning.

**D6 — Nothing in a run record varies between identical runs, except timing.** Timings are recorded
outside the record's identity hash.

**D7 — A replay backend exists and reads only the cache.** The whole pipeline can be re-run, and the
whole test suite can pass, with no network and no model.

## 11. The run record

One object per (alert, configuration, run index). Every field below is required.

| Group | Fields |
|---|---|
| identity | `alert_id`, `configuration`, `run_index` |
| input | `view_name`, `view_sha256` (from `views.jsonl`, not re-derived), `bundle_hash` |
| prompt | `prompt_version`, `prompt_sha256` |
| model | `model_id`, `model_digest`, `params`, `params_sha256` |
| response | `called`, `cache_key`, `response_sha256` |
| outcome | `parse_ok`, `failure`, `verdict` |
| timing (outside identity) | `prompt_tokens`, `response_tokens`, `elapsed_ms` |

**X1 — No run record contains `origin`, `provenance`, a label, or quarantine membership.** Not in a
field, not in a log line, not in a filename.

**X4 — Exactly one of `verdict` and `failure` is present.** Never both, never neither.
`failure` carries a `kind` from Section 9 and a short `detail`; the kind alone is not enough to
diagnose anything. A record carrying both would let a failure be quietly scored as a decision,
which is what rule F3 forbids.

**X3 — `called` records whether the backend was reached, and `response_sha256` exists if and
only if there are bytes to hash.** A `context_overflow` may have `called`
either way, and that is the point of the field. Refused before the call, `called` is false and
there is no response. But a runtime that is asked for a prompt longer than its context window
does not refuse: it silently drops the FRONT of the prompt and answers anyway, and that is only
detectable afterwards, from the prompt-token count it reports. Then `called` is true, a response
exists, and it is worthless — the model answered about an alert it was shown part of and cited
evidence it never saw. That second case is the more dangerous one, because it produces a
normal-looking answer, and it is why D5 is a refusal and a post-call check rather than only a
refusal. A `backend_error` or a `timeout` reached the backend and got nothing back, so `called`
is true and there is still no response. Every other outcome,
including `empty_response`, has response bytes — an empty answer is an answer, it is cacheable,
and a re-run must reproduce it. `cache_key` is always present, because it is a function of the
prompt, the model and the parameters, all of which are known before any call is made.

**X2 — Predictions are exported, not computed.** A prediction file for `corpus score` is derived from
the run records in exactly the format `corpus/score.py` already documents — `alert_id`, `decision`,
`confidence`, `config` — and Module 3 does not score it.

## 12. Forbidden inputs

Declared in `llm/paths.py:FORBIDDEN_INPUTS`, listed here exactly rather than by pattern - a
contract written with a wildcard is where a file quietly escapes the list:

| Path | Why |
|---|---|
| `data/alerts/labels.jsonl` | the settled answer key |
| `data/alerts/labels-mansi.jsonl` | one labeller's pass |
| `data/alerts/labels-lookalike.jsonl` | the twins' labels, fixed by their template |
| `data/alerts/label-proposals.jsonl` | proposed labels under protocol rule R1 |
| `data/alerts/label-proposals-summary.json` | their distribution, which is the answer key's shape |
| `data/alerts/agreement.json` | inter-labeller agreement, computed from the answer key |
| `data/metadata/` | each file documents its recording's attack step, command, host and account: the oracle behind rule R1 |
| `data/alerts/real.jsonl` | carries `origin` and `provenance` |
| `data/alerts/lookalike.jsonl` | carries `origin` and `provenance`, and membership is what makes an alert synthetic |

The last two are forbidden to Module 3 although Module 2 required them. Module 2 built the bundles
from them, through `SafeAlert`, which has no `origin` and no `provenance` field. Module 3 needs
neither: every alert fact it uses is already in a bundle, in the form the model sees. Being *in*
`lookalike.jsonl` is what makes an alert synthetic, so a harness able to open it could tell real from
look-alike — and an ablation whose harness knew that, even only in a cache key, would not be worth
reporting. Declared in `llm/paths.py:FORBIDDEN_INPUTS`, checked cheaply by `python -m llm check`, and
proved at step 3.12 by a Python audit hook recording every file a real run opens.

**Quarantine membership is the one imperfection, and it is stated rather than hidden.**
`data/alerts/quarantine.json` lists real alerts only, because look-alikes are not eligible for it. So
membership implies `origin == "real"`. No metric is computed over quarantined alerts, so nothing
measured can be biased by it — but the file is used for exactly one thing, deciding which alerts step
3.11 may iterate on, and it must never become a prompt input, a cache key, or a feature.

## 13. Verification

`python -m llm triage` is a producer and trusts itself. `python -m llm validate` is the gate and
trusts nothing: it reads the run records as a stranger would and tries to reproduce every claim they
make.

1. **Every view digest matches `views.jsonl`** — the model saw the pinned characters.
2. **Every bundle hash matches `bundles.jsonl`** — those characters came from the pinned bundle.
3. **Every prompt re-assembles** to its recorded `prompt_sha256` under its recorded version.
4. **Every raw response re-hashes**, and **re-parses to the recorded verdict** — a re-derivation from
   the stored bytes, not a re-serialisation of what is already in memory.
5. **Every cited id exists** in that alert's bundle, re-checked against the bundle file.
6. **Every claim carries a citation** outside the `bare` configuration.
7. **The three evidence configurations share one cache key per alert** (Section 7.2).
8. **Verdicts plus failures equal alerts attempted**, per configuration (F2).
9. **No forbidden input was opened**, recorded through a Python audit hook over a real run, and no run
   record contains a forbidden field name.
10. **The prompt contains its view byte for byte** and contributes no alert facts (P2).

`verify_triage.py` runs the whole chain as a reader would, the companion to `verify_corpus.py` and
`verify_evidence.py`.

**What the gate cannot check:** whether a claim is a fair reading of the evidence it cites. That is
Module 4's verifier, and it is the point of the project rather than an omission here.

## 14. Changes to this specification

A change after any model output has been seen is recorded in Section 15 with the date, the rule
affected, and **whether any model output had been seen at the time**. Every affected run is
re-executed or withdrawn, and any Module 4–5 result computed from the old records is recomputed or
withdrawn. A change to the prompt, the schema, or the parameters after the runs in Section 8 have
begun invalidates those runs; it does not amend them.

**This module crossed a line the earlier ones did not, on 2026-09-26.** Every change to
`docs/evidence-spec.md` before that date carries the note *"no model output had been seen at the time
of this change,"* and every one of them is true. At step 3.10b a language model was given the evidence
bundle for `A-176fab276208` — one quarantined alert, the `evidence` view, `qwen3:4b` and `qwen3:8b`,
one call each. **From that moment the guarantee is spent for the whole project.**

Three obligations follow, and they are not optional:

1. Any change to Module 1 or Module 2 from that date is recorded as having been made **after** model
   output was seen, in that module's own revision history, with no exception for a change that looks
   harmless.
2. Any figure computed from bundles built before such a change is recomputed or withdrawn.
3. The first output is preserved rather than described. `data/runs/` and the response cache are
   committed, so a reader can read what the model actually said on the first bundle it ever saw
   instead of taking this document's word for it.

Everything up to and including specification version 1.5 predates that call. Version 1.6 is the first
that does not, which is why it says so here rather than only in the table below.

## 15. Revision history

| Version | Date | Change |
|---|---|---|
| 1.7 | 2026-09-26 | New rule S5, from the first real conformance pass and the reason it stopped. With no ceiling on claims the model wrote about one per three evidence items: 7 claims on an 18-item bundle, more than 14 on a 35-item bundle, where it exhausted its 768-token output budget mid-string after 1,227 seconds. The median bundle is 24 items, so most evidence calls would have failed as `not_json`, at ten to twenty minutes each. Claims are now capped at 6 in the grammar and in the prompt but **not** in the validator, for the reason S5 gives. `max_output_tokens` raised to 1,024, which costs nothing unless used because generation is paid per token produced. `MAX_NOTES_CHARS` cut from 1,000 to 400: unverified, unscored prose was costing about a tenth of every call's generation time. Schema `s2`, prompt `t3`. The pilot records that produced this finding are kept under `data/runs/t2-qwen3-4b-d4d684bd4ce8` rather than discarded — they are the evidence for the change. Model output on evidence bundles HAD been seen at the time of this change; that is what it is based on. |
| 1.6 | 2026-09-26 | **The methodological line is crossed.** Section 14 records that at step 3.10b a model was given a real evidence bundle for the first time (`A-176fab276208`, the `evidence` view, `qwen3:4b` and `qwen3:8b`), and what that obliges from here. No rule changes. Measured on that call, and recorded because both figures were guesses until now: a real bundle prompt tokenises at **3.88 characters per token**, against 5.59 for plain English and the 2.5 floor `llm/run.py` assumes, so rule D5's pre-call estimate over-states by about half and `num_ctx` 8192 keeps roughly twice the headroom it needs. Every version up to 1.5 predates any model output on a bundle; this is the first that does not. |
| 1.5 | 2026-09-26 | New rule F5, from the first measurements against a real runtime. Constrained decoding enforces structure and enumerations but not numeric ranges, because a context-free grammar cannot express one: `qwen3:4b` returned `"confidence": -1.5` against a schema declaring `minimum: 0.0`. `schema_invalid` is therefore a reachable outcome under constrained decoding rather than an impossible one, and the strict `ModelVerdict` is the gate rather than a formality. A `think` parameter was added to `Params` — reasoning models emit a thinking block that is paid for and reaches neither the verdict nor the record (2,651 characters on `qwen3:4b`), and since it changes what the model produces it must be hashed into a result's identity. No model output on an evidence bundle had been seen at the time of this change: both measurements are from synthetic filler. |
| 1.4 | 2026-09-24 | D5 becomes a check in two places rather than one, and X3 is relaxed to allow it. Version 1.3 treated a `context_overflow` as always pre-call, so `called` was required to be false. That models only the harmless half. A local runtime asked for a prompt longer than its context window does not refuse: it drops the front of the prompt and answers, and the only evidence is the prompt-token count it reports afterwards. So the post-call check exists too, the response is discarded, and `called` distinguishes a prompt that was refused from one that was truncated. Found while writing the backend interface, where it became clear the pre-call measure can only ever be an estimate. No model output had been seen at the time of this change. |
| 1.3 | 2026-09-23 | New rule F4: a declared precedence over the failure kinds, so a conformance report counts a property of the responses rather than of the order the checks run in. Section 3.1 made unambiguous where 1.0 was contradictory: it said `claim_id` was assigned by the parser while the prompt asked the model for it and the schema required gaplessness, which a JSON grammar cannot enforce. The parser now assigns it, the model is not asked, and the prompt moves to version `t2`. Found while writing `llm/parse.py`. No model output had been seen at the time of this change. |
| 1.2 | 2026-09-23 | New rule P7: the prompt contains no evidence id, in an example or anywhere else, because an instruction showing `E4` anchors a small model on `E4` and the result would look like grounding rather than like prompt design. Consequently the output schema is described in words with no worked example, and the output shape is guaranteed by constrained decoding. P6 restated: the freeze is mechanical, through pinned instruction digests, not a matter of remembering. Both arrived at while writing `llm/prompt.py`, which is the first artefact in this project a model will read. No model output had been seen at the time of this change. |
| 1.1 | 2026-09-23 | Section 11 corrected against the record as implemented in `llm/models.py`, in two places version 1.0 got wrong. **(a)** `called` added and `response_sha256` made conditional (new rule X3): 1.0 required `cache_key` and `response_sha256` on every record, which cannot hold, because a `context_overflow` is refused before the call is made and so has no response to hash, while a `backend_error` or `timeout` reaches the backend and gets nothing back. Requiring a hash of something that does not exist would have forced either a placeholder digest or a silently nullable field, and both make the re-derivation check in section 13 meaningless for exactly the records most worth examining. **(b)** `failure_kind` replaced by `failure`, a kind plus a short detail (new rule X4): a bare kind says a response did not parse but not what about it did not, which is the first thing anyone diagnosing step 3.11 needs. Both corrections were found by `tests/test_triage_spec.py`, which compares this document's tables against the enums and model fields rather than trusting them to agree. No model output had been seen at the time of this change. |
| 1.0 | 2026-09-23 | Initial specification, written before any prompt existed and before any model had seen an evidence bundle. Fixes the verdict schema, the citation rules, the closed failure taxonomy, the content-addressed cache, and the four configurations. Records two consequences of the design that cannot be engineered away and are stated as limitations instead: the `bare` configuration needs a minimally different prompt, so `bare` → `evidence` measures evidence and the citation requirement jointly (7.3); and quarantine membership implies a real alert, which is harmless for results but constrains what that file may be used for (12). |
