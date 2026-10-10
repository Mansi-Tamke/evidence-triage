# Triage Specification

**Project:** Evidence-Grounded LLM Framework for High-Precision Alert Triage in SOCs
**Module:** 3 — LLM triage with citation-bearing structured output
**Version:** 1.18 (see Section 15)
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
returned `"confidence": -1.5` and the grammar accepted it. A second instance came from the
full-corpus run and is the only failure kind it produced: three alerts returned a claim `statement`
containing a line break, which the validator rejects because a statement is one line. The grammar
enforced that the field was a string and could not enforce which characters a string may hold. Nine
records failed on it — the three `evidence` calls and, because those three configurations share one
cache entry, the same response again under `verified` and `full`. The strict, closed `ModelVerdict` is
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

**D6 — Nothing in a run record varies between identical runs, except timing and provenance.**
Both groups are recorded outside the record's identity hash, and Section 11's table names them
exactly: the timing group is what the same call may legitimately report differently on a second run
on the same machine, and the provenance group is how the record came to exist rather than what it
says. Everything else is inside the identity, so "the same run twice" is a hash comparison and not a
judgement. Moving a field out of the identity is therefore a specification change, never an
implementation detail: the exact membership of both sets is asserted in `tests/test_llm_models.py`
so that widening either one cannot pass unnoticed.

**D7 — A replay backend exists and reads only the cache.** The whole pipeline can be re-run, and the
whole test suite can pass, with no network and no model.

**D8 — A call's deadline is derived from that call's own size, never fixed.** The deadline for a
generation call is computed from the length of the assembled prompt and the output token budget,
against declared throughput floors for prefill and generation measured on the target hardware. A
fixed deadline is prohibited because its effect is not neutral. Call duration tracks bundle size, so
a fixed deadline removes the largest bundles and only those, biasing every downstream measurement
towards the small ones — and it does so invisibly, since the record it leaves looks like an ordinary
infrastructure failure rather than a sampling decision. A `timeout` must therefore mean the runtime
stopped responding, never that the alert was expensive. The wall-clock time a failed call spent
waiting is recorded like any other, because a cost figure that omits its failures is not a cost.

**D9 — A re-run may re-attempt an infrastructure failure, and may never re-attempt the model's own
output.** A `timeout` or a `backend_error` produced no model output at all, so a re-attempt cannot be
selecting for anything, and refusing to re-attempt would let an infrastructure fault quietly remove
alerts from the corpus — the same harm D8 prevents, arriving by a different route. Every other
failure kind *is* a response the model produced. Re-attempting one would mean calling the model
again because its first answer was not liked, and a corpus assembled that way records the attempts
that happened to succeed rather than what the model does. An `empty_response`, `not_json`,
`schema_invalid`, `unknown_evidence_id` or `claim_without_citation` therefore stands permanently and
is a **result**, not a mishap. A `context_overflow` is deterministic and excluded for that reason as
well. Re-attempting is always explicit: a re-run resumes by default and drops retryable records only
when asked to. The permitted set is declared in code as `RETRYABLE_FAILURES`, and it is constrained
to failures that left no response bytes to hash.

**D10 — Per-phase timing is recorded, not just a total, and cost is reported over first attempts
only.** The runtime reports prefill and generation durations separately; both are kept, because
prefill is compute-bound and generation is memory-bandwidth-bound and a single wall-clock figure
cannot say which one moved. A call retried after an infrastructure failure may reuse the runtime's
warm prefix cache — the abandoned request goes on computing server-side after the client stops
waiting — and so runs several times faster than a cold call. Its timing is therefore not
representative, `attempt` records which calls those are, and every cost statistic is computed over
`attempt == 0`. A projection built on pooled timings is too cheap, and the longer the projected run
the worse the error.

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
| timing (outside identity) | `prompt_tokens`, `response_tokens`, `elapsed_ms`, `prefill_ms`, `generate_ms`, `thinking_chars` |
| provenance (outside identity) | `attempt`, `done_reason`, `from_cache` |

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
3. **Every prompt re-assembles** to its recorded `prompt_sha256` — for records written under the
   **current** prompt version. Rule P6 pins the DIGEST of each superseded instruction text, not the
   text, and `prompt_sha256` covers the instructions and the view together, so a superseded
   version's prompt is not recomputable from the tree. `validate` says so per run directory rather
   than skipping it quietly. This is acceptable only because superseded versions are pilots that no
   result uses; a project needing cross-version reproducibility would have to keep the old texts.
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
| 1.18 | 2026-10-10 | **`t5` FROZEN at draft 1** under study 2 spec D3, after one quarantine pass (run `t5-qwen3-4b-0421dae44801`, 72 records = 18 alerts x 4 configurations, 36 model calls, same weights `359d7dd4bcda` and parameters `415695125ca1` as Study 1). D3 required a parse rate of at least 0.94 in both arms and no arm returning one lean on all 18. Measured: **parse rate 1.0 in both arms** (18 of 18 `bare`, 18 of 18 `evidence`, no failure of any kind), leans **`bare` 15 malicious / 3 benign** and **`evidence` 12 malicious / 6 benign**. Both criteria met on the first draft, so no revision was made and none may now be made (D4). The quarantine is unlabelled, so no accuracy was or could be computed. Recorded rather than acted on, because D3 does not cover it: `confidence` is **constant at 0.85 on all 18 `evidence` verdicts** (`bare`: 0.85 x14, 0.95 x2, 0.75 x2), the same failure mode `t3` showed at 0.95. `confidence` is never an input to the decision (verifier spec P6), so the ablation is unaffected, but the confidence and risk-coverage tables of the scoring spec will carry little information and Study 2 will say so. Claim directions under `evidence`: malicious 41, benign 19, context 7. `python -m llm validate --run t5-qwen3-4b-0421dae44801`: 1,608 checks passed, no forbidden input opened. |
| 1.17 | 2026-10-05 | **Study 2, prompt `t5` draft 1** (docs/study2-spec.md, committed first as `e6cafdf`). Study 1 (`t4`) is unchanged and stays the frozen basis of every Study 1 result. `t5` is the forced lean: ROLE now asks for the more likely reading, says the model must choose one of the two, and says the program withdraws a choice its cited claims do not bear out; `model_decision` loses `abstain`; `abstain_reason` leaves the output contract; and the sentence "Give at least one claim even when you decline to decide" loses its clause about declining. The confidence definition, the claim contract, the six-claim cap and both citation blocks are byte-identical to `t4` (study 2 spec C4, asserted by a test). New output schema `s3` (`9ae36c4792aa`) offers only `malicious` and `benign`; `s2` is unchanged and still hashes to `74b410a2b02c`. `schema_version_for` maps `t5` to `s3` and every earlier version to `s2`, so Study 1's run id `t4-qwen3-4b-5c13b42cc24f` re-derives unchanged. The parser refuses an abstention under `t5` as `schema_invalid` rather than relying on the grammar alone. From `t4` onward the instruction TEXT is kept in `prompt.TEXTS`, not only its digest, so `python -m llm validate` still re-assembles Study 1's prompts after `t5` became current: 14,703 checks pass, as before. `t5` digests: evidence `7f3b08141a1f`, bare `0ab4f2408053`. Written and pinned before any model saw `t5`. Model output on evidence bundles HAD been seen at the time of this change (Study 1). |
| 1.16 | 2026-09-29 | The full-corpus run is complete. No rule changes; rule F5 gains its second measured instance, and one finding is recorded that bears on every number Module 5 will report. **632 records: 158 alerts x 4 configurations, none missing**, from 283 model calls and 349 cache hits — the 316-against-632 saving of rule D3, measured rather than asserted. 28.7 hours of model time on the target laptop. Parse rate **0.9858**: 623 parsed, 9 failed, every failure `schema_invalid` and every one the same cause, a claim `statement` containing a line break (F5). Those nine are three alerts counted three times, because the three configurations sharing the `evidence` view share one cache entry, so one unparseable response fails under all three. They stand as results and were not retried; rule D9 forbids retrying a failure that carries model output, and relaxing a validator rule fixed before any model ran, in order to raise a parse rate, is what the frozen specification exists to prevent. `python -m llm validate` re-derives all four recorded runs: **14,703 checks passed, no forbidden input opened.** The ablation of Section 7.2, now over 155 alerts with both arms parsed rather than 18: mean `confidence` 0.627 in `bare` against 0.721 with evidence, raised on 110 alerts, lowered on 16, unchanged on 29 — a sign test far below any conventional threshold, and no longer the perfectly one-sided 14-of-14 the quarantine showed, which is the more believable shape. Directional claims, those supporting `malicious` or `benign` rather than merely `context`, rise from **29 of 819 (3.5 per cent) to 200 of 881 (22.7 per cent)**, and `conflicting_evidence` doubles from 7 to 14. The evidence layer demonstrably changes how this model reasons. **And the finding that matters most: all 623 parsed verdicts abstain. Coverage is zero in every configuration.** The quarantine's 18-of-18 abstention was therefore not an artefact of choosing structural extremes; it was the model's behaviour. Nothing here is recomputed or withdrawn — the figure is what the frozen prompt produced — but Module 5 cannot compute precision over an empty set of committed decisions, and Section 10 of the datasheet states what that does and does not leave measurable. Two defects of my own were fixed alongside: `llm/conformance.py` raised a `NameError` on the line reporting cache hits, which no earlier run reached because none had any, and the `validate` tests were re-scoped to a bounded sample after a full 632-record pass in each of six tests made the suite unusable. Model output on evidence bundles HAD been seen at the time of this change. |
| 1.15 | 2026-09-27 | `from_cache` added to the run record, before the full-corpus run rather than after it. Found while checking what step 3.13 will actually write: the ablation is four configurations over two distinct prompts, so three of the four share one cache entry per alert (rule D3), and roughly half of a 632-record corpus run is served without any model call. A cache hit returns zero tokens and zero timings by design, and **nothing in the record distinguished it from a call that simply reported nothing** — `called` is true for both, because X3 defines it as "there are response bytes to hash", not "a model ran". The cost statistics were already safe, because they filter on a non-zero duration, but the printed headline divided the total by a count of records rather than of calls, which would have read as "12,783s over 632 first attempts" when 316 calls were made: the same misattribution as the warm-prefix-cache contamination that revision 1.12 corrected, arriving from the other direction. So the fact is now recorded rather than inferred from zeros. `Completion` carries `from_cache`, `CachingBackend` sets it on the hit path, the record keeps it, and it joins `PROVENANCE_FIELDS` — outside identity, so a record served from the cache hashes equal to the one that paid for the bytes, which it must, since both are the same response. Conformance reports cache hits on their own line, computes every cost figure over first attempts that actually called a model, and warns when the number of calls and the number of reported durations disagree. Records written before this field existed default to `false` and load unchanged. The widening was caught by the test revision 1.9 added, which pins the exact membership of both excluded sets rather than checking a subset — it failed on the new field and had to be updated deliberately, which is what it is for. Model output on evidence bundles HAD been seen at the time of this change. |
| 1.14 | 2026-09-27 | Step 3.12 built: `python -m llm validate` and `verify_triage.py`, the gate Section 13 describes. No rule changes, and one **correction to Section 13's own claim**. Item 3 said every prompt re-assembles to its recorded digest "under its recorded version". It cannot. Rule P6 pins the DIGEST of each superseded instruction text and the tree keeps only the current text, while `prompt_sha256` covers the instructions and the view together — so a pinned instruction digest is not enough to recompute it, and a record written under a superseded version is unverifiable on that one point. This was found by running the new gate rather than by reading the spec: it reported 30 failures across the t2 and t3 pilots and none under the frozen t4, which is exactly the shape a real limitation makes. `validate` now states it per run directory instead of failing or skipping silently, and Section 13 item 3 says what is actually true. It is tolerable only because superseded versions are pilots that no result uses; a project needing cross-version reproducibility would have to keep the old texts, and that is recorded here rather than discovered by an examiner. The gate itself: an `OpenAudit` hook installed through `sys.addaudithook` before anything is read, watching every file open against the nine `FORBIDDEN_INPUTS` and naming the calling frame for any hit — evidentiary rather than preventive, since a hook cannot stop a read, which is why the report says which file and which line. Then, per record, the cache key re-derived from the record's own fields, the view and bundle digests against Module 2's pinned files, the prompt re-assembled where the version allows, the cached bytes re-hashed, the cached bytes **re-parsed** so that a verdict edited by hand does not survive, and X1 checked as both a key and a substring. Then, per run, Section 13.7's requirement that the configurations sharing the `evidence` view share one cache key — the property that makes the ablation cost 316 calls instead of 632 — and Section 13.8's F2 balance per configuration rather than only in total, because an ablation losing an alert from one arm and not another would still balance overall. **1,449 checks pass over the four recorded runs, with no forbidden input opened.** Three of Section 13's ten items had been declared in the spec and were missing from the first version of the code; they were added before this entry was written, and a test now asserts that each numbered item's distinctive wording appears in `llm/validate.py`, because a checklist longer than its implementation is how a gate comes to be trusted for something it never checked. Model output on evidence bundles HAD been seen at the time of this change. |
| 1.13 | 2026-09-27 | No rule changes. Records the `bare` half of the quarantine pass under the frozen prompt `t4`, which completes Module 3's model work on the quarantine and produces **the project's first ablation measurement, obtained without reading a single label.** 18 of 18 parsed; `cites` is empty on every claim of every `bare` verdict, which is rule 7.3's citation-block swap demonstrated rather than asserted. The two configurations differ in exactly one thing, the numbered evidence section, and both were run against the same prompt version, model digest and parameters, so a paired comparison is available per alert. **Adding evidence raised the model's confidence on 14 of 18 alerts, lowered it on none, and left 4 unchanged** — mean 0.603 bare against 0.722 with evidence, a difference of +0.119. Under a sign test that is two-sided p = 1.22e-4 against the null that the evidence section makes no difference; with n=18 and one model on a deliberately extreme alert set it is a directional result rather than an effect size, and it is reported as such. The same comparison in the claims themselves is larger: directional claims — those supporting `malicious` or `benign` rather than `context` — rise from **2 of 88 in `bare` to 20 of 99 with evidence**, so without numbered evidence this model almost never takes a position, and describes instead. Both figures matter for what revision 1.12 froze: under prompt `t3`, with `confidence` pinned at 0.95 on every verdict, this ablation would have registered **exactly zero** signal on that field. Making the field able to respond to the ablation at all is the justification for `t4`, and it is a better one than the within-configuration spread that motivated the change. Two properties are unchanged by the evidence section and must not be read as ablation findings: every verdict in both configurations abstains, and `abstain_reason` stays dominated by `insufficient_evidence` (17 of 18 bare, 16 of 18 evidence). The quarantine is 18 structural extremes chosen to include corpus maxima and minima, so its abstention rate predicts nothing about the corpus and step 3.15 remains the only source of coverage. Cost, over first attempts with per-phase timings (rule D10): `bare` 4,390s total and 202s median against `evidence` 8,393s and 393s median, with `bare` prompts prefilling at 0.0392 s/token against 0.0694. Re-projecting step 3.15 from these measured per-phase costs rather than a pooled fit gives **17.5 hours for the evidence pass and 9.1 for the bare pass, 26.6 hours in total** over 158 alerts, revising the 30.3 hours estimated in revision 1.12 from evidence-only data. Model output on evidence bundles HAD been seen at the time of this change. |
| 1.12 | 2026-09-27 | **Prompt `t4` is frozen, and rule D8's throughput floors are corrected by direct measurement.** The t4 quarantine pass parsed 18 of 18. Both fields t4 targeted moved, and the abstention count stayed at 18 of 18, so the caveat recorded in revision 1.10 does not need invoking: the change altered what the model says about *why* it declined and not *how often*, which is what a byte-identical `ROLE` block was meant to guarantee. `confidence` went from one distinct value across all 18 verdicts (0.95) to three (0.6 once, 0.7 seven times, 0.75 ten times). It correlates +0.376 with evidence-view size, +0.191 with claim count and −0.058 with total citations, so it is no longer a constant but it is a coarse three-level signal weakly tracking how much evidence was shown, not a calibrated probability — and because every verdict abstained there is **no observation of `confidence` on a committed decision at all**, so nothing can be said about its calibration where calibration would matter. Module 4 must not consume it as a probability and Module 5 must not report it as calibrated. `abstain_reason` went from one distinct value to two: `insufficient_evidence` sixteen times, `conflicting_evidence` twice. Its quality was then tested without labels, by asking whether the stated reason matches the shape of the model's own claims — treating a verdict that carries both a malicious-supporting and a benign-supporting claim as structurally conflicting. **The stated reason agrees with the model's own claim structure in 16 of 18 cases, and both disagreements run the same way:** structurally conflicting, reported as `insufficient_evidence` (`A-006da83ff040`, one malicious and three benign; `A-0354b4aaf1dd`, four malicious and one benign). So `conflicting_evidence` has high precision and low recall here — two of two correct, two of four conflicts found. The consequence for Module 4 is a design one and it is better than a reliable field would have been: the conflicting-versus-insufficient distinction can be **derived deterministically** from the claims' own `supports` values, so Module 4 need not trust `abstain_reason` as an input and should use it as a cross-check against its own derivation. On cost, this is the first run whose records carry per-phase timings (rule D10), and they contradict the least-squares fit that revision 1.9 relied on. Measured directly: prefill min 7.59, median 14.40, max 24.42 tokens/second; generation min 0.85, median 1.97, max 3.64; and the split of total time is prefill 4,133s against generation 4,239s, 49 percent to 51. **Generation fell below its own declared floor** of 1.0 tokens/second on `A-5a3930fedb9f` at 0.85. No deadline fired, but only because the generation budget assumes the full 1,024-token output allowance while real responses ran 344 to 525 tokens, so slack absorbed the error — luck, not design, and a floor an observation has already broken is not a floor. The floors become prefill 5.0 and generation 0.6, both below every observation with margin, and `tests/test_llm_ollama.py` now asserts that property against the slowest observed rate of each phase rather than against a number. Recorded because it bears on any extrapolation: **prefill throughput degrades with prompt length** — the two slowest prefills, 7.59 and 7.69, are the two longest prompts, against 24.42 on a short one — so cost is super-linear in prompt size and projecting past the corpus maximum would be unsafe. From these figures the full-corpus run of step 3.15 projects to 30.3 hours over 158 alerts and two distinct prompts. No further prompt iteration precedes that run. Two iterations were the budget, both targeted fields responded, and the residual flatness is most plausibly a capability limit of a four-billion-parameter model rather than a defect of the wording; iterating further against the quarantine, whose 18 alerts are structural extremes selected to include the corpus maximum and minimum on several axes, would drift towards tuning for coverage, which is the contamination the quarantine exists to prevent. Model output on evidence bundles HAD been seen at the time of this change; that is what it is based on. |
| 1.11 | 2026-09-26 | **Revision 1.9's tokenisation claim is withdrawn and `CHARS_PER_TOKEN_FLOOR` is reverted to 2.5, because the change to 2.0 was itself a fault.** 1.9 asserted that 2.5 "was not a floor" and that the evidence views tokenise at 2.36 characters per token with the instructions costing about 225 tokens. All three figures came from a linear regression of reported prompt tokens on evidence-view characters, and its intercept was extrapolated far outside the data: 3,084 characters of English instructions is nowhere near 225 tokens. The figure that matters is the density of the **whole** prompt, because rule D5's estimate is applied to the whole assembled prompt and not to the view alone. Measured directly over the same 18 records, as reported prompt tokens divided into reconstructed whole-prompt characters, the density is **min 2.842, median 4.263, max 4.818** characters per token. 2.5 therefore sat below every observation and was a valid floor all along. The reverted value is not merely harmless: 2.0 was a live fault. Under prompt `t4` the longest evidence prompt in the corpus is 15,020 characters, which at 2.0 estimates 7,510 tokens against a 7,168-token budget and would be **refused before the call** — exactly one prompt of 316, `A-5a3930fedb9f`, the largest evidence bundle there is. Rule D5 would have recorded it as `context_overflow` and the corpus's hardest alert would have dropped out of every downstream number under a legitimate-looking failure kind: the size-correlated exclusion rule D8 forbids, arriving through the pre-call estimator instead of through a deadline, in the same session D8 was written. The constant is bounded on both sides and the spec now says so: at least 2.095, or a valid prompt is refused; at most 2.842, or it is not a floor. The guarantee is no longer a number anyone reasoned their way to — `tests/test_llm_prompt.py` builds all 316 real prompts and asserts that none is refused, so narrowing the window from either side fails in the suite rather than in a batch run. No record is invalidated: this constant decides only whether a call is refused, no call was ever refused under either value, and no prompt, schema or parameter digest is touched. A process note, since this is the third derived figure withdrawn from this history after 1.6's 3.88 characters per token and 1.9's pair: from here the revision history records directly measured quantities only, never a decomposition of one measurement into parts that were not separately observed. Model output on evidence bundles HAD been seen at the time of this change. |
| 1.10 | 2026-09-26 | Prompt `t4`, from the label-free finding of the t3 quarantine pass: across all 18 verdicts `confidence` was **0.95 every time** and `abstain_reason` was **`insufficient_evidence` every time**. A constant is not a measurement. The cause is visible in t3's own text. `abstain_reason` was presented as a list of three permitted values with no criterion for choosing between them, so the most generic one wins every time; and `confidence` was described as "how sure you are of that decision", a self-report about a feeling with nothing to anchor it, which at temperature 0 yields the modal value. `t4` therefore gives each abstain reason a one-line test of the situation it names, and re-anchors confidence to how much of the deciding evidence the model was actually shown, saying explicitly that a value given to every alert regardless of its evidence does not answer the question. Neither change prescribes a value or a reason, which would only relocate the constant. **The change is decision-neutral by construction:** only the two field descriptions inside `OUTPUT_CONTRACT` are touched, and the `ROLE` block — which is the only place the prompt says anything about when declining is appropriate — is byte-identical to t3 at 851 characters, sha256 `e8075fcda9225933…`. This matters because the quarantine is the only place a prompt may be tuned, and tuning a prompt to decline *less often* against the quarantine and then reporting coverage on the corpus is the contamination the quarantine exists to prevent. What t4 may legitimately change is what the model says about *why* it declined; what it may not change is how often. A caveat is recorded rather than hidden: with t3 abstaining on 18 of 18, a t4 abstention count below 18 cannot be distinguished from leakage into decision behaviour by this run alone, so any such drop is to be reported as unexplained rather than as an improvement. Digests pinned under `t4` (evidence `a87b405d13fc…`, bare `80a961a46d03…`); t1, t2 and t3 are kept, because a record naming t3 must stay resolvable to the exact text t3 was. Model output on evidence bundles HAD been seen at the time of this change; that is what it is based on. |
| 1.9 | 2026-09-26 | New rule D10, and the run record widened to keep measurements it was already taking and throwing away. The `--retry-failed` pass of step 3.11c recovered all three lost alerts, and their timings were wrong in a way that would have propagated: against the least-squares fit over the fifteen cold calls, the three retries ran at **0.52x** predicted cost while the cold calls ran at **0.97x**, with the three largest negative residuals in the run (-230s, -388s, -251s). The cause is that a request abandoned at the HTTP deadline keeps computing inside the runtime, so the retry found its prompt prefix already in the KV cache and skipped most of the prefill. Pooled, those three drag the reported median from 398s to 366s and would have made every step 3.13 projection too cheap. `attempt` now records which calls are retries and cost statistics are computed over first attempts only (D10). `prefill_ms`, `generate_ms`, `done_reason` and `thinking_chars` were measured by the backend on every call and discarded before the record; diagnosing this needed a two-parameter regression over fifteen calls to recover a number `prompt_eval_duration` reports directly, and still could not settle the warm-cache question from disk. All five fields default to 0 or empty so existing records load unchanged, and all five sit outside identity, so a record produced on a second attempt still hashes equal to one produced first time and rule D6's determinism check is unaffected. D6 is reworded to name both excluded groups rather than only timing, and the test that pins their exact membership — the one that caught this change, as it is designed to — now also asserts the complement: every field not in those two sets survives into the identity, derived from the model rather than a hand-written list, so a field added later is covered on the day it is added. A second finding is recorded without a fix, because it needs none yet: across all 18 verdicts `confidence` is **0.95 every single time** and `abstain_reason` is **`insufficient_evidence` every single time**, though `conflicting_evidence` exists in the enum and the prompt offers it by name — on `A-006da83ff040` the model's own notes describe conflicting evidence and it still chose `insufficient_evidence`. A constant is not a measurement: `confidence` carries no information on this evidence and must not be consumed by Module 4's abstention policy or reported as calibrated in Module 5 until it varies. That inference does not depend on the quarantine's bias towards abstention, because it concerns which reason and which confidence the model gives rather than whether abstaining is right, so it needs no alert outside the quarantine to establish. Model output on evidence bundles HAD been seen at the time of this change. |
| 1.8 | 2026-09-26 | New rules D8 and D9, and revision 1.6's tokenisation figure withdrawn. Step 3.11c ran the 18-alert quarantine set; three calls failed as `timeout`, and they were the three **largest** evidence bundles in the corpus (10,828, 10,134 and 8,661 view characters) and only those three. A flat 600-second deadline censors by size. Left unexamined, Module 5 would have been computed on a corpus with its hardest alerts silently absent — the criticism this framework is least able to survive, since "it works except on the complex cases" is the opposite of its claim. The deadline is now derived per call (D8): on the largest bundle it is 2,018s against an expected 620s, and it stays bounded at 2,219s for the widest prompt the budget admits. Two measured figures are corrected against a 15-point least-squares fit over that run, replacing the single-call estimate recorded in revision 1.6. Prefill runs at **11.9 tokens/second** and generation at **2.3**, with residuals of ±199s — the same work varies by more than 2x as the laptop throttles, which is why the three losses near the old boundary were partly stochastic. And `prompt_tokens = 0.4241 × view_chars + 225`, so the evidence views tokenise at **2.36 characters per token**, not the 3.88 revision 1.6 recorded: that figure divided a whole prompt's token count by the evidence view's characters alone and ignored the ~225-token instruction block. The consequence is the reverse of 1.6's claim — at 2.5 the D5 pre-call estimate ran **below** the true token count, so the floor was not a floor and over-stated nothing. `CHARS_PER_TOKEN_FLOOR` becomes 2.0; nothing in the corpus is refused by it, the largest prompt estimating 5,964 tokens against a 7,168 budget. D5's rule text is unchanged, and no prompt was mis-admitted, because D5's post-call half compares the runtime's own reported count and would have caught it. A recording fault is fixed alongside: a call that raised was recorded with `elapsed_ms` 0, which understated this run's reported cost by the three full deadlines actually spent waiting. Rule D9 and a `--retry-failed` flag follow from the same finding: a record already present is skipped so a long run can resume, which would have made those three timeouts permanent, while retrying a model's own unparseable output would select for lucky answers — so only `timeout` and `backend_error` may ever be re-attempted, and only when asked. The 15 completed records are unaffected — prompt, schema and parameters are byte-identical, so their cache keys are unchanged and they are not recomputed. Model output on evidence bundles HAD been seen at the time of this change; that is what it is based on. |
| 1.7 | 2026-09-26 | New rule S5, from the first real conformance pass and the reason it stopped. With no ceiling on claims the model wrote about one per three evidence items: 7 claims on an 18-item bundle, more than 14 on a 35-item bundle, where it exhausted its 768-token output budget mid-string after 1,227 seconds. The median bundle is 24 items, so most evidence calls would have failed as `not_json`, at ten to twenty minutes each. Claims are now capped at 6 in the grammar and in the prompt but **not** in the validator, for the reason S5 gives. `max_output_tokens` raised to 1,024, which costs nothing unless used because generation is paid per token produced. `MAX_NOTES_CHARS` cut from 1,000 to 400: unverified, unscored prose was costing about a tenth of every call's generation time. Schema `s2`, prompt `t3`. The pilot records that produced this finding are kept under `data/runs/t2-qwen3-4b-d4d684bd4ce8` rather than discarded — they are the evidence for the change. Model output on evidence bundles HAD been seen at the time of this change; that is what it is based on. |
| 1.6 | 2026-09-26 | **The methodological line is crossed.** Section 14 records that at step 3.10b a model was given a real evidence bundle for the first time (`A-176fab276208`, the `evidence` view, `qwen3:4b` and `qwen3:8b`), and what that obliges from here. No rule changes. Measured on that call, and recorded because both figures were guesses until now: a real bundle prompt tokenises at **3.88 characters per token**, against 5.59 for plain English and the 2.5 floor `llm/run.py` assumes, so rule D5's pre-call estimate over-states by about half and `num_ctx` 8192 keeps roughly twice the headroom it needs. Every version up to 1.5 predates any model output on a bundle; this is the first that does not. |
| 1.5 | 2026-09-26 | New rule F5, from the first measurements against a real runtime. Constrained decoding enforces structure and enumerations but not numeric ranges, because a context-free grammar cannot express one: `qwen3:4b` returned `"confidence": -1.5` against a schema declaring `minimum: 0.0`. `schema_invalid` is therefore a reachable outcome under constrained decoding rather than an impossible one, and the strict `ModelVerdict` is the gate rather than a formality. A `think` parameter was added to `Params` — reasoning models emit a thinking block that is paid for and reaches neither the verdict nor the record (2,651 characters on `qwen3:4b`), and since it changes what the model produces it must be hashed into a result's identity. No model output on an evidence bundle had been seen at the time of this change: both measurements are from synthetic filler. |
| 1.4 | 2026-09-24 | D5 becomes a check in two places rather than one, and X3 is relaxed to allow it. Version 1.3 treated a `context_overflow` as always pre-call, so `called` was required to be false. That models only the harmless half. A local runtime asked for a prompt longer than its context window does not refuse: it drops the front of the prompt and answers, and the only evidence is the prompt-token count it reports afterwards. So the post-call check exists too, the response is discarded, and `called` distinguishes a prompt that was refused from one that was truncated. Found while writing the backend interface, where it became clear the pre-call measure can only ever be an estimate. No model output had been seen at the time of this change. |
| 1.3 | 2026-09-23 | New rule F4: a declared precedence over the failure kinds, so a conformance report counts a property of the responses rather than of the order the checks run in. Section 3.1 made unambiguous where 1.0 was contradictory: it said `claim_id` was assigned by the parser while the prompt asked the model for it and the schema required gaplessness, which a JSON grammar cannot enforce. The parser now assigns it, the model is not asked, and the prompt moves to version `t2`. Found while writing `llm/parse.py`. No model output had been seen at the time of this change. |
| 1.2 | 2026-09-23 | New rule P7: the prompt contains no evidence id, in an example or anywhere else, because an instruction showing `E4` anchors a small model on `E4` and the result would look like grounding rather than like prompt design. Consequently the output schema is described in words with no worked example, and the output shape is guaranteed by constrained decoding. P6 restated: the freeze is mechanical, through pinned instruction digests, not a matter of remembering. Both arrived at while writing `llm/prompt.py`, which is the first artefact in this project a model will read. No model output had been seen at the time of this change. |
| 1.1 | 2026-09-23 | Section 11 corrected against the record as implemented in `llm/models.py`, in two places version 1.0 got wrong. **(a)** `called` added and `response_sha256` made conditional (new rule X3): 1.0 required `cache_key` and `response_sha256` on every record, which cannot hold, because a `context_overflow` is refused before the call is made and so has no response to hash, while a `backend_error` or `timeout` reaches the backend and gets nothing back. Requiring a hash of something that does not exist would have forced either a placeholder digest or a silently nullable field, and both make the re-derivation check in section 13 meaningless for exactly the records most worth examining. **(b)** `failure_kind` replaced by `failure`, a kind plus a short detail (new rule X4): a bare kind says a response did not parse but not what about it did not, which is the first thing anyone diagnosing step 3.11 needs. Both corrections were found by `tests/test_triage_spec.py`, which compares this document's tables against the enums and model fields rather than trusting them to agree. No model output had been seen at the time of this change. |
| 1.0 | 2026-09-23 | Initial specification, written before any prompt existed and before any model had seen an evidence bundle. Fixes the verdict schema, the citation rules, the closed failure taxonomy, the content-addressed cache, and the four configurations. Records two consequences of the design that cannot be engineered away and are stated as limitations instead: the `bare` configuration needs a minimally different prompt, so `bare` → `evidence` measures evidence and the citation requirement jointly (7.3); and quarantine membership implies a real alert, which is harmless for results but constrains what that file may be used for (12). |
