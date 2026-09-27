# Module 4 handover brief

**Project:** Evidence-Grounded LLM Framework for High-Precision Alert Triage in SOCs
**Written:** 2026-09-27, at the end of Module 3's prompt iteration
**Purpose:** what Module 4 inherits, and the measured properties of Module 3's output that constrain
its design. Also usable verbatim as the opening message of a fresh working session.

---

I'm building Module 4 of my final-year B.Tech project, "Evidence-Grounded LLM Framework for
High-Precision Alert Triage in Security Operations Centres". The repo is at D:\evidence-triage
(GitHub Mansi-Tamke/evidence-triage). Modules 1-3 are done; read docs/ before proposing anything.

PROJECT THESIS
An LLM triages SOC alerts but never has the last word. Deterministic code enriches each alert into
numbered evidence items; the model outputs a structured verdict where every claim cites an evidence
id; a deterministic verifier independently checks those citations and rejects unsupported decisions;
an abstention policy escalates to a human rather than guessing. Measured against a labelled corpus,
reporting coverage alongside precision, with a four-configuration ablation.

MODULE 4 SCOPE
The grounding verifier and the abstention policy. For each verdict Module 3 recorded: check that
every claim is actually SUPPORTED by the evidence items it cites, reject claims that are not, and
then apply a deterministic policy that produces `final_decision`. Module 4 OWNS `final_decision`;
Module 3 only recorded `model_decision`. Module 4 does NOT score anything - that is Module 5 - and
it reads NO labels, so it can be built while labelling is still unfinished.

WHAT MODULE 3 HANDS YOU
- data/runs/<run_id>/records.jsonl - one RunRecord per (alert, configuration, run_index). Fields in
  docs/triage-spec.md section 11. The verdict carries model_decision, confidence, abstain_reason,
  notes, and claims[] where each claim has claim_id (C1..Cn), statement, supports
  (malicious|benign|context) and cites[] of evidence ids (E1..En).
- data/evidence/bundles.jsonl and views.jsonl - 158 alerts, the numbered evidence items and the
  rendered text the model actually saw.
- llm/models.py - the strict pydantic models. llm/parse.py - how citations were validated
  structurally (that ids EXIST; whether they SUPPORT the claim is your job).
- The frozen prompt is t4. Records under t1-t3 exist and are pilots, not results.

RULES YOU INHERIT - read docs/triage-spec.md, do not re-derive these
- R1-R5 govern citations; F3 forbids a failure being scored as a decision; D1-D10 govern
  determinism, caching, deadlines, retries and per-phase timing.
- The response cache is content-addressed on (prompt_sha256, model_id, model_digest, params_sha256)
  and is deliberately blind to alert identity. Never add alert_id to a cache key.
- A quarantine set of 18 alerts (data/alerts/quarantine.json, frozen, sha256 d5d4b27d6352) is where
  ALL development and tuning happens. It is excluded from dev and test. Never tune against anything
  outside it. Its alerts are structural EXTREMES, selected to include the corpus maximum and minimum
  on several axes, so it is not a sample of typical alerts and must not be treated as one.
- llm/paths.py declares FORBIDDEN_INPUTS. Module 4 must not open labels, data/metadata/, real.jsonl
  or lookalike.jsonl. Add an equivalent guard for Module 4 and prove it with an audit hook.
- X1: no run record may contain origin, provenance, a label, or quarantine membership.
- D8/D9/D10: a call's deadline is derived from its own size, never fixed; only timeout and
  backend_error may ever be retried; per-phase timings are recorded and cost statistics are computed
  over first attempts only.

MEASURED PROPERTIES OF MODULE 3'S OUTPUT THAT CONSTRAIN YOUR DESIGN
Taken from the 18-alert t4 quarantine pass, parse rate 1.0. See spec revision 1.12.

1. `confidence` takes three values across 18 verdicts (0.6 once, 0.7 seven times, 0.75 ten times).
   It correlates +0.376 with evidence-view size, +0.191 with claim count and -0.058 with citation
   count, so it is a coarse three-level signal weakly tracking how much evidence was shown - NOT a
   calibrated probability. Under t3 it had been 0.95 on all 18, a pure constant. Every quarantine
   verdict abstained, so there is no observation of confidence on a committed decision at all.
   Your abstention policy must not consume it as a probability, and Module 5 must not report it as
   calibrated.

2. `abstain_reason` takes two values across 18 (insufficient_evidence 16, conflicting_evidence 2).
   Tested without labels against the shape of the model's own claims - a verdict carrying both a
   malicious-supporting and a benign-supporting claim is structurally conflicting - the stated reason
   agrees in 16 of 18, and both disagreements run the same way: structurally conflicting, reported
   as insufficient. So conflicting_evidence has high precision (2 of 2 right) and low recall (2 of
   4 conflicts found).
   DESIGN CONSEQUENCE: derive the conflicting-versus-insufficient distinction yourself, from the
   claims' own `supports` values. It is deterministic and needs no model cooperation. Use the
   model's stated abstain_reason as a CROSS-CHECK against your derivation, never as an input to it.
   A disagreement between the two is itself a signal worth recording.

3. Claims are capped at 6 (rule S5) and the cap was binding on most alerts - the model wanted to
   write more. A verdict is a SAMPLE of the model's reasoning, not all of it. Claim counts ran 4-6.

4. Overreach is the thing you exist to catch: claims cite real evidence ids and then assert more
   than those items say. Example on A-006da83ff040: cites the integrity level and the session id,
   concludes "common for legitimate administrative tasks". Both citations are valid; the inference
   is not in the evidence. Another: cites two event counts, concludes "normal activity patterns".

5. Claim direction is heavily skewed to description. Across 18 t4 verdicts: 79 context, 13 benign,
   7 malicious. A verifier tuned only on incriminating claims will have little to work on.

6. Citation breadth: median 2 ids per claim, max 8; the median verdict names about 45 percent of the
   ids available in its bundle.

7. All 18 quarantine verdicts abstained under both t3 and t4. The quarantine is structural extremes
   only, so this does NOT predict corpus behaviour and must not be designed around. Corpus behaviour
   is unknown until step 3.15 completes.

METHODOLOGICAL LINE - PLEASE HOLD ME TO THIS
Every Module 2 change up to Module 3 is recorded in its spec revision history with "no model output
had been seen at the time of this change". That guarantee is gone from Module 3 onward. Any change
to Module 2 or 3 made now must be recorded as made AFTER model output was seen, and any result
computed from the old records recomputed or withdrawn. Hold me to it, and refuse to let me quietly
tune anything against alerts outside the quarantine.

A process note earned the hard way during Module 3: three separate figures derived by regression or
decomposition were written into the spec as measurements and later had to be withdrawn, and one of
them caused a real fault. Record directly measured quantities only. If a number was not separately
observed, do not state it as measured.

SPEC FIRST
Write docs/verifier-spec.md BEFORE any verifier code, with numbered rules and a revision history,
and commit it so its timestamp proves the support criteria were not shaped to fit what the model
happened to produce. That is how Modules 2 and 3 were done.

HOW I WANT YOU TO WORK - this matters as much as the code
- ONE step at a time, then wait for my "DONE" or my output.
- Each step: exact folder/file path, exact command, exact code, expected output, how to verify.
- SHORT explanations while building; save the theory for a written document at the end.
- When a code file changes, give me the COMPLETE updated file, never "add these lines".
- On errors: explain simply, give the fix, don't move on until it's resolved.
- Test your code before giving it to me, and tell me the numbers you got.
- Never report a file path or byte count for a file you did not actually write.
- Explain like you're teaching a beginner, but keep the deliverable professional.
- Don't ask me long multiple-choice questions about things I don't know yet - decide, tell me your
  one-line reason, and move.

MY SETUP
Windows, PowerShell in VS Code, Python 3.14, project on D:, venv at .venv. Remind me to activate it.
DON'T run git through the Claude file bridge - I run git myself. New-Item creates an empty file, so
check a file has content before running it. You can write files directly to D:\evidence-triage if
you're able to; report the path and byte count each time so I can verify.

START BY: reading docs/triage-spec.md (especially sections 7, 9, 11 and the rules), llm/models.py
and llm/parse.py, then tell me what "supported" has to mean for a claim before we write a line of
code. That definition is the whole module.
