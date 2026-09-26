# Evidence Specification

**Project:** Evidence-Grounded LLM Framework for High-Precision Alert Triage in SOCs
**Module:** 2 — deterministic enrichment
**Version:** 1.10 (see Section 12; version 1.0 was written 2026-09-21, before any enricher existed)
**Written:** 2026-09-21, before any enricher was written
**Authors:** Mansi Tamke, Pratiksha Paithankar

This specification is fixed before the enrichers exist. Its Git commit timestamp is the evidence that
the evidence taxonomy was not shaped to fit model behaviour. Any later change follows Section 11.

It is the companion to `docs/labelling-protocol.md`: that document governs the answer key, this one
governs what the system is allowed to know.

---

## 1. Purpose

Module 2 turns one alert into a **numbered evidence bundle**: a small set of atomic, citable facts
that a language model may reason from and that a later module can check it reasoned *from*.

The bundle is the only thing Module 3 builds a prompt out of, and the only thing Module 4 verifies
citations against. So it has to satisfy four properties, and every rule below exists to serve one of
them:

| Property | Meaning |
|---|---|
| **Derived** | Every item is produced by code from data the system actually has. Nothing is asserted that cannot be traced to a pinned input. |
| **Citable** | Every item has a stable identifier `E1`, `E2`, … and a single-sentence statement, so a claim can point at it. |
| **Checkable** | Every item carries machine-re-evaluable assertions, so "E3 supports this claim" is a computation, not an opinion. |
| **Reproducible** | The same alert produces the same bundle, byte for byte, in any process on any machine. |

## 2. Scope

**In scope.** Deterministic enrichment of a single alert: reading its own fields, the detection rule
that fired, a pinned ATT&CK technique reference, and a baseline index built from the pinned raw event
recordings.

**Out of scope, deliberately.**

1. **No language model.** Nothing in Module 2 calls one, not even to phrase a statement. Statements are
   produced by format strings over values taken from the data.
2. **No live lookup.** No reputation service, no WHOIS, no threat-intelligence API, ever.
   Reproducibility is a stated promise of this module and one network call breaks it permanently.
3. **No cross-alert correlation.** An evidence item is derived from one alert. A look-alike twin has
   no neighbouring detections, so "nothing else happened on this host" would identify it as synthetic
   — a leak, and one that would inflate every result in Module 5. Recorded as future work.
4. **No judgement.** No item carries a severity, a score, a weight, or the word "suspicious". If
   Module 2 decided how alarming a fact was, the model would be grading Module 2's opinion and the
   Module 5 ablation would measure the wrong thing.
5. **No redaction.** The corpus is public attack telemetry with no credentials or personal data
   (checked across all 158 alerts). A deployment against real telemetry would need a redaction stage
   at `enrich/fields.py`; its absence here is a limitation (Section 10), not an oversight.

## 3. Objects

Defined in `enrich/models.py`; this section fixes their meaning.

| Object | Meaning |
|---|---|
| `SafeAlert` | The only view of an alert permitted to leave Module 2. Six fields: `alert_id`, `rule`, `timestamp`, `host`, `user`, `event`. `origin` and `provenance` are not fields, so no ordering of calls can produce one carrying them. |
| `Assertion` | `subject` / `operator` / `value`. Read as: resolve the subject, apply the operator, expect true. |
| `EvidenceCandidate` | An item before numbering. Enrichers emit these. |
| `EvidenceItem` | A candidate plus its `evidence_id`. |
| `EvidenceBundle` | A `SafeAlert` and its items, `E1..En`, in canonical order. |
| `BundleRecord` | A bundle plus its SHA-256, as one line of `data/evidence/bundles.jsonl`. |

**Atomicity.** One item states one fact. Two facts in one sentence cannot be cited separately, so a
model citing it would be credited for the half it did not use.

## 4. The evidence taxonomy

Twelve kinds, closed. `EvidenceKind` declares them in the order below, and that order is the order a
bundle reads: what fired, then what ran, then who ran it, then what it touched, then how common it is.

Each kind states what it asserts, what it is derived from, and what it cannot do. "The alert" means
the `SafeAlert`; a field name means a field surviving the policy in Section 8.

**K1 — `rule_intent`. What the detection rule is designed to find.**
Derived from the rule's `title` and `description` in the pinned SigmaHQ release
(`data/raw/sigma/sigma_all_rules.zip`, release `r2026-07-01`, verified per rule against the `sha256`
in `data/rules-selected.json`). *Limit:* this is the rule author's intent, not a finding about this
alert. It tells the model what the detector was looking for, never whether it was right.

**K2 — `rule_reliability`. How much the rule's own author trusts it.**
Derived from the same rule body: `level`, `status`, and each entry of `falsepositives`. *Why it
matters:* a rule that documents "legitimate .bat scripts leverage this often" is telling the model the
benign explanation it must rule out. This is the single most useful evidence kind for precision, and
the one a rules-only baseline cannot use. *Limit:* an absent `falsepositives` list means the author
wrote none, not that there are none — stated as such.

**K3 — `technique`. The ATT&CK technique and tactic the rule claims.**
Derived from the alert's own `rule.tags` (`attack.tNNNN[.NNN]` for technique, `attack.<tactic>` for
tactic) resolved to names through a pinned ATT&CK Enterprise extract in `data/reference/`. *Limit:*
the mapping is the rule author's claim about the rule, not a conclusion about this activity.

**K4 — `process_identity`. What ran, and whether the binary is what it claims to be.**
Derived from `Image`, `ProcessName`, `OriginalFileName`, `Description`, `Company`, `Signed`,
`Signature`, `SignatureStatus`, `IntegrityLevel`, `TerminalSessionId`; on process-access records also
`SourceImage`, `TargetImage`, `GrantedAccess` and the module names in `CallTrace`. Includes the
mismatch case: a file on disk named differently from the `OriginalFileName` it was compiled with.

*Three things are deliberately not emitted.* **Hashes**, present on 81 of 158 alerts: with no
reputation source pinned into this project, a hash is not something a model can reason from, it is
something it could invent a reputation for. **Product and FileVersion**: the publisher and the
self-description already carry the identity claim the binary makes about itself. **Call-stack
offsets**: they are addresses, and no triage decision turns on them - the module names are kept,
because for the LSASS-access alerts in this corpus they are what separates `wininit.exe` reaching
into `lsass.exe` during normal startup from `rundll32.exe` doing it through `comsvcs.dll`.

*What `OriginalFileName` describes depends on the event.* In a process-creation record it names the
executable that ran; in an image-load record it names the DLL that was **loaded**, while `Image` is
the process that loaded it. The comparison keys off which fields are present rather than off an event
id, and it is case-insensitive, and it recognises the `.ni` marker the .NET runtime adds to a
pre-compiled native image. Without those three rules this corpus yields eleven confident false claims
that a binary has been renamed; with them it yields none, which is the true answer for this data.
*Limit:* not all event types carry these fields; absence is reported under K12, never guessed at.

**K5 — `process_lineage`. How this process relates to another one.**
Derived from `ParentImage`, `ParentCommandLine`, `ParentProcessId`, `ParentUser`; for PowerShell 4103
records the `Host Application` line inside `ContextInfo`, which is the only lineage those events
carry; and from `SourceImage`/`TargetImage` on process-access records, where one process opened a
handle into another. *The access case widens the kind as first specified (v1.2):* a handle from one
process into another is a relationship between two processes, and no other kind in the taxonomy
describes one. *Limit:* one generation only. Grandparents would need cross-event correlation
(Section 2).

**K6 — `command_line`. Declared constructs present in the command or script text.**
Derived from `CommandLine`, `ScriptBlockText`, `Payload`, `Details`, `ServiceFileName` (the text of
this process) and from `ParentCommandLine` (its parent's) by a **published pattern table** of thirteen
entries. Every entry describes a documented construct — a PowerShell parameter Microsoft publishes, a
Windows tool's own switch, or a structural property such as a long mixed-case base64 run. Each item
names the pattern, states what the construct *is*, and quotes the matched span; where the span is too
long to quote — one is 1,929 characters — its length is stated and a readable prefix quoted.

**The table was not tuned to the answer key.** It was written from documentation and then measured. No
entry was added, removed or reworded because of how well it separated malicious alerts from benign
ones, and three of the thirteen match nothing in this corpus (`execution_policy_bypass`, `unc_path`,
`certutil_transfer`). Those three are kept: removing a documented construct because this corpus lacks
it would be fitting the table to the corpus, which is the same mistake as fitting it to the labels,
in the other direction. The zeros are a fact about the data and belong in the datasheet.

**No pattern says a construct is suspicious.** `-EncodedCommand` is a supported parameter that
administrators use; the item says the parameter is present and what it does. Whether that is
suspicious *here* is the model's judgement, made against the rest of the bundle, including K2's
false-positive notes. A test enforces the wording.

*Two text groups, two facts.* A pattern is reported at most once per group. The same construct in a
process and in its parent is two items, because those are two processes; twice within one group is
one item. A match that merely restates another — the base64 run inside `-EncodedCommand` is that
parameter's argument — is suppressed by a declared `subsumed_by` relation, so a model cannot count
one construct twice.

*Limit:* a pattern table is a list of known shapes, and a construct not in it produces no item. The
gaps are named in the enricher: randomised capitalisation (the most visible feature of the
obfuscation in this corpus's script blocks) is absent because no definition of it separates
`$PSVErsIoNTaBLe` from legitimate CamelCase such as `GetTypeFromHandle` without misfiring; so are
string-concatenation splitting, the format operator, and character-code arithmetic.

**K7 — `file_path`. Where the binaries and files involved live.**
Derived from `Image`, `ParentImage`, `ImageLoaded`, `TargetFilename`, `ServiceFileName` against a
declared prefix table: Windows system directory, Program Files, user-writable profile location
(Temp, Downloads, AppData, Public), drive root, UNC path, other. *Limit:* classification is by path
shape only. It does not know whether a location is unusual *for this organisation*.

**K8 — `network_indicator`. Addresses and URLs the event records or the command text contains.**
Derived from the discrete network fields (`DestinationIp`, `DestinationPort`, `Protocol`, `Initiated`,
`IpAddress`) and from URLs and dotted-quad addresses extracted out of the same text fields K6 scans.
Each address literal is classified with Python's own `ipaddress` module: loopback, link-local,
multicast, private (RFC 1918 and related), reserved, or public. A host that is a **name** rather than
an address is reported as a name, and the item says so and says that this project resolves nothing —
which is more useful to a model than silence, and honest. *Limit:* structural and offline only. No
resolution, no reputation, no ownership (Section 2). Only one alert in this corpus carries discrete
network fields, so in practice this kind rests mostly on text extraction.

**K9 — `account_context`. Which identity the activity ran as, and what Windows documents about it.**
Derived from `User` (the account the activity ran as), the Subject and Target account fields (the
accounts an audited action was performed by and upon), `LogonType`, `AuthenticationPackageName`,
`WorkstationName` and `PrivilegeList`. Well-known security identifiers and logon types are named from
declared tables of published Windows values.

**One field looks like the actor and is not.** `AccountName`, `Domain` and `UserID` are the identity
the event *record* was written under — on Sysmon records, the logging service — while `User` is the
account the activity itself ran as. Measured on this corpus: on **34** alerts the two disagree, always
with `AccountName` reading `NT AUTHORITY\SYSTEM` and `UserID` reading `S-1-5-18`; on **52** more there
is an `AccountName` and no `User` at all, and none of those carry a Subject account either. Reading
`AccountName` as the actor would have told the model *"this ran as SYSTEM"* on **86 of 158 alerts**,
including every PowerShell script block. So the record identity is stated as the record identity, and
where no actor account is recorded, the item says that instead of substituting one.

**Three fields carry no claim, deliberately.** `ElevatedToken` holds a raw Windows message identifier
(`%%1842`), and the object-access fields carry `%%4484`-style codes; resolving them needs Windows' own
message tables, which this project does not pin, so an item about them would either show the model an
opaque token or rest on a mapping recalled from nowhere. Session identifiers (`LogonId`,
`TargetLogonId`, `TargetLinkedLogonId`) identify a session this project never assembles. `AccountType`
states no fact the account identity does not already give. All three remain visible in the event under
the field policy — nothing is hidden; there is simply no citable claim to make.

*Limit:* it knows what Windows defines, not who the person is or what they are entitled to do.

**K10 — `host_context`. Observable facts about the machine.**
Derived from the alert's `host` and from the **baseline index** (Section 6): how many events this host
contributes to the pinned baseline, across how many recordings, how many distinct log channels, and
how many distinct executables and accounts are observed on it. *Limit:* these are observations, not a
role. Module 2 does not declare a host to be a domain controller; it states what the telemetry shows
and leaves the inference to the model. In particular, **no host fact is taken from dataset
documentation** — see L3. A directory-service-access signal was specified in version 1.0 and then
withdrawn: `ObjectServer` is never `DS` anywhere in the 83,966 events, and the whole baseline holds
two EventID 4662 records, so there was nothing to observe. *Second limit:* host identity is the host
string exactly as the events log it. The same short name appears as `WORKSTATION5.theshire.local`,
`WORKSTATION5.mordor.local` and bare `WORKSTATION5`, and those are three different simulated estates
rather than one machine spelled three ways. Each alert's own host string matches its own environment,
but that the spelling tracks the environment is luck rather than design.

**K11 — `prevalence`. What is demonstrably widespread in the pinned baseline.**
Derived from the baseline index, **excluding the recording this alert came from** (for a look-alike,
its parent's recording — so real and synthetic alerts are computed identically).

**Stated in one direction only.** K11 may state that an executable or an account is *widespread* —
present in at least five of the other recordings — with the event count and the recording count. It
may **never** state that something is rare, unusual, new or absent, and when the threshold is not met
**no K11 item is emitted at all**, and K12 raises no absence item in its place.

*Why this changed between version 1.0 and 1.1 of this document.* Measured against the corpus, the
fifteen recordings are not one estate observed over time but fifteen self-contained scenarios, each
exercising one tool. Sixty-seven of the 113 executables in the baseline appear in exactly one
recording — `ntdsutil.exe` 163 events in 1, `regsvr32.exe` 125 in 1, `bitsadmin.exe` 30 in 1,
`esentutl.exe` 89 in 1 — while `svchost.exe` appears in all 15 and `powershell.exe` in 10. Leaving one
recording out therefore drives each scenario's own tool to exactly zero, so "rare here" would mean
"this is the tool this recording was made to demonstrate", which tracks the label by construction of
the corpus rather than by anything about the activity. Dropping leave-one-out only reverses the
artefact, making the attack's own tool look ordinary. Being observed across many unrelated scenarios
carries no such implication, so that is the only claim offered.

*Pair prevalence is not offered at all:* 147 of 158 alerts have a parent-child pair occurring in no
other recording. The pair table is still built, as basis, so the figure that ruled the idea out stays
checkable.

*Limit:* this remains a baseline of attack recordings. "Widespread" means widespread across these
fifteen scenarios — a claim about common Windows software, not about any real estate's normality.
Audited for separability in Section 9 and carried into threats to validity.

**K12 — `absence`. Negative evidence: what is not there.**
Six declared checks, raised deliberately and never as a side effect: a value shortened before it
reached this system; no executable named at all; no parent process and no PowerShell host application;
no command line or script text; no signature information for a file that is named; no address, port or
URL anywhere in the event or its command text. *Why it exists:* the abstention policy in Module 4 has
to be able to escalate *because the evidence is thin*, and it can only do that if thinness is itself
stated and citable.

**Two operators, used precisely.** `absent` says a field does not resolve. `not_matches` — added for
this kind — says a field *does* resolve and holds none of something. Neither may be used about a field
that was never looked at: an assertion on a missing subject is false for every operator except
`absent`, which is what stops "no URL in the command line" from being trivially true on an event that
has no command line. So the no-address check asserts `absent` over the discrete network fields *and*
`not_matches` over each text field that is actually present.

**One thing it must never say:** that something is rare or unseen in the baseline. K11 explains why no
such claim is available on this corpus, and routing it through K12 instead would be the same
unsupportable claim in a different costume. A test enforces it across every alert.

**The budget disclosure is not a K12 item.** Rule B4 requires that items dropped to fit the budget be
disclosed. That disclosure is a fact about the *bundle*, not about the alert, so there is nothing in
the alert for it to assert against — and an item whose assertions do not support its statement is
precisely what this project exists to prevent. It is carried as a field on the bundle instead,
rendered into the view but not citable, because there is nothing for a verifier to check.

## 5. Assertion rules

**A1 — Every item carries at least one assertion.** An item whose claim cannot be re-checked is not
evidence; it is prose.

**A2 — Subjects are addressable.** A subject is `alert.<path>` or `ref.<namespace>.<path>` and nothing
else. An `alert.event.X` subject is legal only if `X` survives the field policy: an assertion about a
field the model never saw could not be re-checked against what it saw, which would make Module 4's
answer meaningless. Enforced by `enrich/fields.py:is_addressable`.

**A3 — Assertions are true of the alert when the bundle is built,** and re-evaluated in Section 9's
validator. A false assertion is a build failure, not a warning.

**A4 — Operators are a closed set** (`enrich/models.py:Operator`), small enough that Module 4 can
re-implement every one without ambiguity. Comparison is case-sensitive except for the explicitly
case-insensitive operators; enrichers that need case-insensitive matching say so in the operator
rather than rewriting the value.

**A5 — The statement and the assertions say the same thing.** The sentence a model reads must not
claim more than the assertions prove. Overreach here is the failure mode that would make a verified
citation worthless.

**A6 — Statements name their subject in plain language** and quote the value they rest on, so a human
reading a Module 5 transcript can audit a citation without opening the JSON.

## 6. Determinism rules

**D1 — Canonical form.** One legal serialisation: JSON, keys sorted, no whitespace,
`ensure_ascii=True`, `allow_nan=False`, no fallback serialiser. Defined in `enrich/canon.py`.

**D2 — Content-derived numbering.** `E1..En` are assigned after every enricher has run, by sorting on
(kind declaration order, case-folded statement, canonical form of the candidate). Numbering never
depends on which order the enrichers ran in, so adding an enricher does not silently renumber
unrelated evidence.

**D3 — No clock, no randomness, no environment.** No enricher reads the current time, a random
source, a locale, an environment variable, or the host it runs on. The only time values in a bundle
come from the alert.

**D4 — Pinned inputs only.** Every input other than the alert itself is a file under `data/` whose
SHA-256 is recorded in a manifest (`data/manifest-raw.json`, `data/manifest-rules.json`, or
`data/manifest-enrich.json`). `EvidenceSource.inputs` records which ones an item used.

**D5 — The baseline index is built once and pinned.** It is derived from the pinned recordings, written
to `data/reference/`, and hashed into `data/manifest-enrich.json`. Enrichment reads the index, never
the recordings, so a bundle build cannot depend on a 15-recording walk completing identically.

**D6 — Identity is a hash.** A bundle's SHA-256 over its canonical bytes is its identity, stored
outside the bundle in `BundleRecord`. Section 9's validator rebuilds every bundle in a fresh process
and compares.

## 7. Leakage rules

**L1 — The answer key is unreachable.** `enrich/` never opens `data/alerts/labels*.jsonl`,
`label-proposals*`, or `agreement.json`. Declared as `paths.FORBIDDEN_INPUTS` and enforced
mechanically in Section 9.

**L2 — `origin` and `provenance` never reach the model.** Structurally prevented by `SafeAlert`, and
re-checked by a recursive scan of every serialised bundle for the field names of Module 1's `Alert`
and `Label` records.

**L3 — Dataset documentation is the answer key.** `data/metadata/*.yaml` documents each recording's
attack step, command and host — it is the oracle for the labelling protocol's rule R1. It is therefore
forbidden to enrichment exactly like the label files, and `EvidenceSource` rejects it as an input. Any
host, account or activity fact that could only come from documentation is not evidence.

**L4 — An input path must not identify the alert's source.** An item citing `real.jsonl` rather than
`lookalike.jsonl` would reveal the origin one level down, so the alert is named by the sentinel
`"alert"` and never by a file path.

**L5 — Real and synthetic alerts take the same code path.** No enricher branches on anything that
distinguishes them, and any per-alert baseline exclusion (K11) is derived identically for both.

**L6 — Separability is measured, not assumed.** `python -m enrich leakage` (step 2.13) audits whether
anything a bundle exposes predicts `origin`, and writes `data/evidence/leakage-report.json`.

The audit is the only module under `enrich/` that reads `origin`, and it is deliberately off the
enrichment path: nothing `enrich build` runs imports it, and one of its own checks proves that. It
runs four kinds of check — what the build modules are *written* to be able to do (a scan for
forbidden attribute access, written against attribute access rather than the words, because
`models.py` and `paths.py` name those fields in order to ban them); what a real build *actually
opened*, recorded through a Python audit hook while twelve alerts were enriched; what came out
(forbidden keys at any depth, cited inputs, the rendered views); and separability itself.

**The bar is a perfect separator.** With 8 look-alikes against 150 real alerts, a significance test
would mostly measure the sample size, so the audit fails the build on a feature whose presence, or
whose numeric range, partitions the corpus into exactly the two classes with no overlap. Weaker
associations are published with their numbers.

**One-sided features are attributed.** A statement that holds on look-alikes and no real alert may be
enrichment inventing a tell, or enrichment faithfully repeating something the *alert* already carried.
The audit distinguishes them by enumerating the same kind of feature over the bare alert — including
its event values broken into tokens — and asking whether the evidence feature's holders are contained
in an alert-side one. Only the first kind is Module 2's fault; both are reported.

Measured on the 158 built bundles: 747 binary features and 16 numeric features tested, **0 perfect
separators and 0 disjoint ranges**. Three statements hold on look-alikes only, all three attributed to
the alert: two look-alikes carry the URL `https://download.microsoft.com/download/patch-kb5001.msu`,
which no real alert contains. That is a property of Module 1's look-alike templates, not of
enrichment, and it is recorded in Section 10 because it should be fixed in the template before the
full look-alike set is generated. A leave-one-out 1-NN probe over the twelve kind counts finds a
look-alike nearest neighbour for 2 of 8 look-alikes against 0.36 expected by chance; with 8
look-alikes drawn from 4 templates, a template-mate is the likely explanation. The figure is published
rather than thresholded, and the whole audit is provisional until the full look-alike set exists.

## 8. Field policy and budget

The event field policy is `enrich/fields.py`: an allowlist of 89 field names, each with a stated
reason and a display group, and 22 dropped names, each with a stated reason. Together they account for
every field name present in the corpus, and an undeclared name is dropped at runtime and fails a test.
Values are never rewritten.

**B1 — Per-value ceiling.** 2,048 characters, with a marker. Module 1 already caps long values at
2,000 characters plus its own marker, so this ceiling is currently inert; upstream truncation is
detected and reported under K12.

**B2 — Per-bundle ceiling.** At most 40 evidence items and 24,000 characters in the rendered evidence
view. The measured string is defined in `enrich/assemble.py:rendered_evidence`: one line per item,
`E<n>. <statement>`, plus the B4 disclosure line when there is one, and nothing else. Assertions and
`EvidenceSource` are not in it — they are the verifier's material, and putting them in front of the
model would roughly double the prompt and hand it the machine syntax of the thing it is meant to
reason about in prose. Measured across the corpus: median 24 items and 2,757 characters, maximum 40
items and 5,228 characters, so the character ceiling never fires on this data and the item ceiling
fires once.

**B3 — Dropping is by declared priority, never by truncation.** If a bundle exceeds B2, whole items
are dropped; an item is never cut in half, because half a statement is a statement the assertions no
longer support. Within one kind the last item in reading order goes first, so a bundle loses its tail
rather than an arbitrary member.

The priority is a separate declared table, `enrich/assemble.py:DROP_ORDER`, and **not** the
EvidenceKind declaration order. The declaration order is a reading order — what fired, then what ran,
then how common it is — and using it to decide what to drop would remove K12 absence first, which is
the evidence that most supports declining to decide. DROP_ORDER instead drops first what a model can
least act on and could most nearly work out for itself from the alert fields it is already shown.
Most droppable first, each position carrying its reason in the table: K11 prevalence, K12 absence,
K2 rule reliability, K10 host context, K7 file path, K3 technique, K8 network indicator, K9 account
context, K6 command line, K4 process identity, K5 process lineage, K1 rule intent.

**B4 — Dropping is disclosed to the model.** Any drop under B3 is recorded on the bundle itself and
rendered into the view, stating how many items of which kinds were withheld. A model must never
silently believe it has seen everything. It is a field rather than an evidence item because it is a
fact about the bundle, not about the alert, so no assertion could support it — see K12. **The K11
policy disclosure is exempt from dropping:** it is the item that tells a model the silence about
rarity is a rule rather than a finding, and dropping it under budget pressure would remove exactly the
statement that prevents a systematic misreading.

### Views (step 2.12)

A *view* is the text a model is actually given. There are two, and Module 5's four configurations
are not four views: the verifier and the abstention policy change what happens to a model's output,
not what it is shown, so three configurations share the `evidence` view and one uses `bare`.

**V1 — One prefix, two views.** `evidence` begins with the whole of `bare`, byte for byte, and adds a
blank line and the evidence section. Asserted per alert in the tests. Without this the ablation would
be comparing two descriptions of the alert as well as the presence or absence of evidence, and no
reader of the result could separate the two effects.

**V2 — A view contains no instructions.** No role, no task, no output schema, no examples. Module 2
renders; Module 3 prompts. A test bans instruction-like phrasing from the rendered text.

**V3 — Values are shown as they are.** Newlines, carriage returns and tabs are written `\n`, `\r`,
`\t` so that one field occupies one line; nothing else is altered. In particular backslashes are
**not** doubled, so a Windows path reads in the view exactly as it reads in the event — rule A6 asks a
statement to quote the value it rests on, and a human auditing a citation has to find the same string
in both. The consequence is stated rather than hidden: the escaping is a display convention, not a
reversible encoding, because 82 values in this corpus contain a literal backslash followed by `n`,
`r` or `t` (`C:\temp`). Nothing decodes a view; `bundles.jsonl` holds the exact values.

**V4 — Field order comes from the field policy, never from the event.** Canonical form sorts object
keys, so an event read back out of `bundles.jsonl` is in alphabetical order while the same event
straight from `enrich/fields.py` is in policy order. A renderer that followed the dictionary would
give one view at build time and a different one when Module 3 read the file back. Fields are
therefore ordered by their position in `fields.ALLOWED`, grouped by their declared display group, and
a test renders a bundle before and after a JSON round trip and requires the two to be identical.

**V5 — Views are pinned.** `python -m enrich build` writes `data/evidence/views.jsonl`: both views
for every alert, each with its SHA-256 and character count, hashed as a whole into
`data/evidence/manifest.json`. Module 3 reads the exact string a run used rather than re-deriving it,
so a result can be traced to the characters that produced it. Measured: the bare view is a median of
1,518 and a maximum of 5,589 characters; the evidence view a median of 4,614 and a maximum of 10,828.

## 9. Verification

`python -m enrich build` is a producer and trusts itself. `python -m enrich validate` (step 2.14) is
the gate, and trusts nothing: it reads `data/evidence/bundles.jsonl` as a stranger would, as bytes
that claim things, and tries to reproduce every claim from the pinned inputs. Nineteen checks, all of
which must pass:

1. **bundles.jsonl is well formed** — ids unique and in order, `E1..En` with no gaps, no statement
   repeated within a bundle.
2. **Every recorded hash recomputes** over the bundle on its own line.
3. **Every bundle rebuilds to the same hash in a fresh process.** A second interpreter, with
   `PYTHONHASHSEED` deliberately set to a different value, rebuilds all 158 bundles from the alert
   files and the reference data; every hash it computes must equal the one on disk. Not a sample, and
   not a re-serialisation of what is already in memory — a rebuild, in a process that has never seen
   the file it is checking. Anything less is the builder agreeing with itself.
4. **Every assertion still holds.** All 8,130 are re-evaluated with the same evaluator Module 4's
   verifier will use, against the `SafeAlert` as stored and the reference files as pinned. Rule A3
   says an assertion is true when the bundle is built; this establishes *and still true now*.
5. **Every cited input is pinned and unchanged** — resolves to a file whose SHA-256 matches a
   manifest entry, across all four manifests.
6. **The budget holds and every drop is disclosed.** Within the Section 8 ceilings, and a bundle that
   withheld anything must sit at one of them: B3 drops only while a bundle does not fit, so one that
   dropped evidence and then sits under both ceilings had room it did not use. The disclosure must
   also appear in the rendered view, not only in the JSON.
7. **The recorded views are the ones these bundles render** — both views re-rendered per alert and
   compared to `views.jsonl` by hash and by text.
8. **The manifest matches its inputs and its outputs** — every `built_from` entry and both output
   files re-hashed.
9. **The eleven leakage checks of Section 7** are re-run rather than restated, so there is one
   definition of each rule and no chance of the gate and the audit drifting apart.

`--quick` skips the fresh-process rebuild and the runtime file audit, leaving sixteen checks, for use
while iterating. `python verify_evidence.py` runs the whole chain as a reader would — preflight,
`refs --verify`, `build`, `validate`, `leakage` — and reports the headline numbers; it is the
companion to Module 1's `verify_corpus.py`.

**What the gate does not check, and cannot:** whether a statement is a fair reading of its assertions
(rule A5). That is a judgement, it was made when each enricher was written, and it is audited by
reading this document against the code. Saying so here is better than implying the gate covers it.

Step 2.13 adds the separability audit (L6). Step 2.15 (`python -m enrich health`) reports evidence
coverage per alert, measured on the evidence derived from the *event* rather than from the rule,
because the rule-derived kinds are present on every alert and say nothing about the alert in front of
you. Measured: a median of 8 event-derived items per alert, and **5 alerts (3.2%) with at most one**,
all of them PowerShell EventID 4103 records carrying no image and no command line. Those alerts are
where Module 3 should abstain and where Module 5 must report coverage next to precision; the count is
fixed here, before any model has seen a bundle, so it cannot later be chosen to suit a result.
`docs/evidence-datasheet.md` is the written account of what was built.

## 10. Known limitations

1. **The baseline is fifteen disjoint attack scenarios, not an estate.** Each recording exercises one
   tool, which appears in that recording and nowhere else; 67 of 113 executables occur in a single
   recording. This is measured, not assumed, and it is why K11 states only that something is
   widespread and never that anything is rare. Prevalence as a SOC would use it needs a real benign
   baseline, and that is future work rather than a gap this corpus can close.
2. **No environmental context.** There is no asset inventory, no identity governance, no change
   calendar, and no user history. K7 and K10 therefore state structure and observation, not normality
   for an organisation. A real SOC deployment would have these, and they would change precision. Two
   consequences are specific and measured: there is no observable domain-controller signal in this
   data (`ObjectServer` is never `DS`; two EventID 4662 records in 83,966 events), and host identity
   rests on the host string as logged, which differs in form between the three simulated estates.
3. **One generation of lineage.** K5 sees the parent only.
4. **Pattern tables are finite.** K6 and K9 can only name what they declare. Published so the gap is
   auditable.
5. **No redaction stage** (Section 2).
6. **The rule reference is one release.** SigmaHQ `r2026-07-01`. Rule descriptions and false-positive
   notes change between releases; results are tied to this one.
7. **The look-alike set is a pilot of eight, and one of its templates carries a tell.** Two of the
   eight contain the URL `https://download.microsoft.com/download/patch-kb5001.msu`, which appears in
   no real alert. It separates nothing on its own — it holds on 2 of 8 look-alikes, and the audit
   attributes it to the alert rather than to enrichment — but it is a distinctive artefact of the
   generator rather than of the telemetry, and it should be varied or drawn from the real corpus
   before the full look-alike set is built. The separability audit is provisional until then.

## 11. Changes to this specification

> **STANDING NOTE, added 2026-09-26.** Every revision below this line was made before any language
> model had seen an evidence bundle, and each records that fact. **That is no longer true of changes
> made from 2026-09-26 onward.** On that date, at step 3.10b of Module 3, `qwen3:4b` and `qwen3:8b`
> were each given the bundle for `A-176fab276208` — one quarantined alert, the `evidence` view, one
> call each; the output is preserved under `data/runs/`. From that date a change to this
> specification must be recorded as having been made **after model output was seen**, and any Module
> 3, 4 or 5 figure computed from the bundles it affects must be recomputed or withdrawn. The note is
> placed here, at the top of the rule that governs changes, so that nobody editing this document can
> miss it. See `docs/triage-spec.md` section 14.

A change after bundles have been built follows the same discipline as a label change. It is recorded
in Section 12 with the date, the rule affected, and **whether any model output had been seen at the
time**. Every affected bundle is rebuilt, every bundle hash is recorded anew, and any Module 3–5
result computed from the old bundles is recomputed or withdrawn. A change that widens what the model
may see additionally requires the Section 9 leakage checks to be re-run and reported.

## 12. Revision history

| Version | Date | Change |
|---|---|---|
| 1.0 | 2026-09-21 | Initial specification, written before any enricher. Reclassifies `data/metadata/*.yaml` as forbidden to enrichment (L3), correcting step 2.1, which had listed it as an input. |
| 1.10 | 2026-09-22 | Step 2.15: `python -m enrich health`, `data/evidence/health-report.json` and `docs/evidence-datasheet.md`. Coverage is defined as event-derived evidence (K4-K9) rather than total items, because K1-K3, K10, K11 and K12 are on every alert by construction and would make every bundle look well covered. Measured: median 8, minimum 1, and 5 alerts at or below one - all the same rule on EventID 4103, which carries no image and no command line, and whose K12 evidence already says so. Section 9 records the number and what it obliges Modules 3 and 5 to do. No model output had been seen at the time of this change. |
| 1.9 | 2026-09-22 | Section 9 written against the gate that now exists: `python -m enrich validate`, nineteen checks (sixteen under `--quick`), plus `verify_evidence.py` for the whole chain. All nineteen pass on the 158 built bundles, including a rebuild in a second interpreter at a different hash seed and a re-evaluation of all 8,130 assertions. The budget check gained a soundness condition that was not in B3's wording: a bundle that withheld evidence must sit at one of its ceilings, because B3 drops only while a bundle does not fit. Section 9 now also states what the gate cannot check — rule A5, whether a statement fairly reads its assertions. No model output had been seen at the time of this change. |
| 1.8 | 2026-09-22 | L6 implemented and measured: `python -m enrich leakage`, eleven checks, `data/evidence/leakage-report.json`. 747 binary and 16 numeric features tested against `origin`; no perfect separator and no disjoint range. One-sided features are now attributed to the alert or to enrichment, which matters because all three found here come from a URL Module 1's look-alike templates inject and no real alert carries — a corpus artefact, recorded as limitation 7. The audit also caught two docstrings quoting Windows paths in ordinary strings, where `C:\temp` silently becomes a tab; a check now compiles every module and fails on a syntax warning. No model output had been seen at the time of this change. |
| 1.7 | 2026-09-22 | Views specified (V1–V5) after building them: two views with the prefix property the ablation rests on, no instructions in either, values shown unaltered apart from control characters, and field order taken from the field policy rather than the event. That last rule is a bug fix: canonical form sorts object keys, so a bundle read back from `bundles.jsonl` rendered its event alphabetically while the same bundle in memory rendered it in policy order, and `enrich show` therefore disagreed with what `enrich build` had written. Views are now pinned in `data/evidence/views.jsonl`. No model output had been seen at the time of this change. |
| 1.6 | 2026-09-22 | Budget priority separated from reading order and published as a table with a stated reason per position (B3), because reverse reading order would have dropped absence evidence first. B2's measured string defined exactly, so the budget and the renderer cannot disagree. Built: 158 bundles, 3,890 items, median 24 and maximum 40, one alert (`A-5a3930fedb9f`) one item over the ceiling, one prevalence item withheld and disclosed, the K11 policy disclosure kept. `bundle_version` stays `"1"`: the `withheld` field was added before any bundle had been written or hashed, so there is no earlier serialised form to distinguish. No model output had been seen at the time of this change. |
| 1.5 | 2026-09-22 | K12 specified as six declared checks, and the `not_matches` operator added for it — negative evidence about a field that is present needs an operator that is not `absent`, and without one K12 could only speak about fields that were missing entirely. B4's disclosure moved from a K12 item to a field on the bundle, because a fact about the bundle has nothing in the alert to assert against; the K11 policy disclosure made exempt from budget dropping. Measured: projected bundle sizes are median 24 items and maximum 41, so exactly one alert of 158 exceeds the 40-item ceiling. No model output had been seen at the time of this change. |
| 1.4 | 2026-09-22 | K9 corrected against the data: `AccountName`/`Domain`/`UserID` are the event record's identity, not the actor's, and were being specified as the account the activity ran as — which on 86 of 158 alerts would have been wrong. Three field families excluded with reasons (raw message identifiers, session bookkeeping, `AccountType`). K11 now discloses its widespread-only policy on every alert rather than only where a figure was produced, because the alert with no figure is where the disclosure matters most; the baseline namespace gained a citable `policy` table for it (builder v3). No model output had been seen at the time of this change. |
| 1.3 | 2026-09-21 | K6 and K8 specified against the data. K6's table fixed at thirteen documented entries with a `subsumed_by` relation so one construct cannot be counted twice, a declared per-field phrase, and a length-stated form for spans too long to quote; three entries that match nothing in this corpus are kept deliberately, and the reasoning is recorded. K8 extended to report a named host as unresolved rather than silently skipping it. No model output had been seen at the time of this change. |
| 1.2 | 2026-09-21 | K5 widened to cover process access (`SourceImage`/`TargetImage`), there being no other kind for a relationship between two processes. K4's field list corrected against the data: hashes, Product and FileVersion excluded with reasons; the `OriginalFileName` comparison specified to key off field presence, ignore case, and recognise the .NET `.ni` native-image marker. No model output had been seen at the time of this change. |
| 1.1 | 2026-09-21 | K11 narrowed to widespread-only after measuring the baseline: leave-one-recording-out drives each scenario's own tool to zero, so no claim of rarity is supportable. Pair prevalence dropped (147 of 158 alerts have a pair unique to one recording). K10's directory-service signal withdrawn as vacuous, and replaced with distinct-executable and distinct-account counts. K12 forbidden from restating rarity. No model output had been seen at the time of this change: no prompt has been built yet. |
