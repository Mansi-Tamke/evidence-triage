"""Which event fields the model may see, in what order, and how long they may be.

A Windows event as shipped carries a lot that is not evidence: the log
pipeline's own identifiers, three or four spellings of the same timestamp, and
in Sysmon's case a rendered `Message` that repeats every other field in prose.
This file decides, once and in code, what survives.

THE POLICY IS AN ALLOWLIST, not a denylist. Every field name seen anywhere in
the corpus is either in ALLOWED or in DROPPED with a stated reason, and a name
in neither is dropped at runtime and reported as unknown. A test fails on any
unknown field, so a new dataset cannot quietly widen what reaches the model.

WHY EACH DROP MATTERS, in the three cases that are not obvious:

  Message - Sysmon's rendered copy of the event. It duplicates fields that are
  kept, so one fact would have two citable sources; worse, it spells out
  fields that are deliberately dropped (it prints ProcessGuid in full), so
  keeping it would re-admit them through the back door.

  the GUIDs - ProcessGuid, LogonGuid and their relatives exist to link one
  event to another. Cross-alert correlation is out of scope for this module
  (a look-alike twin has no neighbours, so correlation would betray it), and an
  opaque GUID with nothing to correlate against invites a model to invent a
  link it cannot support.

  EventTypeOrignal - the misspelling is in the source data. It is a duplicate
  of EventType, named here so that nobody later "fixes" it into the allowlist.

VALUES ARE NEVER REWRITTEN. No case folding, no path normalisation, no
whitespace collapsing. Enrichers normalise internally when they compare things,
but what the model sees is what the event said. Three things do happen:

  - placeholder values are removed. Sysmon writes "-" for a field with no
    value; an empty string is the same thing. Keeping them would let a model
    assert something about a value that does not exist.
  - values are capped at MAX_VALUE_CHARS. Module 1's normaliser already caps
    long fields at 2000 characters plus its own marker, so this cap is a
    declared safety net rather than an active step: nothing in the present
    corpus reaches it.
  - a value already truncated upstream is flagged, so step 2.9 can raise
    explicit evidence that the command line is incomplete. A model reasoning
    about a command line it cannot fully see should be told so.

NO REDACTION. The corpus is public attack telemetry from OTRF Security-Datasets;
it contains no credentials, keys or personal data (checked across all 158
alerts). A deployment against real telemetry would need a redaction stage here,
and that is recorded as a limitation in docs/evidence-spec.md rather than
simulated with an empty hook.
"""

from __future__ import annotations

from typing import Any, NamedTuple

# Module 1's normaliser caps long values and appends this. Recognised, not produced.
UPSTREAM_TRUNCATION_MARKER = "...(truncated)"

MAX_VALUE_CHARS = 2048
TRUNCATION_MARKER = "...(truncated by enrich)"

# Sysmon's "no value", and its equivalents.
PLACEHOLDER_VALUES = frozenset({"", "-", "N/A"})


class FieldSpec(NamedTuple):
    name: str
    group: str
    why: str


# ---------------------------------------------------------------------------
# ALLOWED, in the order the model will read them. The order is part of the
# policy: a bundle rendered twice must read identically, and an analyst reads
# what fired, then what ran, then who ran it, then what it touched.
# ---------------------------------------------------------------------------

ALLOWED: tuple[FieldSpec, ...] = (
    # --- what kind of event this is ---
    FieldSpec("Channel", "event", "which log the event came from"),
    FieldSpec("EventID", "event", "which event type, e.g. 1 for process creation"),
    FieldSpec("EventType", "event", "success or failure, for audited operations"),
    FieldSpec("Category", "event", "the audit category in words"),
    FieldSpec("UtcTime", "event", "the provider's own event time; pairs with CreationUtcTime"),

    # --- the process that ran ---
    FieldSpec("Image", "process", "the executable on disk"),
    FieldSpec("ProcessName", "process", "the Security channel's spelling of the executable"),
    FieldSpec("OriginalFileName", "process", "the name the binary was compiled with; differs if renamed"),
    FieldSpec("Description", "process", "the binary's own description resource"),
    FieldSpec("Company", "process", "the binary's declared publisher"),
    FieldSpec("Product", "process", "the product the binary claims to belong to"),
    FieldSpec("FileVersion", "process", "the binary's version resource"),
    FieldSpec("CommandLine", "process", "how the process was invoked"),
    FieldSpec("CurrentDirectory", "process", "where it was started from"),
    FieldSpec("ProcessId", "process", "the process identifier"),
    FieldSpec("IntegrityLevel", "process", "the privilege band the process runs in"),
    FieldSpec("TerminalSessionId", "process", "session 0 is a service context, not an interactive user"),
    FieldSpec("Hashes", "process", "file hashes, the identity of the bytes that ran"),
    FieldSpec("Signed", "process", "whether the image is digitally signed"),
    FieldSpec("Signature", "process", "the signer"),
    FieldSpec("SignatureStatus", "process", "whether the signature validates"),
    FieldSpec("IsExecutable", "process", "whether a loaded file is code"),

    # --- what started it ---
    FieldSpec("ParentImage", "parent", "the executable that started this one"),
    FieldSpec("ParentCommandLine", "parent", "how the parent was invoked"),
    FieldSpec("ParentProcessId", "parent", "the parent's process identifier"),
    FieldSpec("ParentUser", "parent", "the account the parent ran as"),

    # --- libraries and process access ---
    FieldSpec("ImageLoaded", "access", "the module loaded into a process"),
    FieldSpec("SourceImage", "access", "the process that reached into another"),
    FieldSpec("SourceProcessId", "access", "its process identifier"),
    FieldSpec("SourceThreadId", "access", "the thread that did it"),
    FieldSpec("TargetImage", "access", "the process that was reached into"),
    FieldSpec("TargetProcessId", "access", "its process identifier"),
    FieldSpec("GrantedAccess", "access", "the access mask granted; credential theft needs specific rights"),
    FieldSpec("CallTrace", "access", "the call stack, which shows whether the access came from code on disk"),

    # --- who ---
    FieldSpec("User", "identity", "the account the activity ran as"),
    FieldSpec("AccountName", "identity", "the account name as audited"),
    FieldSpec("AccountType", "identity", "user, computer or service account"),
    FieldSpec("Domain", "identity", "the account's domain"),
    FieldSpec("UserID", "identity", "the account's security identifier"),
    FieldSpec("LogonId", "identity", "which logon session the activity belongs to"),
    FieldSpec("LogonType", "identity", "interactive, network, service and so on"),
    FieldSpec("LogonProcessName", "identity", "which component performed the logon"),
    FieldSpec("AuthenticationPackageName", "identity", "NTLM, Kerberos, Negotiate"),
    FieldSpec("LmPackageName", "identity", "the legacy package, if one was used"),
    FieldSpec("ImpersonationLevel", "identity", "how far the token may be reused"),
    FieldSpec("ElevatedToken", "identity", "whether the session holds an elevated token"),
    FieldSpec("VirtualAccount", "identity", "whether this is a managed service identity"),
    FieldSpec("RestrictedAdminMode", "identity", "whether credentials were withheld from the target"),
    FieldSpec("KeyLength", "identity", "the session key length"),
    FieldSpec("WorkstationName", "identity", "where a network logon came from"),
    FieldSpec("SubjectUserName", "identity", "the account that performed the audited action"),
    FieldSpec("SubjectDomainName", "identity", "its domain"),
    FieldSpec("SubjectUserSid", "identity", "its security identifier"),
    FieldSpec("SubjectLogonId", "identity", "its logon session"),
    FieldSpec("TargetUserName", "identity", "the account acted upon"),
    FieldSpec("TargetDomainName", "identity", "its domain"),
    FieldSpec("TargetUserSid", "identity", "its security identifier"),
    FieldSpec("TargetLogonId", "identity", "the logon session created or used"),
    FieldSpec("TargetLinkedLogonId", "identity", "the paired elevated or filtered session"),
    FieldSpec("PrivilegeList", "identity", "privileges exercised"),

    # --- what it touched on disk and in the registry ---
    FieldSpec("TargetFilename", "object", "the file written"),
    FieldSpec("CreationUtcTime", "object", "the file's creation time; differing from UtcTime can mean timestomping"),
    FieldSpec("TargetObject", "object", "the registry key or value"),
    FieldSpec("Details", "object", "the value written to the registry"),
    FieldSpec("ObjectServer", "object", "which subsystem owns the object, e.g. Security or DS"),
    FieldSpec("ObjectType", "object", "the kind of object"),
    FieldSpec("ObjectName", "object", "the object's name or path"),
    FieldSpec("AccessMask", "object", "the access requested, as a raw Windows mask"),
    FieldSpec("AccessList", "object", "the access requested, as raw Windows message ids"),

    # --- the network ---
    FieldSpec("Protocol", "network", "transport protocol"),
    FieldSpec("Initiated", "network", "whether the host initiated the connection"),
    FieldSpec("SourceIp", "network", "local address"),
    FieldSpec("SourcePort", "network", "local port"),
    FieldSpec("SourceIsIpv6", "network", "address family"),
    FieldSpec("DestinationIp", "network", "remote address"),
    FieldSpec("DestinationPort", "network", "remote port"),
    FieldSpec("DestinationIsIpv6", "network", "address family"),
    FieldSpec("IpAddress", "network", "the address a logon came from"),
    FieldSpec("IpPort", "network", "the port a logon came from"),

    # --- services ---
    FieldSpec("ServiceName", "service", "the service installed or changed"),
    FieldSpec("ServiceFileName", "service", "the command the service runs"),
    FieldSpec("ServiceType", "service", "own process, shared process, driver"),
    FieldSpec("ServiceStartType", "service", "automatic, manual, disabled"),
    FieldSpec("ServiceAccount", "service", "the account the service runs as"),

    # --- PowerShell ---
    FieldSpec("ScriptBlockText", "powershell", "the script text that was compiled"),
    FieldSpec("ContextInfo", "powershell", "the host that invoked PowerShell; the only lineage 4103 events carry"),
    FieldSpec("Payload", "powershell", "the commands and bound parameters as executed"),
    FieldSpec("MessageNumber", "powershell", "which part of a split record this is"),
    FieldSpec("MessageTotal", "powershell", "how many parts the record was split into"),
)

ALLOWED_NAMES: tuple[str, ...] = tuple(spec.name for spec in ALLOWED)
ALLOWED_BY_NAME: dict[str, FieldSpec] = {spec.name: spec for spec in ALLOWED}
GROUPS: tuple[str, ...] = tuple(dict.fromkeys(spec.group for spec in ALLOWED))

# ---------------------------------------------------------------------------
# DROPPED, each with the reason it is not evidence.
# ---------------------------------------------------------------------------

DROPPED: dict[str, str] = {
    "Hostname": "duplicate of the alert's own host field",
    "@timestamp": "duplicate of the alert's own timestamp",
    "EventTime": "duplicate of the alert's own timestamp",
    "TimeCreated": "duplicate of the alert's own timestamp",
    "SourceName": "duplicate of Channel",
    "Task": "duplicate of EventID for these providers",
    "Level": "opaque numeric severity from the provider; the rule's own level is the one that matters",
    "Message": ("the provider's rendered copy of the event: it duplicates kept fields and "
                "spells out dropped ones, so one fact would have two citable sources"),
    "Properties": "opaque %%NNNN message-id blob with no readable content",
    "ProviderGuid": "log-pipeline identifier, no triage meaning",
    "ActivityID": "log-pipeline identifier, no triage meaning",
    "TransactionId": "log-pipeline identifier, no triage meaning",
    "ProcessGuid": "correlation identifier; cross-alert correlation is out of scope for Module 2",
    "ParentProcessGuid": "correlation identifier; cross-alert correlation is out of scope for Module 2",
    "SourceProcessGUID": "correlation identifier; cross-alert correlation is out of scope for Module 2",
    "TargetProcessGUID": "correlation identifier; cross-alert correlation is out of scope for Module 2",
    "LogonGuid": "correlation identifier; LogonId already identifies the session readably",
    "ScriptBlockId": "correlation identifier for reassembling script blocks across events",
    "HandleId": "correlation identifier, meaningless within a single alert",
    "RestrictedSidCount": "no triage meaning",
    "ERROR_EVT_UNRESOLVED": "log-shipper artefact, not part of the event",
    "EventTypeOrignal": "misspelt duplicate of EventType; the typo is in the source data",
}


class FieldReport(NamedTuple):
    """What the policy did to one event. Step 2.15 aggregates these."""

    kept: tuple[str, ...]
    dropped: tuple[str, ...]           # in DROPPED, dropped as intended
    unknown: tuple[str, ...]           # in neither list: dropped, and a test failure
    placeholders: tuple[str, ...]      # allowed, but the value was "-" or empty
    truncated_here: tuple[str, ...]    # this policy shortened the value
    truncated_upstream: tuple[str, ...]  # Module 1 had already shortened it


def is_truncated(value: Any) -> bool:
    """True if a value has been shortened, here or by Module 1."""
    return isinstance(value, str) and (
        value.endswith(UPSTREAM_TRUNCATION_MARKER) or value.endswith(TRUNCATION_MARKER)
    )


def _is_placeholder(value: Any) -> bool:
    if value is None:
        return True
    return isinstance(value, str) and value.strip() in PLACEHOLDER_VALUES


def _cap(value: Any) -> tuple[Any, bool]:
    if not isinstance(value, str) or len(value) <= MAX_VALUE_CHARS:
        return value, False
    keep = MAX_VALUE_CHARS - len(TRUNCATION_MARKER)
    return value[:keep] + TRUNCATION_MARKER, True


def apply(event: dict[str, Any]) -> tuple[dict[str, Any], FieldReport]:
    """Filter one event down to the model-facing fields, in declared order.

    Returns the filtered event and a report of every decision, so the policy can
    be audited per alert rather than trusted.
    """
    kept: dict[str, Any] = {}
    dropped: list[str] = []
    unknown: list[str] = []
    placeholders: list[str] = []
    truncated_here: list[str] = []
    truncated_upstream: list[str] = []

    for name in event:
        if name in ALLOWED_BY_NAME:
            continue
        (dropped if name in DROPPED else unknown).append(name)

    for name in ALLOWED_NAMES:  # declared order, not the event's order
        if name not in event:
            continue
        value = event[name]
        if _is_placeholder(value):
            placeholders.append(name)
            continue
        capped, was_capped = _cap(value)
        if was_capped:
            truncated_here.append(name)
        elif is_truncated(capped):
            truncated_upstream.append(name)
        kept[name] = capped

    return kept, FieldReport(
        kept=tuple(kept),
        dropped=tuple(sorted(dropped)),
        unknown=tuple(sorted(unknown)),
        placeholders=tuple(sorted(placeholders)),
        truncated_here=tuple(truncated_here),
        truncated_upstream=tuple(truncated_upstream),
    )


def is_addressable(subject: str) -> bool:
    """May an assertion address this subject?

    `alert.event.X` is addressable only if X survives the policy. An assertion
    about a dropped field could never be re-checked against what the model saw,
    which would make the Module 4 verifier's answer meaningless.
    """
    if not subject.startswith("alert.event."):
        return True  # other alert fields and every ref.* subject are handled elsewhere
    return subject[len("alert.event."):].split(".", 1)[0] in ALLOWED_BY_NAME
