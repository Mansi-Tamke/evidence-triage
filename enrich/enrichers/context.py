r"""Evidence about identity, machine and prevalence: K9 account_context,
K10 host_context, K11 prevalence.

K9 restates the account fields, and names what Windows itself documents: a
well-known security identifier, a logon type, the `$` suffix that marks a computer
account. Those are published Windows facts, not inferences about this alert.

THE FIELD THAT LOOKS LIKE THE ACTOR AND IS NOT. `AccountName`, `Domain` and
`UserID` are the identity the event RECORD was written under - on Sysmon records,
the logging service - while `User` is the account the activity itself ran as.
Measured across this corpus: on 34 alerts the two disagree, always with
`AccountName` reading `NT AUTHORITY\SYSTEM` and `UserID` reading `S-1-5-18`, and on
52 more there is an `AccountName` and no `User` at all, none of which carry a
Subject account either. Reading `AccountName` as the actor would therefore have
told the model "this ran as SYSTEM" on 86 of 158 alerts, including every PowerShell
script block. So the record identity is stated AS the record identity, and where no
actor account is recorded, that is what the item says.

WHAT K9 DOES NOT CLAIM, and why. Several identity fields in this corpus hold raw
Windows message identifiers rather than values - `ElevatedToken` is `%%1842` or
`%%1843`, and the object-access fields carry `%%4484`-style codes. Resolving them
needs Windows' own message tables, which this project does not pin, so an evidence
item about them would either put an opaque token in front of the model or rest on
a mapping recalled from nowhere. The field policy still shows those fields in the
event, so nothing is hidden; there is simply no citable claim to make about them.
The same reasoning excludes session bookkeeping (`LogonId`, `TargetLogonId`,
`TargetLinkedLogonId`), which identifies a session this project never assembles,
and `AccountType`, which states no fact the account identity does not already give.

K10 and K11 both read the pinned baseline index, and they read it differently on
purpose: K10 uses the full baseline, because what a machine is observed to do is
not a question about rarity, while K11 uses leave-one-recording-out. K11 states
only that something is widespread and never that anything is rare - the reason is
in enrich/baseline.py and in spec rule K11 - and it emits a policy item alongside
the figures so that a model can see, from a citable reference, that the silence
about rarity is a rule of this project rather than a finding about the alert.
"""

from __future__ import annotations

import re
from collections.abc import Iterator

from enrich.base import Enricher, EnricherContext
from enrich.models import Assertion, EvidenceCandidate, EvidenceKind, Operator

# Published Windows well-known security identifiers.
# The subject prefix that marks the K11 policy disclosure. Declared here, beside
# the item that uses it, and read by enrich/assemble.py, which must exempt that
# item from budget dropping (spec rule B4). Recognising the item by what it
# asserts on rather than by its wording means the statement can be rephrased
# without silently losing its protection.
POLICY_SUBJECT_PREFIX = "ref.baseline.policy."

WELL_KNOWN_SIDS: dict[str, str] = {
    "S-1-0-0": "the Nobody identity, used where no security identifier applies",
    "S-1-1-0": "the Everyone group",
    "S-1-5-7": "the Anonymous Logon identity",
    "S-1-5-11": "the Authenticated Users group",
    "S-1-5-18": "the built-in Local System account",
    "S-1-5-19": "the built-in Local Service account",
    "S-1-5-20": "the built-in Network Service account",
}

# The relative identifier at the end of a domain or machine SID. Published values.
WELL_KNOWN_RIDS: dict[str, str] = {
    "500": "the built-in Administrator account of its domain or computer",
    "501": "the built-in Guest account",
    "502": "the krbtgt account Kerberos uses for ticket signing",
    "512": "the Domain Admins group",
    "519": "the Enterprise Admins group",
}

DOMAIN_SID = re.compile(r"^S-1-5-21-\d+-\d+-\d+-(\d+)$")

# Windows' documented logon types, as recorded in Security event 4624.
LOGON_TYPES: dict[str, str] = {
    "2": "an interactive logon at the machine's own console",
    "3": "a network logon, such as reaching a share or a service over the network",
    "4": "a batch logon, used by scheduled tasks",
    "5": "a service logon, used when a service starts",
    "7": "a workstation unlock",
    "8": "a network logon that sent the password in a form the receiver can read",
    "9": "a logon that kept the caller's own credentials while using new ones",
    "10": "a remote interactive logon, such as Remote Desktop",
    "11": "a logon served from cached credentials",
}


def describe_sid(sid: str) -> str | None:
    """What Windows publishes about this security identifier, or None if nothing."""
    known = WELL_KNOWN_SIDS.get(sid.strip().upper())
    if known:
        return known
    match = DOMAIN_SID.match(sid.strip().upper())
    if match:
        return WELL_KNOWN_RIDS.get(match.group(1))
    return None


def bare_account(value: str) -> str:
    return value.replace("/", "\\").rsplit("\\", 1)[-1]


# --------------------------------------------------------------------------- #
# K9 account context
# --------------------------------------------------------------------------- #

class AccountContextEnricher(Enricher):
    """K9: which identity the activity ran as, and what Windows documents about it."""

    name = "account_context"
    version = 1
    kinds = frozenset({EvidenceKind.ACCOUNT_CONTEXT})

    # (SID field, the role that SID plays). UserID is the record's identity, not the
    # actor's - see the module docstring.
    SID_FIELDS: tuple[tuple[str, str], ...] = (
        ("SubjectUserSid", "the account that performed the audited action"),
        ("TargetUserSid", "the account that was acted upon"),
    )

    def produce(self, ctx: EnricherContext) -> Iterator[EvidenceCandidate]:
        yield from self._who(ctx)
        yield from self._record_identity(ctx)
        yield from self._machine_accounts(ctx)
        yield from self._sids(ctx)
        yield from self._logon(ctx)
        yield from self._privileges(ctx)

    def _who(self, ctx) -> Iterator[EvidenceCandidate]:
        user = ctx.field("User")
        if user:
            yield self.emit(
                ctx, EvidenceKind.ACCOUNT_CONTEXT,
                f'The activity ran as the account "{user}".',
                [Assertion(subject="alert.event.User", operator=Operator.EQUALS, value=user)])

        subject = ctx.field("SubjectUserName")
        if subject and subject != bare_account(user or ""):
            yield self.emit(
                ctx, EvidenceKind.ACCOUNT_CONTEXT,
                f'The account that performed the audited action was "{subject}".',
                [Assertion(subject="alert.event.SubjectUserName",
                           operator=Operator.EQUALS, value=subject)])

        target = ctx.field("TargetUserName")
        if target:
            yield self.emit(
                ctx, EvidenceKind.ACCOUNT_CONTEXT,
                f'The account that was acted upon was "{target}".',
                [Assertion(subject="alert.event.TargetUserName",
                           operator=Operator.EQUALS, value=target)])

    def _record_identity(self, ctx) -> Iterator[EvidenceCandidate]:
        """State AccountName/Domain/UserID as what they are: the identity the event
        record was written under. Never as the account the activity ran as."""
        account = ctx.field("AccountName")
        if not account:
            return
        domain = ctx.field("Domain")
        shown = f"{domain}\\{account}" if domain else account
        sid = ctx.field("UserID")
        named = describe_sid(sid) if sid else None
        described = f"{shown}" + (f" ({sid}, {named})" if named else
                                  (f" ({sid})" if sid else ""))

        user = ctx.field("User")
        checks = [Assertion(subject="alert.event.AccountName",
                            operator=Operator.EQUALS, value=account)]
        if domain:
            checks.append(Assertion(subject="alert.event.Domain",
                                    operator=Operator.EQUALS, value=domain))
        if sid:
            checks.append(Assertion(subject="alert.event.UserID",
                                    operator=Operator.EQUALS, value=sid))

        if not user:
            checks.append(Assertion(subject="alert.event.User", operator=Operator.ABSENT))
            yield self.emit(
                ctx, EvidenceKind.ACCOUNT_CONTEXT,
                f"The only account identity on this event is the one the record was written "
                f"under, {described}. This event type does not record which account the "
                "activity itself ran as.", checks)
            return

        if user.strip().lower() == shown.strip().lower():
            return  # same identity twice is not two facts
        checks.append(Assertion(subject="alert.event.User",
                                operator=Operator.NOT_EQUALS, value=shown))
        yield self.emit(
            ctx, EvidenceKind.ACCOUNT_CONTEXT,
            f"The event record was written under the identity {described}, which is the logging "
            "provider's own identity and not the account the activity ran as.", checks)

    def _machine_accounts(self, ctx) -> Iterator[EvidenceCandidate]:
        """A trailing `$` is how Windows names a computer account rather than a person."""
        for field in ("SubjectUserName", "TargetUserName", "AccountName"):
            value = ctx.field(field)
            if value and value.endswith("$"):
                yield self.emit(
                    ctx, EvidenceKind.ACCOUNT_CONTEXT,
                    f'The account name "{value}" ends in "$", which is how Windows names a '
                    "computer account rather than a person's account.",
                    [Assertion(subject=f"alert.event.{field}",
                               operator=Operator.EQUALS, value=value),
                     Assertion(subject=f"alert.event.{field}",
                               operator=Operator.MATCHES, value=r"\$$")])
                return  # one such statement is enough; they would otherwise repeat

    def _sids(self, ctx) -> Iterator[EvidenceCandidate]:
        for field, described_as in self.SID_FIELDS:
            sid = ctx.field(field)
            if not sid:
                continue
            meaning = describe_sid(sid)
            if not meaning:
                continue
            yield self.emit(
                ctx, EvidenceKind.ACCOUNT_CONTEXT,
                f"The security identifier recorded for {described_as}, {sid}, is {meaning}.",
                [Assertion(subject=f"alert.event.{field}", operator=Operator.EQUALS, value=sid)])

    def _logon(self, ctx) -> Iterator[EvidenceCandidate]:
        logon_type = ctx.field("LogonType")
        if logon_type and str(logon_type) in LOGON_TYPES:
            yield self.emit(
                ctx, EvidenceKind.ACCOUNT_CONTEXT,
                f"Windows recorded this as logon type {logon_type}, which it documents as "
                f"{LOGON_TYPES[str(logon_type)]}.",
                [Assertion(subject="alert.event.LogonType",
                           operator=Operator.EQUALS, value=str(logon_type))])

        package = ctx.field("AuthenticationPackageName")
        if package:
            yield self.emit(
                ctx, EvidenceKind.ACCOUNT_CONTEXT,
                f'The logon was authenticated through the "{package}" package.',
                [Assertion(subject="alert.event.AuthenticationPackageName",
                           operator=Operator.EQUALS, value=package)])

        workstation = ctx.field("WorkstationName")
        if workstation:
            yield self.emit(
                ctx, EvidenceKind.ACCOUNT_CONTEXT,
                f'The logon reports "{workstation}" as the machine it came from.',
                [Assertion(subject="alert.event.WorkstationName",
                           operator=Operator.EQUALS, value=workstation)])

    def _privileges(self, ctx) -> Iterator[EvidenceCandidate]:
        privileges = ctx.field("PrivilegeList")
        if not privileges:
            return
        named = ", ".join(part.strip() for part in re.split(r"[\s,]+", privileges) if part.strip())
        yield self.emit(
            ctx, EvidenceKind.ACCOUNT_CONTEXT,
            f"The audited action exercised these Windows privileges: {named}.",
            [Assertion(subject="alert.event.PrivilegeList",
                       operator=Operator.CONTAINS, value=privileges)])


# --------------------------------------------------------------------------- #
# K10 host context
# --------------------------------------------------------------------------- #

class HostContextEnricher(Enricher):
    """K10: the machine, and what the pinned baseline observes of it.

    Observations, not a role. This does not declare a host to be a domain
    controller; it says what the telemetry shows and leaves the inference to the
    model. Uses the FULL baseline, stated in every statement, because what a machine
    does is not a question about rarity.
    """

    name = "host_context"
    version = 1
    kinds = frozenset({EvidenceKind.HOST_CONTEXT})
    requires = ("baseline",)

    def produce(self, ctx: EnricherContext) -> Iterator[EvidenceCandidate]:
        alert_id = ctx.alert.alert_id
        yield self.emit(
            ctx, EvidenceKind.HOST_CONTEXT,
            f'The activity was recorded on the host "{ctx.alert.host}".',
            [Assertion(subject="alert.host", operator=Operator.EQUALS, value=ctx.alert.host)])

        events = ctx.refs.lookup("baseline", ("per_alert", alert_id, "host_events"))
        recordings = ctx.refs.lookup("baseline", ("per_alert", alert_id, "host_recordings"))
        total_recordings = ctx.refs.lookup("baseline", ("policy", "baseline_recordings"))
        if events.found and recordings.found and int(events.value) > 0:
            yield self.emit(
                ctx, EvidenceKind.HOST_CONTEXT,
                f"Across the whole pinned baseline, that host accounts for "
                f"{int(events.value):,} events in {recordings.value} of "
                f"{total_recordings.value if total_recordings.found else 'the'} recordings.",
                [Assertion(subject=f"ref.baseline.per_alert.{alert_id}.host_events",
                           operator=Operator.EQUALS, value=int(events.value)),
                 Assertion(subject=f"ref.baseline.per_alert.{alert_id}.host_recordings",
                           operator=Operator.EQUALS, value=int(recordings.value))],
                namespaces=("baseline",))

        channels = ctx.refs.lookup("baseline", ("per_alert", alert_id, "host_channels"))
        images = ctx.refs.lookup("baseline", ("per_alert", alert_id, "host_distinct_images"))
        accounts = ctx.refs.lookup("baseline", ("per_alert", alert_id, "host_distinct_accounts"))
        if channels.found and images.found and accounts.found and int(channels.value) > 0:
            yield self.emit(
                ctx, EvidenceKind.HOST_CONTEXT,
                f"In that baseline the host logs to {channels.value} distinct providers, and is "
                f"observed running {images.value} distinct executables under "
                f"{accounts.value} distinct accounts.",
                [Assertion(subject=f"ref.baseline.per_alert.{alert_id}.host_channels",
                           operator=Operator.EQUALS, value=int(channels.value)),
                 Assertion(subject=f"ref.baseline.per_alert.{alert_id}.host_distinct_images",
                           operator=Operator.EQUALS, value=int(images.value)),
                 Assertion(subject=f"ref.baseline.per_alert.{alert_id}.host_distinct_accounts",
                           operator=Operator.EQUALS, value=int(accounts.value))],
                namespaces=("baseline",))


# --------------------------------------------------------------------------- #
# K11 prevalence
# --------------------------------------------------------------------------- #

class PrevalenceEnricher(Enricher):
    """K11: what is demonstrably widespread in the pinned baseline.

    Positive direction only. When the threshold is not met NOTHING is emitted - not
    an item saying so, and not a K12 absence in its place. See enrich/baseline.py
    for the measurement that forced that rule.
    """

    name = "prevalence"
    version = 1
    kinds = frozenset({EvidenceKind.PREVALENCE})
    requires = ("baseline",)

    SUBJECTS: tuple[tuple[str, str], ...] = (
        ("image", "executable"),
        ("account", "account"),
    )

    def produce(self, ctx: EnricherContext) -> Iterator[EvidenceCandidate]:
        alert_id = ctx.alert.alert_id

        for key, noun in self.SUBJECTS:
            widespread = ctx.refs.lookup("baseline", ("per_alert", alert_id, f"{key}_widespread"))
            if not widespread.found or widespread.value is not True:
                continue
            name = ctx.refs.lookup("baseline", ("per_alert", alert_id, key))
            events = ctx.refs.lookup("baseline", ("per_alert", alert_id, f"{key}_events"))
            recordings = ctx.refs.lookup("baseline",
                                         ("per_alert", alert_id, f"{key}_recordings"))
            other = ctx.refs.lookup("baseline", ("per_alert", alert_id, "baseline_recordings"))
            if not (name.found and events.found and recordings.found):
                continue
            yield self.emit(
                ctx, EvidenceKind.PREVALENCE,
                f'The {noun} "{name.value}" is widespread in the pinned baseline: '
                f"{int(events.value):,} events across {recordings.value} of the "
                f"{other.value if other.found else 'other'} recordings other than this "
                "alert's own.",
                [Assertion(subject=f"ref.baseline.per_alert.{alert_id}.{key}_widespread",
                           operator=Operator.EQUALS, value=True),
                 Assertion(subject=f"ref.baseline.per_alert.{alert_id}.{key}_events",
                           operator=Operator.EQUALS, value=int(events.value)),
                 Assertion(subject=f"ref.baseline.per_alert.{alert_id}.{key}_recordings",
                           operator=Operator.EQUALS, value=int(recordings.value))],
                namespaces=("baseline",))

        # Emitted on every alert, not only where a figure was produced. An alert with
        # no prevalence figure is exactly where a model most needs to be told that the
        # silence is a rule of this project rather than a finding about the alert.
        yield from self._policy(ctx)

    def _policy(self, ctx) -> Iterator[EvidenceCandidate]:
        """Disclose the rule the figures were produced under.

        Without this, a model seeing prevalence for one executable and none for
        another could read the silence as a finding. It is not: it is this project
        declining to make a claim it cannot support.
        """
        minimum = ctx.refs.lookup("baseline", ("policy", "widespread_min_recordings"))
        if not minimum.found:
            return
        yield self.emit(
            ctx, EvidenceKind.PREVALENCE,
            f"This project reports how widespread something is only when it appears in at least "
            f"{minimum.value} recordings other than this alert's own, and never reports that "
            "anything is rare or unseen; the absence of a prevalence figure is therefore not a "
            "finding.",
            [Assertion(subject=f"{POLICY_SUBJECT_PREFIX}widespread_min_recordings",
                       operator=Operator.EQUALS, value=int(minimum.value)),
             Assertion(subject=f"{POLICY_SUBJECT_PREFIX}statement",
                       operator=Operator.CONTAINS, value="rarity is never reported")],
            namespaces=("baseline",))
