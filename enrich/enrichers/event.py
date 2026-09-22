"""Evidence read from the event itself: K4 process_identity, K5 process_lineage,
K7 file_path.

Everything here is a restatement of a field the model can already see, made
citable. That is the point: a claim like "a scripting host started this process"
needs an evidence id behind it that a verifier can re-check, and the raw event
dump is not addressable.

WHAT `OriginalFileName` DESCRIBES DEPENDS ON THE EVENT. In a process-creation
record it is the compiled-in name of the executable that ran, so comparing it with
the file on disk detects a renamed binary. In an image-load record it is the
compiled-in name of the DLL that was LOADED, while `Image` is the process that
loaded it - two different files. Comparing those would be nonsense, and in this
corpus it would produce eleven confident false claims of a renamed binary
(wmiprvse.exe "renamed from" System.Management.Automation.dll, and so on).

So the comparison keys off which fields are present, not off an event id: when
`ImageLoaded` is there, `OriginalFileName` belongs to it; otherwise it belongs to
`Image`. Comparison is case-insensitive, because Windows reports the same file as
`vss_ps.dll` and `VSS_PS.DLL` in the same event.

WHAT IS DELIBERATELY NOT EMITTED

  File hashes. Present on 81 of 158 alerts, and with no reputation source pinned
  into this project a hash is not something the model can reason from - it is
  something it could invent a reputation for. Pivoting on a hash is an analyst
  action, not evidence.

  Product and FileVersion. The publisher and the self-description already carry
  the identity claim the binary makes about itself; a version string adds prompt
  length and nothing a triage decision turns on.

  ServiceFileName as a path. It holds a command, not a path - one value in this
  corpus is `%COMSPEC% /C start /b ...`. It is K6's material, in step 2.9b.
"""

from __future__ import annotations

import re
from collections.abc import Iterator
from typing import NamedTuple

from enrich.base import Enricher, EnricherContext
from enrich.enrichers.rule import fit
from enrich.models import Assertion, EvidenceCandidate, EvidenceKind, Operator

HOST_APPLICATION = re.compile(r"Host Application\s*=\s*([^\r\n]+)")

# A Sysmon call stack is "module+offset|module+offset|...". The modules are the
# useful part: for the LSASS-access alerts in this corpus they are what separates
# wininit.exe reaching into lsass.exe as part of normal startup from rundll32.exe
# doing it through comsvcs.dll. Offsets are dropped - they are addresses, and no
# triage decision turns on them.
CALL_FRAME = re.compile(r"([^|+]+?)\+[0-9a-fA-F]+")


def call_stack_modules(call_trace: str) -> list[str]:
    """Distinct module names in a Sysmon call stack, in the order they appear."""
    seen: list[str] = []
    for frame in CALL_FRAME.findall(call_trace):
        name = basename(frame)
        if name and name.lower() not in {existing.lower() for existing in seen}:
            seen.append(name)
    return seen


def basename(path_value: str) -> str:
    """The last component of a Windows or POSIX path, as written."""
    cleaned = path_value.strip().strip('"').replace("/", "\\")
    return cleaned.rsplit("\\", 1)[-1]


class PathClass(NamedTuple):
    name: str
    gloss: str
    prefixes: tuple[str, ...]


# Declared, ordered most specific first. The gloss is part of the declaration so
# that what a class MEANS is data rather than prose invented at each call site.
PATH_CLASSES: tuple[PathClass, ...] = (
    PathClass("the Windows system directory",
              "where Windows' own executables are installed",
              ("c:\\windows\\system32\\", "c:\\windows\\syswow64\\", "c:\\windows\\winsxs\\")),
    PathClass("the Windows temporary directory",
              "a scratch location, not where installed software lives",
              ("c:\\windows\\temp\\",)),
    PathClass("the .NET assembly cache",
              "where compiled .NET images are cached by the runtime",
              ("c:\\windows\\assembly\\", "c:\\windows\\microsoft.net\\")),
    PathClass("the Windows directory",
              "part of the operating system installation",
              ("c:\\windows\\",)),
    PathClass("an installed-software directory",
              "where installers place programs",
              ("c:\\program files\\", "c:\\program files (x86)\\")),
    PathClass("a user profile directory",
              "a location the signed-in user can write to without administrative rights",
              ("c:\\users\\",)),
    PathClass("the shared application-data directory",
              "shared between users and writable by standard users in many installations",
              ("c:\\programdata\\",)),
    PathClass("a network share",
              "a path served by another machine",
              ("\\\\",)),
)

DRIVE_ROOT = re.compile(r"^[a-zA-Z]:\\[^\\]+$")

# The .NET runtime pre-compiles an assembly and writes it beside the original with
# ".ni" inserted before the extension: System.Management.Automation.dll becomes
# System.Management.Automation.ni.dll. The two ARE the same assembly, so reporting
# that the names "differ" would be technically true and substantively false - and in
# this corpus it is the only remaining difference once case is ignored.
NATIVE_IMAGE = re.compile(r"^(?P<stem>.+)\.ni(?P<ext>\.[A-Za-z0-9]+)$", re.IGNORECASE)


def same_file_name(on_disk: str, compiled: str) -> tuple[bool, str]:
    """(do these name the same file, why). Case is ignored; the .NET native-image
    marker is recognised. Anything else is a genuine difference."""
    if on_disk.lower() == compiled.lower():
        return True, "they are the same name"
    native = NATIVE_IMAGE.match(on_disk)
    if native and (native.group("stem") + native.group("ext")).lower() == compiled.lower():
        return True, ('they are the same name apart from the ".ni" marker the .NET runtime '
                      "adds to a pre-compiled native image")
    return False, "the two differ"


def classify(path_value: str) -> tuple[str, str, str | None]:
    """(class name, gloss, the prefix that matched). An unmatched path is named as
    unclassified rather than guessed at, so the gap in the table is visible."""
    lowered = path_value.strip().strip('"').replace("/", "\\").lower()
    for entry in PATH_CLASSES:
        for prefix in entry.prefixes:
            if lowered.startswith(prefix):
                return entry.name, entry.gloss, prefix
    if DRIVE_ROOT.match(path_value.strip().strip('"')):
        return "the root of a drive", "not a directory software is normally installed in", None
    return ("a location this project's path table does not classify",
            "no conclusion should be drawn from that", None)


def _path_assertion(field: str, value: str, prefix: str | None) -> list[Assertion]:
    checks = [Assertion(subject=f"alert.event.{field}", operator=Operator.EQUALS, value=value)]
    if prefix:
        checks.append(Assertion(subject=f"alert.event.{field}", operator=Operator.MATCHES,
                                value="(?i)^" + re.escape(prefix)))
    return checks


# --------------------------------------------------------------------------- #
# K4 process identity
# --------------------------------------------------------------------------- #

class ProcessIdentityEnricher(Enricher):
    """K4: what ran, and whether the binary is what it says it is."""

    name = "process_identity"
    version = 1
    kinds = frozenset({EvidenceKind.PROCESS_IDENTITY})

    def produce(self, ctx: EnricherContext) -> Iterator[EvidenceCandidate]:
        image_field = "Image" if ctx.field("Image") else ("ProcessName"
                                                          if ctx.field("ProcessName") else None)
        loaded = ctx.field("ImageLoaded")

        if image_field:
            image = ctx.field(image_field)
            yield self.emit(
                ctx, EvidenceKind.PROCESS_IDENTITY,
                f'The process this alert is about ran the file "{image}".',
                [Assertion(subject=f"alert.event.{image_field}",
                           operator=Operator.EQUALS, value=image)])

        if loaded:
            yield self.emit(
                ctx, EvidenceKind.PROCESS_IDENTITY,
                f'The module loaded into that process was "{loaded}".',
                [Assertion(subject="alert.event.ImageLoaded",
                           operator=Operator.EQUALS, value=loaded)])

        yield from self._compiled_name(ctx, loaded, image_field)
        yield from self._self_description(ctx)
        yield from self._signature(ctx, loaded)

        yield from self._process_access(ctx)

        integrity = ctx.field("IntegrityLevel")
        if integrity:
            yield self.emit(
                ctx, EvidenceKind.PROCESS_IDENTITY,
                f'The process ran at Windows integrity level "{integrity}".',
                [Assertion(subject="alert.event.IntegrityLevel",
                           operator=Operator.EQUALS, value=integrity)])

        session = ctx.field("TerminalSessionId")
        if session is not None:
            yield self.emit(
                ctx, EvidenceKind.PROCESS_IDENTITY,
                f"The process ran in Windows terminal session {session}; session 0 is the "
                "non-interactive session services run in.",
                [Assertion(subject="alert.event.TerminalSessionId",
                           operator=Operator.EQUALS, value=session)])

    def _process_access(self, ctx) -> Iterator[EvidenceCandidate]:
        """Sysmon process-access records (one process opening a handle into another)
        name the two processes in SourceImage and TargetImage rather than Image."""
        source = ctx.field("SourceImage")
        target = ctx.field("TargetImage")

        if source:
            yield self.emit(
                ctx, EvidenceKind.PROCESS_IDENTITY,
                f'The process that requested access to another process was "{source}".',
                [Assertion(subject="alert.event.SourceImage",
                           operator=Operator.EQUALS, value=source)])
        if target:
            yield self.emit(
                ctx, EvidenceKind.PROCESS_IDENTITY,
                f'The process that was accessed was "{target}".',
                [Assertion(subject="alert.event.TargetImage",
                           operator=Operator.EQUALS, value=target)])

        granted = ctx.field("GrantedAccess")
        if granted:
            yield self.emit(
                ctx, EvidenceKind.PROCESS_IDENTITY,
                f'Windows granted the requesting process the access mask "{granted}" to the '
                "target process.",
                [Assertion(subject="alert.event.GrantedAccess",
                           operator=Operator.EQUALS, value=granted)])

        call_trace = ctx.field("CallTrace")
        if call_trace:
            modules = call_stack_modules(call_trace)
            if modules:
                statement, quoted = fit(
                    "The call stack behind this access passes through these modules, in order: ",
                    ", ".join(modules), ".")
                named = [module for module in modules if module in quoted]
                yield self.emit(
                    ctx, EvidenceKind.PROCESS_IDENTITY, statement,
                    [Assertion(subject="alert.event.CallTrace",
                               operator=Operator.CONTAINS_CI, value=module)
                     for module in named])

    def _compiled_name(self, ctx, loaded, image_field) -> Iterator[EvidenceCandidate]:
        """Compare the name on disk with the name the binary was compiled with.

        Whose name it is depends on the event: with ImageLoaded present, the
        compiled name belongs to the loaded module. See the module docstring.
        """
        compiled = ctx.field("OriginalFileName")
        if not compiled:
            return
        if loaded:
            subject_field, subject_path, noun = "ImageLoaded", loaded, "loaded module"
        elif image_field:
            subject_field, subject_path, noun = image_field, ctx.field(image_field), "file"
        else:
            return

        on_disk = basename(subject_path)
        matches, why = same_file_name(on_disk, compiled)
        joiner = "and" if matches else "but"
        statement = (f'The {noun} on disk is named "{on_disk}" {joiner} the binary\'s compiled-in '
                     f'original name is "{compiled}": {why}.')
        yield self.emit(ctx, EvidenceKind.PROCESS_IDENTITY, statement, [
            Assertion(subject=f"alert.event.{subject_field}",
                      operator=Operator.CONTAINS_CI, value=on_disk),
            Assertion(subject="alert.event.OriginalFileName",
                      operator=Operator.EQUALS, value=compiled),
        ])

    def _self_description(self, ctx) -> Iterator[EvidenceCandidate]:
        description = ctx.field("Description")
        if description:
            statement, quoted = fit("The binary describes itself as: ", description)
            yield self.emit(ctx, EvidenceKind.PROCESS_IDENTITY, statement,
                            [Assertion(subject="alert.event.Description",
                                       operator=Operator.CONTAINS, value=quoted)])
        company = ctx.field("Company")
        if company:
            yield self.emit(
                ctx, EvidenceKind.PROCESS_IDENTITY,
                f'The binary declares its publisher as "{company}"; this is a string inside the '
                "file, not a verified signature.",
                [Assertion(subject="alert.event.Company",
                           operator=Operator.EQUALS, value=company)])

    def _signature(self, ctx, loaded) -> Iterator[EvidenceCandidate]:
        noun = "loaded module" if loaded else "binary"
        status = ctx.field("SignatureStatus")
        signed = ctx.field("Signed")
        signer = ctx.field("Signature")

        if status:
            yield self.emit(
                ctx, EvidenceKind.PROCESS_IDENTITY,
                f'Windows reports the {noun}\'s digital signature status as "{status}".',
                [Assertion(subject="alert.event.SignatureStatus",
                           operator=Operator.EQUALS, value=status)])
        elif signed:
            yield self.emit(
                ctx, EvidenceKind.PROCESS_IDENTITY,
                f'Windows reports the {noun} as signed: "{signed}".',
                [Assertion(subject="alert.event.Signed", operator=Operator.EQUALS, value=signed)])

        if signer:
            yield self.emit(
                ctx, EvidenceKind.PROCESS_IDENTITY,
                f'The {noun}\'s signature names "{signer}" as the signer.',
                [Assertion(subject="alert.event.Signature",
                           operator=Operator.EQUALS, value=signer)])


# --------------------------------------------------------------------------- #
# K5 process lineage
# --------------------------------------------------------------------------- #

class ProcessLineageEnricher(Enricher):
    """K5: how this process relates to another one - which started it, and which it
    opened a handle into.

    One generation only: a grandparent would have to be correlated across events,
    which is out of scope for this module. The remit covers process access as well
    as parentage, which is a widening of the kind as first specified (spec v1.2):
    a handle from one process into another is a relationship between two processes,
    and there is no other kind in the taxonomy that describes one."""

    name = "process_lineage"
    version = 1
    kinds = frozenset({EvidenceKind.PROCESS_LINEAGE})

    def produce(self, ctx: EnricherContext) -> Iterator[EvidenceCandidate]:
        parent = ctx.field("ParentImage")
        child = ctx.field("Image") or ctx.field("ProcessName")

        if parent:
            yield self.emit(
                ctx, EvidenceKind.PROCESS_LINEAGE,
                f'The process was started by "{parent}".',
                [Assertion(subject="alert.event.ParentImage",
                           operator=Operator.EQUALS, value=parent)])

            if child:
                # The shape an analyst actually reads: which program started which.
                yield self.emit(
                    ctx, EvidenceKind.PROCESS_LINEAGE,
                    f'A "{basename(parent)}" process started a "{basename(child)}" process.',
                    [Assertion(subject="alert.event.ParentImage",
                               operator=Operator.CONTAINS_CI, value=basename(parent)),
                     Assertion(subject="alert.event.Image" if ctx.field("Image")
                               else "alert.event.ProcessName",
                               operator=Operator.CONTAINS_CI, value=basename(child))])

        parent_command = ctx.field("ParentCommandLine")
        if parent_command:
            statement, quoted = fit("The parent process was invoked as: ", parent_command)
            yield self.emit(ctx, EvidenceKind.PROCESS_LINEAGE, statement,
                            [Assertion(subject="alert.event.ParentCommandLine",
                                       operator=Operator.CONTAINS, value=quoted)])

        parent_user = ctx.field("ParentUser")
        if parent_user:
            yield self.emit(
                ctx, EvidenceKind.PROCESS_LINEAGE,
                f'The parent process ran as the account "{parent_user}".',
                [Assertion(subject="alert.event.ParentUser",
                           operator=Operator.EQUALS, value=parent_user)])

        source = ctx.field("SourceImage")
        target = ctx.field("TargetImage")
        if source and target:
            yield self.emit(
                ctx, EvidenceKind.PROCESS_LINEAGE,
                f'A "{basename(source)}" process opened a handle into a "{basename(target)}" '
                "process.",
                [Assertion(subject="alert.event.SourceImage",
                           operator=Operator.CONTAINS_CI, value=basename(source)),
                 Assertion(subject="alert.event.TargetImage",
                           operator=Operator.CONTAINS_CI, value=basename(target))])

        yield from self._powershell_host(ctx)

    def _powershell_host(self, ctx) -> Iterator[EvidenceCandidate]:
        """PowerShell module-logging records carry no ParentImage. The host that
        invoked the engine is named inside ContextInfo, and it is the only lineage
        those events have."""
        context_info = ctx.field("ContextInfo")
        if not context_info:
            return
        match = HOST_APPLICATION.search(context_info)
        if not match:
            return
        host_application = match.group(1).strip()
        # The host application can be a whole command line rather than a path - one
        # in this corpus is 1,826 characters of encoded PowerShell - so the statement
        # is fitted and the assertion checks the fragment actually quoted.
        statement, quoted = fit(
            'The PowerShell engine was hosted by "', host_application,
            '"; for this event type that is the only parentage recorded.')
        yield self.emit(
            ctx, EvidenceKind.PROCESS_LINEAGE, statement,
            [Assertion(subject="alert.event.ContextInfo", operator=Operator.MATCHES,
                       value=r"Host Application\s*=\s*" + re.escape(quoted))])


# --------------------------------------------------------------------------- #
# K7 file path
# --------------------------------------------------------------------------- #

class FilePathEnricher(Enricher):
    """K7: where the files involved live, by declared prefix table.

    Classification is by path shape only. It does not know whether a location is
    unusual for a particular organisation - that would need an estate to compare
    against, which this project does not have (spec section 10).
    """

    name = "file_path"
    version = 1
    kinds = frozenset({EvidenceKind.FILE_PATH})

    # (field, how to refer to it in a statement)
    FIELDS: tuple[tuple[str, str], ...] = (
        ("Image", "executable that ran"),
        ("ProcessName", "executable that ran"),
        ("ParentImage", "parent executable"),
        ("ImageLoaded", "loaded module"),
        ("TargetFilename", "file that was written"),
        ("SourceImage", "executable that requested the access"),
        ("TargetImage", "executable that was accessed"),
    )

    def produce(self, ctx: EnricherContext) -> Iterator[EvidenceCandidate]:
        seen: set[str] = set()
        for field, noun in self.FIELDS:
            value = ctx.field(field)
            if not value or value in seen:
                continue
            seen.add(value)
            name, gloss, prefix = classify(value)
            yield self.emit(
                ctx, EvidenceKind.FILE_PATH,
                f'The {noun}, "{basename(value)}", is located in {name} - {gloss}.',
                _path_assertion(field, value, prefix))
