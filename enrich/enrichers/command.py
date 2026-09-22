"""Evidence read out of command text and network fields: K6 command_line,
K8 network_indicator.

HOW THE PATTERN TABLE WAS BUILT, AND WHY THAT MATTERS

Every entry in PATTERNS describes a **documented construct** - a PowerShell
parameter Microsoft publishes, a Windows tool's own switch, or a structural
property of the text such as a long base64 run. The table was written from that
documentation and then measured against the corpus. It was not tuned: no pattern
was added, removed or reworded because of how well it separated malicious alerts
from benign ones. A table fitted to the answer key would move the detection into
Module 2, and Module 5 would end up measuring the table rather than the model.

Each entry states what it matched and quotes the span, so a claim citing it can be
re-checked against the same declared regular expression.

WHAT A PATTERN DOES NOT SAY. `-EncodedCommand` is a supported PowerShell
parameter; administrators use it. The statement says the parameter is present and
what the parameter does. Whether that is suspicious *here* is the model's
judgement, made against the rest of the bundle - including the rule author's own
false-positive notes from K2.

KNOWN GAPS IN THE TABLE, stated because an undeclared gap is worse than a declared
one: randomised capitalisation (the most visible feature of the obfuscation in this
corpus's script blocks) is absent, because no definition of it separates
`$PSVErsIoNTaBLe` from legitimate CamelCase such as `GetTypeFromHandle` without
misfiring; so are string-concatenation splitting, the format operator, and
character-code arithmetic. The backtick-in-identifier entry catches part of the
same family precisely, which is the part that can be defined.

TWO TEXT GROUPS. A pattern is reported at most once per group: the text of THIS
process (CommandLine, ScriptBlockText, Payload, Details, ServiceFileName) and the
text of its PARENT (ParentCommandLine). Those are different processes, so the same
construct in both is two facts; the same construct twice within one group is one.

NETWORK CLASSIFICATION is structural and offline. An address is classified with
Python's own `ipaddress` module; a host that is a name rather than an address is
reported as a name, because this project resolves nothing (spec section 2).
"""

from __future__ import annotations

import ipaddress
import re
from collections.abc import Iterator
from typing import NamedTuple

from enrich.base import Enricher, EnricherContext
from enrich.enrichers.rule import fit
from enrich.models import Assertion, EvidenceCandidate, EvidenceKind, Operator


class Pattern(NamedTuple):
    key: str
    regex: re.Pattern[str]
    # What the construct IS. Neutral by design: no pattern says "suspicious".
    means: str
    # A pattern whose match this one would merely restate, if both hit the same field.
    subsumed_by: str = ""


def _p(key: str, expression: str, means: str, subsumed_by: str = "") -> Pattern:
    """Compile a declared pattern with its case-insensitivity INSIDE the expression.

    Not via the re.IGNORECASE flag: the flag lives on the compiled object and is lost
    when the pattern string is handed to an assertion, so the verifier would
    re-compile it case-sensitively and `-nop` would stop matching `-noP`. With `(?i)`
    in the string, the pattern the enricher ran and the pattern the verifier re-runs
    are the same characters.
    """
    return Pattern(key, re.compile("(?i)" + expression), means, subsumed_by)


PATTERNS: tuple[Pattern, ...] = (
    # --- documented PowerShell parameters (Microsoft, about_PowerShell_exe) ---
    _p("encoded_command",
       r"-e(?:c|nc|ncod|ncodedcommand)?\s+[A-Za-z0-9+/=]{20,}",
       "PowerShell's -EncodedCommand parameter, which takes a base64 string in place of "
       "readable script text"),
    _p("hidden_window",
       r"-w(?:indowstyle)?\s+(?:hidden|1)\b",
       "PowerShell's -WindowStyle parameter set to run with no visible window"),
    _p("no_profile",
       r"-nop(?:rofile)?\b",
       "PowerShell's -NoProfile parameter, which skips the user's startup profile"),
    _p("non_interactive",
       r"-noni(?:nteractive)?\b",
       "PowerShell's -NonInteractive parameter, which suppresses prompts"),
    _p("execution_policy_bypass",
       r"-ep\s+bypass\b|-executionpolicy\s+bypass\b",
       "PowerShell's -ExecutionPolicy parameter set to Bypass, which disables script-signing "
       "checks for that session"),

    # --- structural properties of the text ---
    _p("base64_run",
       r"(?=[A-Za-z0-9+/]{40,})(?=[A-Za-z0-9+/]*[a-z])(?=[A-Za-z0-9+/]*[A-Z])"
       r"[A-Za-z0-9+/]{40,}={0,2}",
       "a run of at least 40 mixed-case base64 characters, which is how encoded rather than "
       "readable content appears",
       subsumed_by="encoded_command"),
    _p("escape_in_identifier",
       r"[A-Za-z0-9]`[A-Za-z0-9]",
       "PowerShell's backtick escape used between ordinary characters, where it changes nothing "
       "about how the code runs but breaks simple text matching"),

    # --- remote content, by the name of the documented tool or method ---
    _p("url",
       r"https?://[^\s\"';)>|]+",
       "an http or https URL inside the command text"),
    _p("unc_path",
       r"\\\\[A-Za-z0-9._-]+\\[A-Za-z0-9._$-]+",
       "a UNC path, which names a share on another machine"),
    _p("invoke_expression",
       r"\b(?:iex|invoke-expression)\b",
       "PowerShell's Invoke-Expression, which runs a string as code"),
    _p("web_download",
       r"\b(?:downloadstring|downloadfile|downloaddata|invoke-webrequest|iwr|"
       r"net\.webclient|system\.net\.webclient)\b",
       "a .NET or PowerShell method for retrieving content over HTTP"),
    _p("certutil_transfer",
       r"\bcertutil\b[^|]*?(?:-urlcache|-decode|/urlcache|/decode)",
       "certutil invoked with a switch that downloads or decodes a file, rather than for "
       "certificate work"),
    _p("bitsadmin_transfer",
       r"\bbitsadmin\b[^|]*?(?:/transfer|-transfer)",
       "bitsadmin invoked to transfer a file"),
)

# Declared order. A pattern is reported against the first field in its group where
# it matches, so one construct does not produce near-identical items.
OWN_TEXT_FIELDS: tuple[str, ...] = (
    "CommandLine", "ScriptBlockText", "Payload", "Details", "ServiceFileName")
PARENT_TEXT_FIELDS: tuple[str, ...] = ("ParentCommandLine",)

# How each field is referred to in a statement. Declared rather than composed at the
# call site, so the same field always reads the same way.
FIELD_PHRASES: dict[str, str] = {
    "CommandLine": "The command line",
    "ParentCommandLine": "The parent process's command line",
    "ScriptBlockText": "The logged PowerShell script block",
    "Payload": "The logged PowerShell payload",
    "Details": "The value written to the registry",
    "ServiceFileName": "The command the service is configured to run",
}

def whitespace_tolerant(text: str) -> str:
    """A regular expression matching `text` with any run of whitespace where `text`
    has one.

    Needed because a statement shows a quoted span with whitespace normalised (a
    statement is one line by contract, and script text is full of newlines) while the
    assertion has to be checkable against the raw field. One command line in this
    corpus is `-enc  SQBG...` with two spaces: asserting the tidied quote as a
    substring would simply fail, and asserting the raw span would verify something
    other than what the statement displays.
    """
    return r"\s+".join(re.escape(token) for token in text.split())


URL = re.compile(r"(?i)https?://[^\s\"';)>|]+")
DOTTED_QUAD = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")


def classify_address(raw: str) -> tuple[str, str] | None:
    """(class, gloss) for an IP literal, or None if it is not one.

    Uses Python's own ipaddress module: no resolution, no reputation, nothing that
    would need the network or make the bundle non-reproducible.
    """
    try:
        address = ipaddress.ip_address(raw)
    except ValueError:
        return None
    if address.is_loopback:
        return "a loopback address", "it refers to the machine itself"
    if address.is_link_local:
        return "a link-local address", "it is self-assigned and not routed"
    if address.is_multicast:
        return "a multicast address", "it addresses a group rather than one host"
    if address.is_private:
        return ("a private address (RFC 1918 and related ranges)",
                "it is inside a local network rather than on the public internet")
    if address.is_reserved or address.is_unspecified:
        return "a reserved address", "it is not a normal routable host address"
    return ("a public address", "it is routable on the internet")


def url_host(url: str) -> str:
    """The host part of a URL, without scheme, port, credentials or path."""
    remainder = url.split("://", 1)[-1]
    authority = remainder.split("/", 1)[0].split("?", 1)[0]
    if "@" in authority:
        authority = authority.rsplit("@", 1)[-1]
    if authority.startswith("["):  # IPv6 literal
        return authority[1:authority.find("]")] if "]" in authority else authority
    return authority.rsplit(":", 1)[0] if authority.count(":") == 1 else authority


# --------------------------------------------------------------------------- #
# K6 command line
# --------------------------------------------------------------------------- #

class CommandLineEnricher(Enricher):
    """K6: declared constructs present in the command or script text."""

    name = "command_line"
    version = 1
    kinds = frozenset({EvidenceKind.COMMAND_LINE})

    GROUPS: tuple[tuple[str, tuple[str, ...], str], ...] = (
        ("own", OWN_TEXT_FIELDS, "the command text for this process"),
        ("parent", PARENT_TEXT_FIELDS, "the parent process's command line"),
    )

    def produce(self, ctx: EnricherContext) -> Iterator[EvidenceCandidate]:
        for _, fields, _ in self.GROUPS:
            hits: dict[str, tuple[str, str]] = {}
            for pattern in PATTERNS:
                match = self._first_match(ctx, fields, pattern)
                if match is not None:
                    hits[pattern.key] = match

            for pattern in PATTERNS:
                if pattern.key not in hits:
                    continue
                # Do not restate a match another pattern already accounts for: the
                # base64 run inside -EncodedCommand is that parameter's argument, and
                # two items for one construct let a model count it twice.
                covered_by = hits.get(pattern.subsumed_by)
                if covered_by and covered_by[0] == hits[pattern.key][0]:
                    continue

                field, span = hits[pattern.key]
                yield self.emit(
                    ctx, EvidenceKind.COMMAND_LINE,
                    *self._statement(field, pattern, span))

    def _statement(self, field: str, pattern: Pattern, span: str):
        """(statement, assertions) for one match."""
        phrase = FIELD_PHRASES.get(field, f"The {field} field")
        tidied = self._tidy(span)
        lead = f"{phrase} contains {pattern.means}: \""
        statement, quoted = fit(lead, tidied, '".')
        if quoted != tidied:
            # The span did not fit. Quoting a truncated 1,878-character base64 run
            # says nothing, so its length is stated and a readable prefix quoted.
            lead = (f"{phrase} contains {pattern.means}. The matching text is "
                    f"{len(tidied)} characters long and begins \"")
            statement, quoted = fit(lead, tidied, '".')
        return statement, [
            Assertion(subject=f"alert.event.{field}",
                      operator=Operator.MATCHES, value=pattern.regex.pattern),
            Assertion(subject=f"alert.event.{field}", operator=Operator.MATCHES,
                      value="(?i)" + whitespace_tolerant(quoted)),
        ]

    def _first_match(self, ctx: EnricherContext, fields: tuple[str, ...],
                     pattern: Pattern) -> tuple[str, str] | None:
        for field in fields:
            value = ctx.field(field)
            if not value:
                continue
            found = pattern.regex.search(value)
            if found:
                return field, found.group(0)
        return None

    @staticmethod
    def _tidy(span: str) -> str:
        """One line, no runs of whitespace. Statements are single-line by contract and
        script text is full of newlines."""
        return " ".join(span.split())


# --------------------------------------------------------------------------- #
# K8 network indicator
# --------------------------------------------------------------------------- #

class NetworkIndicatorEnricher(Enricher):
    """K8: addresses, ports and URLs the event records or the command text contains.

    Structural only. No resolution, no reputation, no ownership - those need the
    network, and a bundle that depended on the network would not be reproducible.
    """

    name = "network_indicator"
    version = 1
    kinds = frozenset({EvidenceKind.NETWORK_INDICATOR})

    def produce(self, ctx: EnricherContext) -> Iterator[EvidenceCandidate]:
        yield from self._recorded_connection(ctx)
        yield from self._logon_source(ctx)
        yield from self._urls_and_addresses(ctx)

    def _recorded_connection(self, ctx) -> Iterator[EvidenceCandidate]:
        destination = ctx.field("DestinationIp")
        port = ctx.field("DestinationPort")
        if destination and port:
            yield self.emit(
                ctx, EvidenceKind.NETWORK_INDICATOR,
                f"The event records a connection whose remote endpoint is {destination} "
                f"port {port}.",
                [Assertion(subject="alert.event.DestinationIp",
                           operator=Operator.EQUALS, value=destination),
                 Assertion(subject="alert.event.DestinationPort",
                           operator=Operator.EQUALS, value=port)])

        protocol = ctx.field("Protocol")
        initiated = ctx.field("Initiated")
        if protocol and initiated:
            direction = ("this host opened the connection" if str(initiated).lower() == "true"
                         else "the connection was opened towards this host")
            yield self.emit(
                ctx, EvidenceKind.NETWORK_INDICATOR,
                f"The connection used {protocol} and {direction}.",
                [Assertion(subject="alert.event.Protocol",
                           operator=Operator.EQUALS, value=protocol),
                 Assertion(subject="alert.event.Initiated",
                           operator=Operator.EQUALS, value=initiated)])

    def _logon_source(self, ctx) -> Iterator[EvidenceCandidate]:
        address = ctx.field("IpAddress")
        if address:
            yield self.emit(
                ctx, EvidenceKind.NETWORK_INDICATOR,
                f"The audited logon records {address} as the address it came from.",
                [Assertion(subject="alert.event.IpAddress",
                           operator=Operator.EQUALS, value=address)])

    def _urls_and_addresses(self, ctx) -> Iterator[EvidenceCandidate]:
        """URLs and addresses found in the command text, plus one classification per
        distinct address. Order of discovery is the declared field order, so the
        output does not depend on dictionary iteration."""
        seen_urls: list[tuple[str, str]] = []   # (field, url)
        seen_hosts: dict[str, str] = {}         # host -> field it was found in

        for field in OWN_TEXT_FIELDS + PARENT_TEXT_FIELDS:
            value = ctx.field(field)
            if not value:
                continue
            for found in URL.finditer(value):
                url = found.group(0)
                if url not in {existing for _, existing in seen_urls}:
                    seen_urls.append((field, url))
                seen_hosts.setdefault(url_host(url), field)
            for found in DOTTED_QUAD.finditer(value):
                seen_hosts.setdefault(found.group(0), field)

        for field, url in seen_urls:
            statement, quoted = fit("The command text contains the URL ", self._one_line(url), ".")
            yield self.emit(
                ctx, EvidenceKind.NETWORK_INDICATOR, statement,
                [Assertion(subject=f"alert.event.{field}", operator=Operator.MATCHES,
                           value="(?i)" + whitespace_tolerant(quoted))])

        for host, field in seen_hosts.items():
            classified = classify_address(host)
            if classified:
                name, gloss = classified
                yield self.emit(
                    ctx, EvidenceKind.NETWORK_INDICATOR,
                    f"The address {host} in the command text is {name}: {gloss}.",
                    [Assertion(subject=f"alert.event.{field}",
                               operator=Operator.CONTAINS, value=host)])
            else:
                yield self.emit(
                    ctx, EvidenceKind.NETWORK_INDICATOR,
                    f'The host "{host}" in the command text is a name rather than an address, '
                    "and this project resolves no names, so nothing further about it is known "
                    "here.",
                    [Assertion(subject=f"alert.event.{field}",
                               operator=Operator.CONTAINS_CI, value=host)])

    @staticmethod
    def _one_line(value: str) -> str:
        return " ".join(value.split())
