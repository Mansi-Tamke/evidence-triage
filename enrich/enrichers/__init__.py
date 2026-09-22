"""The enricher registry.

One module per family of evidence, added by steps 2.8 to 2.10:

    rule.py       K1 rule_intent, K2 rule_reliability, K3 technique      (step 2.8)
    event.py      K4 process_identity, K5 process_lineage, K7 file_path  (step 2.9a)
    command.py    K6 command_line, K8 network_indicator                 (step 2.9b)
    context.py    K9 account_context, K10 host_context, K11 prevalence  (step 2.10a)
    absence.py    K12 absence                                           (step 2.10b)

`all_enrichers()` returns them in a fixed order. The order does not decide the
evidence numbering - canon.assign_ids sorts on content, so that adding an
enricher cannot renumber unrelated evidence - but it is fixed so that reports and
error messages read the same way on every run.
"""

from __future__ import annotations

from enrich.base import Enricher
from enrich.enrichers.absence import AbsenceEnricher
from enrich.enrichers.command import CommandLineEnricher, NetworkIndicatorEnricher
from enrich.enrichers.context import (
    AccountContextEnricher,
    HostContextEnricher,
    PrevalenceEnricher,
)
from enrich.enrichers.event import (
    FilePathEnricher,
    ProcessIdentityEnricher,
    ProcessLineageEnricher,
)
from enrich.enrichers.rule import (
    RuleIntentEnricher,
    RuleReliabilityEnricher,
    TechniqueEnricher,
)

# Kept as an explicit tuple rather than discovered by scanning the package: a
# registry that depends on directory listing order is a reproducibility bug
# waiting to happen. Steps 2.9 and 2.10 append to it.
_REGISTRY: tuple[Enricher, ...] = (
    RuleIntentEnricher(),
    RuleReliabilityEnricher(),
    TechniqueEnricher(),
    ProcessIdentityEnricher(),
    ProcessLineageEnricher(),
    FilePathEnricher(),
    CommandLineEnricher(),
    NetworkIndicatorEnricher(),
    AccountContextEnricher(),
    HostContextEnricher(),
    PrevalenceEnricher(),
    AbsenceEnricher(),
)


def all_enrichers() -> tuple[Enricher, ...]:
    return _REGISTRY


def names() -> tuple[str, ...]:
    return tuple(enricher.name for enricher in _REGISTRY)
