"""Data models for the alert corpus.

Two separate records, on purpose:
  Alert - what a SOC analyst (and later the LLM) is allowed to see.
  Label - the ground-truth answer key. Never shown to the model.

Keeping them apart makes it structurally impossible to leak the answer into a prompt.
"""

from __future__ import annotations

import hashlib
import json
import re
from datetime import datetime
from enum import StrEnum
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

ALERT_ID_PATTERN = r"^A-[0-9a-f]{12}$"
PAIR_ID_PATTERN = r"^P-[0-9]{3}$"
TECHNIQUE_PATTERN = r"^T[0-9]{4}(\.[0-9]{3})?$"


class Origin(StrEnum):
    REAL = "real"            # produced by a Sigma rule firing on a public dataset
    LOOKALIKE = "lookalike"  # hand-built twin that differs from a real alert in its deciding facts


class Severity(StrEnum):
    INFORMATIONAL = "informational"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class GroundTruth(StrEnum):
    MALICIOUS = "malicious"
    BENIGN = "benign"


class LabelSource(StrEnum):
    DATASET_METADATA = "dataset_metadata"      # the dataset documents this activity as the attack
    MANUAL_REVIEW = "manual_review"            # decided by a person, following docs/labelling-protocol.md
    LOOKALIKE_TEMPLATE = "lookalike_template"  # label fixed by the template that built the alert


class Split(StrEnum):
    UNASSIGNED = "unassigned"
    DEV = "dev"
    TEST = "test"
    # Spent on Module 3 prompt development and scored nowhere. An explicit third value,
    # not "unassigned": an alert with no split is an unfinished corpus, while a quarantined
    # alert is a deliberate exclusion recorded in data/alerts/quarantine.json.
    QUARANTINE = "quarantine"


class _Strict(BaseModel):
    # extra="forbid": a misspelt field name is an error, not silently ignored.
    # frozen=True: records cannot be changed after creation.
    model_config = ConfigDict(extra="forbid", frozen=True, str_strip_whitespace=True)


class RuleRef(_Strict):
    rule_id: str = Field(min_length=1)
    title: str = Field(min_length=1)
    level: Severity
    tags: tuple[str, ...] = ()


class Provenance(_Strict):
    dataset: str | None = None
    source_file: str | None = None
    record_index: int | None = Field(default=None, ge=0)
    template_id: str | None = None
    derived_from: str | None = Field(default=None, pattern=ALERT_ID_PATTERN)


class Alert(_Strict):
    alert_id: str = Field(pattern=ALERT_ID_PATTERN)
    origin: Origin
    rule: RuleRef
    timestamp: datetime
    host: str = Field(min_length=1)
    user: str | None = None
    event: dict[str, Any]
    provenance: Provenance

    @field_validator("timestamp")
    @classmethod
    def _timezone_required(cls, value: datetime) -> datetime:
        if value.tzinfo is None or value.utcoffset() is None:
            raise ValueError("timestamp must include a timezone (e.g. 2026-01-01T10:00:00Z)")
        return value

    @field_validator("event")
    @classmethod
    def _event_not_empty(cls, value: dict[str, Any]) -> dict[str, Any]:
        if not value:
            raise ValueError("event must contain at least one field")
        return value

    @model_validator(mode="after")
    def _provenance_matches_origin(self) -> Alert:
        p = self.provenance
        if self.origin is Origin.REAL:
            if not (p.dataset and p.source_file):
                raise ValueError("a real alert needs provenance.dataset and provenance.source_file")
            if p.template_id or p.derived_from:
                raise ValueError("a real alert must not carry template_id or derived_from")
        else:
            if not (p.template_id and p.derived_from):
                raise ValueError("a lookalike alert needs provenance.template_id and provenance.derived_from")
            if p.derived_from == self.alert_id:
                raise ValueError("a lookalike cannot be derived from itself")
        if self.alert_id != compute_alert_id(self.rule.rule_id, self.timestamp, self.host, self.event):
            raise ValueError("alert_id does not match the alert's content - use compute_alert_id()")
        return self


class Label(_Strict):
    alert_id: str = Field(pattern=ALERT_ID_PATTERN)
    label: GroundTruth
    label_source: LabelSource
    rationale: str = Field(min_length=20)
    attack_techniques: tuple[str, ...] = ()
    pair_id: str | None = Field(default=None, pattern=PAIR_ID_PATTERN)
    split: Split = Split.UNASSIGNED
    labelled_by: str = Field(min_length=1)
    labelled_at: datetime

    @field_validator("attack_techniques")
    @classmethod
    def _technique_format(cls, value: tuple[str, ...]) -> tuple[str, ...]:
        for technique in value:
            if not re.fullmatch(TECHNIQUE_PATTERN, technique):
                raise ValueError(f"not an ATT&CK technique id: {technique!r} (expected e.g. T1059.001)")
        return value


def compute_alert_id(rule_id: str, timestamp: datetime, host: str, event: dict[str, Any]) -> str:
    """Content-derived id: the same alert content always gives the same id.

    Key order inside `event` does not matter (sort_keys=True), so re-running the
    pipeline can never silently create a duplicate under a new id.
    """
    canonical = json.dumps(
        {"rule_id": rule_id, "timestamp": timestamp.isoformat(), "host": host, "event": event},
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
        default=str,
    )
    return "A-" + hashlib.sha256(canonical.encode("utf-8")).hexdigest()[:12]