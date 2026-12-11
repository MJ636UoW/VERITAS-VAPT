"""Pydantic models for state reconciliation, dependency mapping, and reassessment tasks."""

from __future__ import annotations

from datetime import datetime
from enum import StrEnum
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from veritas_vapt.models import deterministic_id, new_id, utc_now


def _strip_non_blank(value: str, field_name: str) -> str:
    stripped = value.strip()
    if not stripped:
        raise ValueError(f"{field_name} must not be empty or whitespace-only.")
    return stripped


def _ensure_utc(value: datetime, field_name: str) -> datetime:
    if value.tzinfo is None or value.utcoffset() is None:
        raise ValueError(f"{field_name} must be a timezone-aware UTC datetime.")
    return value


class PropertyDiffType(StrEnum):
    """Kind of property delta between two AssetStateVersion snapshots."""

    ADDED = "ADDED"
    MODIFIED = "MODIFIED"
    REMOVED = "REMOVED"


class StateChangeKind(StrEnum):
    """Classification of a target state transition."""

    NO_CHANGE = "NO_CHANGE"
    CONFIGURATION_CHANGE = "CONFIGURATION_CHANGE"
    SERVICE_VERSION_CHANGE = "SERVICE_VERSION_CHANGE"
    ASSET_IDENTITY_CHANGE = "ASSET_IDENTITY_CHANGE"
    MIXED_CHANGE = "MIXED_CHANGE"


class DependencyMatchMode(StrEnum):
    """Explicit matching strategy for evidence-to-target-property dependencies."""

    EXACT = "EXACT"
    PREFIX = "PREFIX"
    ASSET_IDENTITY = "ASSET_IDENTITY"


class ReassessmentStatus(StrEnum):
    """Lifecycle status of a claim reassessment task."""

    PENDING = "PENDING"
    IN_PROGRESS = "IN_PROGRESS"
    COMPLETED = "COMPLETED"
    CANCELLED = "CANCELLED"


class PropertyDependency(BaseModel):
    """Declares which target state property (or prefix) an observation depends on."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    property_pattern: str = Field(min_length=1)
    match_mode: DependencyMatchMode = DependencyMatchMode.EXACT

    @field_validator("property_pattern")
    @classmethod
    def _strip_pattern(cls, value: str) -> str:
        return _strip_non_blank(value, "property_pattern")


class PropertyDiff(BaseModel):
    """Deterministic difference for one target property key across state versions."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    property_key: str = Field(min_length=1)
    old_value: str | None = None
    new_value: str | None = None
    diff_type: PropertyDiffType

    @field_validator("property_key")
    @classmethod
    def _strip_key(cls, value: str) -> str:
        return _strip_non_blank(value, "property_key")


class EvidenceClaimDependency(BaseModel):
    """Explicit dependency mapping between a Claim and an EvidenceItem."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    claim_id: str = Field(min_length=1)
    evidence_id: str = Field(min_length=1)
    dependency_role: Literal["SUPPORTING", "CONTRADICTORY", "REQUIRED_OBSERVATION"]
    property_patterns: tuple[str, ...] = ()
    created_at: datetime = Field(default_factory=utc_now)

    @field_validator("claim_id", "evidence_id")
    @classmethod
    def _strip_ids(cls, value: str, info: Any) -> str:
        return _strip_non_blank(value, str(info.field_name))

    @field_validator("created_at")
    @classmethod
    def _validate_utc(cls, value: datetime) -> datetime:
        return _ensure_utc(value, "created_at")


class StateChangeEvent(BaseModel):
    """Immutable audit record describing a target state change and its reconciliation impact."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    change_event_id: str = Field(default_factory=lambda: new_id("chg"), min_length=1)
    asset_id: str = Field(min_length=1)
    previous_state_version_id: str = Field(min_length=1)
    new_state_version_id: str = Field(min_length=1)
    change_kind: StateChangeKind
    reason: str = Field(min_length=1)
    property_diffs: tuple[PropertyDiff, ...] = ()
    affected_evidence_ids: tuple[str, ...] = ()
    invalidated_claim_ids: tuple[str, ...] = ()
    reassessment_task_ids: tuple[str, ...] = ()
    occurred_at: datetime = Field(default_factory=utc_now)

    @field_validator(
        "change_event_id",
        "asset_id",
        "previous_state_version_id",
        "new_state_version_id",
        "reason",
    )
    @classmethod
    def _strip_required(cls, value: str, info: Any) -> str:
        return _strip_non_blank(value, str(info.field_name))

    @field_validator("occurred_at")
    @classmethod
    def _validate_utc(cls, value: datetime) -> datetime:
        return _ensure_utc(value, "occurred_at")


class ReassessmentTask(BaseModel):
    """Deterministic task generated to re-probe and re-verify an invalidated Claim."""

    model_config = ConfigDict(extra="forbid")

    task_id: str = ""
    claim_id: str = Field(min_length=1)
    asset_id: str = Field(min_length=1)
    target_state_version_id: str = Field(min_length=1)
    state_change_event_id: str = Field(min_length=1)
    reason: str = Field(min_length=1)
    affected_property_keys: tuple[str, ...] = ()
    required_evidence_categories: tuple[str, ...] = Field(min_length=1)
    status: ReassessmentStatus = ReassessmentStatus.PENDING
    resulting_verification_id: str | None = None
    created_at: datetime = Field(default_factory=utc_now)
    completed_at: datetime | None = None

    @field_validator(
        "claim_id",
        "asset_id",
        "target_state_version_id",
        "state_change_event_id",
        "reason",
    )
    @classmethod
    def _strip_required(cls, value: str, info: Any) -> str:
        return _strip_non_blank(value, str(info.field_name))

    @field_validator("created_at")
    @classmethod
    def _validate_created_utc(cls, value: datetime) -> datetime:
        return _ensure_utc(value, "created_at")

    @field_validator("completed_at")
    @classmethod
    def _validate_completed_utc(cls, value: datetime | None) -> datetime | None:
        if value is None:
            return None
        return _ensure_utc(value, "completed_at")

    @model_validator(mode="after")
    def _populate_deterministic_task_id(self) -> ReassessmentTask:
        if not self.task_id:
            self.task_id = deterministic_id(
                "rtask",
                {
                    "claim_id": self.claim_id,
                    "target_state_version_id": self.target_state_version_id,
                    "state_change_event_id": self.state_change_event_id,
                },
            )
        else:
            _strip_non_blank(self.task_id, "task_id")
        return self
