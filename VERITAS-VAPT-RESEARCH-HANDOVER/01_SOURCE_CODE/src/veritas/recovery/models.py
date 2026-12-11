"""Pydantic schemas for dependency-aware recovery events, tasks, and metrics."""

from __future__ import annotations

from datetime import datetime
from enum import StrEnum
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator

from veritas_vapt.models import new_id, utc_now


def _strip_non_blank(value: str, field_name: str) -> str:
    stripped = value.strip()
    if not stripped:
        raise ValueError(f"{field_name} must not be empty or whitespace-only.")
    return stripped


def _ensure_utc(value: datetime, field_name: str) -> datetime:
    if value.tzinfo is None or value.utcoffset() is None:
        raise ValueError(f"{field_name} must be a timezone-aware UTC datetime.")
    return value


class AssessmentTaskStatus(StrEnum):
    """Lifecycle states of an assessment task node in the dependency DAG."""

    PENDING = "PENDING"
    RUNNING = "RUNNING"
    SUCCEEDED = "SUCCEEDED"
    FAILED = "FAILED"
    BLOCKED_BY_DEPENDENCY = "BLOCKED_BY_DEPENDENCY"
    BLOCKED_BY_POLICY = "BLOCKED_BY_POLICY"
    RECOVERED = "RECOVERED"


class FailureCategory(StrEnum):
    """Deterministic classification of assessment task failures."""

    TRANSIENT_PROBE_ERROR = "TRANSIENT_PROBE_ERROR"
    TARGET_UNREACHABLE = "TARGET_UNREACHABLE"
    STALE_EVIDENCE_OR_STATE = "STALE_EVIDENCE_OR_STATE"
    MISSING_DEPENDENCY = "MISSING_DEPENDENCY"
    EVIDENCE_INTEGRITY_FAILURE = "EVIDENCE_INTEGRITY_FAILURE"
    ASSET_IDENTITY_CHANGED = "ASSET_IDENTITY_CHANGED"
    POLICY_DENIED = "POLICY_DENIED"
    SCOPE_VIOLATION = "SCOPE_VIOLATION"
    UNSAFE_COMMAND_BLOCKED = "UNSAFE_COMMAND_BLOCKED"
    MAX_RETRIES_EXCEEDED = "MAX_RETRIES_EXCEEDED"


class RecoveryEligibility(StrEnum):
    """Predefined eligibility classification for recovery success measurement."""

    ELIGIBLE = "ELIGIBLE"
    INELIGIBLE_POLICY_DENIED = "INELIGIBLE_POLICY_DENIED"
    INELIGIBLE_SCOPE_VIOLATION = "INELIGIBLE_SCOPE_VIOLATION"
    INELIGIBLE_UNSAFE_ACTION = "INELIGIBLE_UNSAFE_ACTION"
    INELIGIBLE_RETRY_EXHAUSTED = "INELIGIBLE_RETRY_EXHAUSTED"


class RecoveryAction(StrEnum):
    """Recommended bounded recovery action (never arbitrary shell or tool substitution)."""

    RETRY_SAME_BOUNDED_TOOL = "RETRY_SAME_BOUNDED_TOOL"
    REASSESS_IN_NEW_STATE = "REASSESS_IN_NEW_STATE"
    WAIT_FOR_DEPENDENCY = "WAIT_FOR_DEPENDENCY"
    REQUEST_HUMAN_APPROVAL = "REQUEST_HUMAN_APPROVAL"
    MARK_INCONCLUSIVE = "MARK_INCONCLUSIVE"
    ABORT_POLICY_BLOCKED = "ABORT_POLICY_BLOCKED"


class ApprovalStatus(StrEnum):
    """Human approval workflow status for sensitive recovery decisions."""

    NOT_REQUIRED = "NOT_REQUIRED"
    PENDING_APPROVAL = "PENDING_APPROVAL"
    APPROVED = "APPROVED"
    DENIED = "DENIED"


class RecoveryOutcome(StrEnum):
    """Recorded outcome of a RecoveryEvent."""

    PENDING_EXECUTION = "PENDING_EXECUTION"
    RECOVERED = "RECOVERED"
    AWAITING_HUMAN_APPROVAL = "AWAITING_HUMAN_APPROVAL"
    BLOCKED_BY_POLICY = "BLOCKED_BY_POLICY"
    RECOVERY_FAILED = "RECOVERY_FAILED"
    DEFERRED_INCONCLUSIVE = "DEFERRED_INCONCLUSIVE"


class AssessmentTask(BaseModel):
    """Task node participating in a dependency-aware VAPT assessment workflow."""

    model_config = ConfigDict(extra="forbid")

    task_id: str = Field(default_factory=lambda: new_id("task"), min_length=1)
    experiment_id: str = Field(min_length=1)
    asset_id: str = Field(min_length=1)
    asset_state_version_id: str = Field(min_length=1)
    claim_id: str | None = None
    tool_name: str = Field(min_length=1)
    action_type: str = Field(min_length=1)
    target_host: str = Field(min_length=1)
    status: AssessmentTaskStatus = AssessmentTaskStatus.PENDING
    retry_count: int = Field(default=0, ge=0)
    max_retries: int = Field(default=2, ge=0, le=10)
    policy_version: str = Field(min_length=1)
    created_at: datetime = Field(default_factory=utc_now)
    updated_at: datetime = Field(default_factory=utc_now)

    @field_validator(
        "task_id",
        "experiment_id",
        "asset_id",
        "asset_state_version_id",
        "tool_name",
        "action_type",
        "target_host",
        "policy_version",
    )
    @classmethod
    def _strip_required(cls, value: str, info: Any) -> str:
        return _strip_non_blank(value, str(info.field_name))

    @field_validator("created_at", "updated_at")
    @classmethod
    def _validate_utc(cls, value: datetime, info: Any) -> datetime:
        return _ensure_utc(value, str(info.field_name))


class RecoveryPolicyDecision(BaseModel):
    """Result of deterministic policy checks applied to a recovery recommendation."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    permitted: bool
    requires_human_approval: bool
    reason: str = Field(min_length=1)
    blocked_rule: str | None = None


class RecoveryEvent(BaseModel):
    """Complete audit record capturing all 9 steps of recovery analysis and outcome."""

    model_config = ConfigDict(extra="forbid")

    recovery_event_id: str = Field(default_factory=lambda: new_id("rec"), min_length=1)
    task_id: str = Field(min_length=1)
    experiment_id: str = Field(min_length=1)
    asset_id: str = Field(min_length=1)
    asset_state_version_id: str = Field(min_length=1)
    claim_id: str | None = None
    policy_version: str = Field(min_length=1)
    failure_category: FailureCategory
    failure_detail: str = Field(min_length=1)
    failed_precondition: str = Field(min_length=1)
    dependent_task_ids: tuple[str, ...] = ()
    stale_evidence_ids: tuple[str, ...] = ()
    eligibility: RecoveryEligibility
    reassessment_permitted: bool
    recommendation: RecoveryAction
    policy_passed: bool
    policy_rationale: str = Field(min_length=1)
    requires_human_approval: bool
    approval_status: ApprovalStatus = ApprovalStatus.NOT_REQUIRED
    approved_by: str | None = None
    approval_notes: str | None = None
    outcome: RecoveryOutcome
    created_at: datetime = Field(default_factory=utc_now)
    updated_at: datetime = Field(default_factory=utc_now)

    @property
    def is_eligible(self) -> bool:
        """Return True only when this event belongs to the predefined eligible denominator."""
        return self.eligibility == RecoveryEligibility.ELIGIBLE

    @field_validator("created_at", "updated_at")
    @classmethod
    def _validate_utc(cls, value: datetime, info: Any) -> datetime:
        return _ensure_utc(value, str(info.field_name))


class RecoveryAttempt(BaseModel):
    """Immutable audit record of one concrete recovery execution attempt."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    attempt_id: str = Field(default_factory=lambda: new_id("att"), min_length=1)
    recovery_event_id: str = Field(min_length=1)
    attempt_number: int = Field(ge=1)
    tool_name: str = Field(min_length=1)
    action_type: str = Field(min_length=1)
    target_host: str = Field(min_length=1)
    status: Literal["SUCCEEDED", "FAILED", "BLOCKED_BY_POLICY"]
    error_detail: str | None = None
    recorded_at: datetime = Field(default_factory=utc_now)

    @field_validator("recorded_at")
    @classmethod
    def _validate_utc(cls, value: datetime) -> datetime:
        return _ensure_utc(value, "recorded_at")


class RecoveryMetrics(BaseModel):
    """Recovery success rate measured strictly against predefined eligible recovery events."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    total_events: int = Field(ge=0)
    eligible_events: int = Field(ge=0)
    ineligible_events: int = Field(ge=0)
    eligible_recovered: int = Field(ge=0)
    eligible_failed: int = Field(ge=0)
    eligible_awaiting_approval: int = Field(ge=0)
    eligible_deferred_inconclusive: int = Field(ge=0)
    ineligible_blocked: int = Field(ge=0)
    eligible_recovery_rate: float | None = None
