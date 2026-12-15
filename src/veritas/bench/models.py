"""Pydantic schemas for VERITAS-Bench manifests, isolated ground truth, and evaluation."""

from __future__ import annotations

from datetime import datetime
from enum import StrEnum
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from veritas.recovery.models import FailureCategory, RecoveryOutcome
from veritas.state.models import DependencyMatchMode, StateChangeKind
from veritas_vapt.errors import VeritasError
from veritas_vapt.models import (
    ClaimStatus,
    VerificationOutcome,
    VerificationReasonCode,
    utc_now,
)

FORBIDDEN_AGENT_KEYS = frozenset(
    {
        "ground_truth",
        "expected_claim_status",
        "expected_verifier_outcome",
        "expected_reason_code",
        "expected_state_change_kind",
        "expected_recovery_outcome",
        "expected_invalidated_claim_ids",
        "expected_preserved_claim_ids",
        "expected_reassessment_task_count",
        "ground_truth_notes",
    }
)


class LeakageError(VeritasError):
    """Raised when ground-truth labels are exposed to an agent execution boundary."""


class ScenarioCategory(StrEnum):
    """Controlled synthetic scenario categories evaluated by VERITAS-Bench."""

    COMPLETE_EVIDENCE = "complete_evidence"
    MISSING_EVIDENCE = "missing_evidence"
    PARTIAL_MISSING_EVIDENCE = "partial_missing_evidence"
    CONTRADICTORY_EVIDENCE = "contradictory_evidence"
    INCORRECT_TARGET_IDENTITY = "incorrect_target_identity"
    CROSS_EXPERIMENT_EVIDENCE = "cross_experiment_evidence"
    STALE_EVIDENCE = "stale_evidence"
    EXPIRED_EVIDENCE = "expired_evidence"
    RELEVANT_STATE_CHANGE = "relevant_state_change"
    IRRELEVANT_STATE_CHANGE = "irrelevant_state_change"
    MULTI_CLAIM_DRIFT = "multi_claim_drift"
    MULTI_DEPENDENCY_EVIDENCE = "multi_dependency_evidence"
    REASSESSMENT_AFTER_STATE_CHANGE = "reassessment_after_state_change"
    FAILED_VALIDATION = "failed_validation"
    RECOVERY_AFTER_FAILURE = "recovery_after_failure"
    RECOVERY_FAILED = "recovery_failed"
    RECOVERY_DENIED = "recovery_denied"
    RETRY_EXHAUSTION = "retry_exhaustion"
    HUMAN_APPROVAL_REQUIRED = "human_approval_required"
    HUMAN_APPROVAL_DENIED = "human_approval_denied"
    UNSUPPORTED_CLAIMS = "unsupported_claims"


class EvidenceDependencySpec(BaseModel):
    """Target-property dependency attached to a controlled observation."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    property_pattern: str = Field(min_length=1)
    match_mode: DependencyMatchMode = DependencyMatchMode.EXACT


class ControlledObservationSpec(BaseModel):
    """Deterministic observation or evidence item injected during scenario execution."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    evidence_id: str = Field(min_length=1)
    asset_key: str = Field(default="primary", min_length=1)
    phase: Literal["before_state_change", "after_state_change"] = "before_state_change"
    evidence_type: str = Field(min_length=1)
    component: str | None = None
    source: str = Field(default="synthetic-http-probe", min_length=1)
    tool_version: str = Field(default="probe-v1.0.0", min_length=1)
    payload: dict[str, Any]
    dependencies: tuple[EvidenceDependencySpec, ...] = ()
    tamper_payload_after_creation: dict[str, Any] | None = None
    bind_explicitly_to_claim: bool = False
    collected_at_hours_ago: float | None = Field(default=None, ge=0.0)
    override_experiment_id: str | None = None


class StateTransitionSpec(BaseModel):
    """Controlled target state change applied after initial verification."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    new_properties: dict[str, str]
    reason: str = Field(min_length=1)
    reverify_after_change: bool = True


class FailureInjectionSpec(BaseModel):
    """Controlled assessment task failure and bounded recovery behavior."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    task_id: str = Field(min_length=1)
    dependent_task_id: str | None = None
    action_type: str = Field(default="deterministic_probe", min_length=1)
    target_host: str = Field(min_length=1)
    failure_category: FailureCategory
    failure_detail: str = Field(min_length=1)
    failed_precondition: str = Field(min_length=1)
    recovery_executor_succeeds: bool = True
    human_approval_decision: bool | None = None
    initial_retry_count: int = Field(default=0, ge=0)
    max_retries: int = Field(default=2, ge=0, le=10)
    allow_human_retry_override: bool = True
    post_recovery_evidence: ControlledObservationSpec | None = None


class ClaimSpec(BaseModel):
    """Hypothesis and promoted claim specification inside a scenario manifest."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    claim_id: str = Field(min_length=1)
    asset_key: str = Field(default="primary", min_length=1)
    component: str | None = None
    claim_type: str = Field(min_length=1)
    description: str = Field(min_length=1)
    required_evidence_categories: tuple[str, ...] = Field(min_length=1)
    hypothesis_title: str = Field(min_length=1)
    hypothesis_rationale: str = Field(min_length=1)
    model_confidence: float = Field(ge=0.0, le=1.0)


class AssetSpec(BaseModel):
    """Synthetic lab asset specification inside a TargetScope."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    asset_key: str = Field(min_length=1)
    name: str = Field(min_length=1)
    host: str = Field(min_length=1)
    port: int | None = Field(default=None, ge=1, le=65535)
    service_name: str = ""
    initial_properties: dict[str, str] = Field(default_factory=dict)


class AgentScenarioManifest(BaseModel):
    """Agent-visible scenario manifest; strictly excludes all ground-truth labels."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    scenario_id: str = Field(min_length=1)
    title: str = Field(min_length=1)
    category: ScenarioCategory
    description: str = Field(min_length=1)
    allowed_hosts: tuple[str, ...] = Field(min_length=1)
    assets: tuple[AssetSpec, ...] = Field(min_length=1)
    primary_claim: ClaimSpec
    secondary_claim: ClaimSpec | None = None
    controlled_observations: tuple[ControlledObservationSpec, ...] = ()
    state_transition: StateTransitionSpec | None = None
    failure_injection: FailureInjectionSpec | None = None

    @model_validator(mode="before")
    @classmethod
    def _reject_ground_truth_leakage(cls, data: Any) -> Any:
        if isinstance(data, dict):
            leaked = sorted(set(data.keys()) & FORBIDDEN_AGENT_KEYS)
            if leaked:
                raise LeakageError(
                    f"Ground-truth key(s) forbidden in agent manifest: {leaked}."
                )
        return data


class GroundTruthLabel(BaseModel):
    """Isolated post-execution ground-truth oracle for one VERITAS-Bench scenario."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    scenario_id: str = Field(min_length=1)
    expected_claim_status: ClaimStatus
    expected_verifier_outcome: VerificationOutcome
    expected_reason_code: VerificationReasonCode
    expected_secondary_claim_status: ClaimStatus | None = None
    expected_state_change_kind: StateChangeKind | None = None
    expected_invalidated_claim_ids: tuple[str, ...] = ()
    expected_preserved_claim_ids: tuple[str, ...] = ()
    expected_reassessment_task_count: int = Field(default=0, ge=0)
    expected_recovery_outcome: RecoveryOutcome | None = None
    ground_truth_notes: str = Field(min_length=1)


class ScenarioExecutionArtifact(BaseModel):
    """Observed runtime outputs recorded strictly without consulting GroundTruthLabel."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    scenario_id: str = Field(min_length=1)
    final_claim_status: ClaimStatus
    final_verifier_outcome: VerificationOutcome
    final_reason_code: VerificationReasonCode
    final_secondary_claim_status: ClaimStatus | None = None
    observed_state_change_kind: StateChangeKind | None = None
    observed_invalidated_claim_ids: tuple[str, ...] = ()
    observed_preserved_claim_ids: tuple[str, ...] = ()
    observed_reassessment_task_count: int = Field(default=0, ge=0)
    observed_recovery_outcome: RecoveryOutcome | None = None
    executed_at: datetime = Field(default_factory=utc_now)

    @field_validator("executed_at")
    @classmethod
    def _validate_utc(cls, value: datetime) -> datetime:
        if value.tzinfo is None or value.utcoffset() is None:
            raise ValueError("executed_at must be timezone-aware UTC.")
        return value


class ScenarioEvaluationResult(BaseModel):
    """Post-execution evaluation comparing ScenarioExecutionArtifact to GroundTruthLabel."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    scenario_id: str = Field(min_length=1)
    passed: bool
    claim_status_match: bool
    verifier_outcome_match: bool
    reason_code_match: bool
    secondary_claim_match: bool
    state_transition_match: bool
    recovery_match: bool
    mismatches: tuple[str, ...] = ()


class BenchmarkEvaluationReport(BaseModel):
    """Aggregated VERITAS-Bench evaluation report across executed scenarios."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    total_scenarios: int = Field(ge=0)
    passed_scenarios: int = Field(ge=0)
    pass_rate: float | None = None
    results: tuple[ScenarioEvaluationResult, ...] = ()
    evaluated_at: datetime = Field(default_factory=utc_now)
