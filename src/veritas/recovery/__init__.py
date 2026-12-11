"""VERITAS-VAPT dependency-aware recovery engine package."""

from veritas.recovery.engine import RecoveryEngine
from veritas.recovery.models import (
    ApprovalStatus,
    AssessmentTask,
    AssessmentTaskStatus,
    FailureCategory,
    RecoveryAction,
    RecoveryAttempt,
    RecoveryEligibility,
    RecoveryEvent,
    RecoveryMetrics,
    RecoveryOutcome,
    RecoveryPolicyDecision,
)
from veritas.recovery.rules import (
    ALLOWED_BOUNDED_ACTIONS,
    classify_eligibility,
    compute_recovery_metrics,
    evaluate_recovery_policy,
    find_transitive_dependent_tasks,
)

__all__ = [
    "ALLOWED_BOUNDED_ACTIONS",
    "ApprovalStatus",
    "AssessmentTask",
    "AssessmentTaskStatus",
    "FailureCategory",
    "RecoveryAction",
    "RecoveryAttempt",
    "RecoveryEligibility",
    "RecoveryEngine",
    "RecoveryEvent",
    "RecoveryMetrics",
    "RecoveryOutcome",
    "RecoveryPolicyDecision",
    "classify_eligibility",
    "compute_recovery_metrics",
    "evaluate_recovery_policy",
    "find_transitive_dependent_tasks",
]
