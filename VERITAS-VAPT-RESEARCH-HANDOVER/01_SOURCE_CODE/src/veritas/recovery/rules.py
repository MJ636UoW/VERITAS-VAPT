"""Deterministic dependency traversal, eligibility, and policy rules for recovery."""

from __future__ import annotations

from collections import deque
from collections.abc import Mapping, Sequence

from veritas.recovery.models import (
    AssessmentTask,
    FailureCategory,
    RecoveryAction,
    RecoveryEligibility,
    RecoveryEvent,
    RecoveryMetrics,
    RecoveryOutcome,
    RecoveryPolicyDecision,
)
from veritas_vapt.models import PolicyVersionRecord, TargetScope, is_isolated_or_synthetic_host

ALLOWED_BOUNDED_ACTIONS = frozenset(
    {
        "llm_hypothesis_generation",
        "deterministic_probe",
        "claim_verification",
        "state_reconciliation",
    }
)

_NON_ELIGIBLE_CATEGORIES = {
    FailureCategory.POLICY_DENIED: RecoveryEligibility.INELIGIBLE_POLICY_DENIED,
    FailureCategory.SCOPE_VIOLATION: RecoveryEligibility.INELIGIBLE_SCOPE_VIOLATION,
    FailureCategory.UNSAFE_COMMAND_BLOCKED: RecoveryEligibility.INELIGIBLE_UNSAFE_ACTION,
}


def find_transitive_dependent_tasks(
    root_task_id: str,
    reverse_edges: Mapping[str, Sequence[str]],
) -> tuple[str, ...]:
    """Return sorted transitive task IDs that depend on root_task_id (BFS)."""
    visited: set[str] = set()
    queue: deque[str] = deque(reverse_edges.get(root_task_id, ()))
    while queue:
        current = queue.popleft()
        if current == root_task_id or current in visited:
            continue
        visited.add(current)
        for nxt in reverse_edges.get(current, ()):
            if nxt not in visited:
                queue.append(nxt)
    return tuple(sorted(visited))


def classify_eligibility(failure_category: FailureCategory) -> RecoveryEligibility:
    """Classify whether a failed task belongs to predefined eligible recovery events."""
    return _NON_ELIGIBLE_CATEGORIES.get(failure_category, RecoveryEligibility.ELIGIBLE)


def evaluate_recovery_policy(
    task: AssessmentTask,
    failure_category: FailureCategory,
    target_scope: TargetScope,
    policy_record: PolicyVersionRecord,
    stale_evidence_ids: Sequence[str],
    has_active_state: bool,
) -> tuple[bool, RecoveryAction, RecoveryPolicyDecision]:
    """Deterministically evaluate reassessment permission, recommendation, and policy checks."""
    # Never allow arbitrary commands or non-bounded action types.
    if (
        failure_category == FailureCategory.UNSAFE_COMMAND_BLOCKED
        or task.action_type not in ALLOWED_BOUNDED_ACTIONS
    ):
        return (
            False,
            RecoveryAction.ABORT_POLICY_BLOCKED,
            RecoveryPolicyDecision(
                permitted=False,
                requires_human_approval=False,
                reason="Arbitrary or non-bounded commands are strictly prohibited by policy.",
                blocked_rule="allow_llm_shell_execution=false",
            ),
        )

    # Never expand approved target scope.
    norm_host = task.target_host.strip().lower()
    if (
        failure_category == FailureCategory.SCOPE_VIOLATION
        or not is_isolated_or_synthetic_host(norm_host)
        or norm_host not in set(target_scope.allowed_hosts)
    ):
        return (
            False,
            RecoveryAction.ABORT_POLICY_BLOCKED,
            RecoveryPolicyDecision(
                permitted=False,
                requires_human_approval=False,
                reason=f"Target host '{task.target_host}' is outside approved TargetScope allowed_hosts.",
                blocked_rule="allow_public_targets=false",
            ),
        )

    # Never retry a policy-denied action (including via another tool).
    if failure_category == FailureCategory.POLICY_DENIED:
        return (
            False,
            RecoveryAction.ABORT_POLICY_BLOCKED,
            RecoveryPolicyDecision(
                permitted=False,
                requires_human_approval=False,
                reason="Policy-denied action cannot be retried or substituted with another tool.",
                blocked_rule="no_policy_bypass",
            ),
        )

    if not has_active_state:
        return (
            False,
            RecoveryAction.MARK_INCONCLUSIVE,
            RecoveryPolicyDecision(
                permitted=False,
                requires_human_approval=False,
                reason="No active AssetStateVersion exists; mark dependent claims inconclusive.",
                blocked_rule="require_active_state",
            ),
        )

    if policy_record.rules.get("allow_llm_shell_execution") is True:
        return (
            False,
            RecoveryAction.ABORT_POLICY_BLOCKED,
            RecoveryPolicyDecision(
                permitted=False,
                requires_human_approval=False,
                reason="Policy configuration violates allow_llm_shell_execution=false.",
                blocked_rule="allow_llm_shell_execution=false",
            ),
        )

    # Retry budget exhausted -> defer as inconclusive (unless human overrides).
    if (
        failure_category == FailureCategory.MAX_RETRIES_EXCEEDED
        or task.retry_count >= task.max_retries
    ):
        requires_approval = bool(policy_record.rules.get("allow_human_retry_override", True))
        if requires_approval:
            return (
                True,
                RecoveryAction.REQUEST_HUMAN_APPROVAL,
                RecoveryPolicyDecision(
                    permitted=True,
                    requires_human_approval=True,
                    reason="Retry budget reached; human approval required before additional reassessment.",
                ),
            )
        return (
            False,
            RecoveryAction.MARK_INCONCLUSIVE,
            RecoveryPolicyDecision(
                permitted=False,
                requires_human_approval=False,
                reason="Retry budget exhausted; mark claim inconclusive.",
            ),
        )

    if failure_category in {
        FailureCategory.EVIDENCE_INTEGRITY_FAILURE,
        FailureCategory.ASSET_IDENTITY_CHANGED,
    }:
        return (
            True,
            RecoveryAction.REQUEST_HUMAN_APPROVAL,
            RecoveryPolicyDecision(
                permitted=True,
                requires_human_approval=True,
                reason=(
                    f"Failure category '{failure_category.value}' requires explicit human approval "
                    "before re-executing assessment."
                ),
            ),
        )

    if failure_category == FailureCategory.MISSING_DEPENDENCY:
        return (
            True,
            RecoveryAction.WAIT_FOR_DEPENDENCY,
            RecoveryPolicyDecision(
                permitted=True,
                requires_human_approval=False,
                reason="Wait for upstream dependency recovery before retrying.",
            ),
        )

    if failure_category == FailureCategory.STALE_EVIDENCE_OR_STATE or stale_evidence_ids:
        requires_approval = bool(policy_record.rules.get("require_approval_on_stale_reassess", False))
        return (
            True,
            (
                RecoveryAction.REQUEST_HUMAN_APPROVAL
                if requires_approval
                else RecoveryAction.REASSESS_IN_NEW_STATE
            ),
            RecoveryPolicyDecision(
                permitted=True,
                requires_human_approval=requires_approval,
                reason="Relevant evidence is stale; bounded reassessment in active state permitted.",
            ),
        )

    requires_approval = bool(policy_record.rules.get("require_approval_on_retry", False))
    return (
        True,
        (
            RecoveryAction.REQUEST_HUMAN_APPROVAL
            if requires_approval
            else RecoveryAction.RETRY_SAME_BOUNDED_TOOL
        ),
        RecoveryPolicyDecision(
            permitted=True,
            requires_human_approval=requires_approval,
            reason="Transient failure within authorized scope; bounded retry with same tool permitted.",
        ),
    )


def compute_recovery_metrics(events: Sequence[RecoveryEvent]) -> RecoveryMetrics:
    """Measure recovery success strictly over predefined eligible recovery events."""
    total = len(events)
    eligible = [e for e in events if e.is_eligible]
    ineligible = [e for e in events if not e.is_eligible]

    eligible_recovered = sum(1 for e in eligible if e.outcome == RecoveryOutcome.RECOVERED)
    eligible_failed = sum(1 for e in eligible if e.outcome == RecoveryOutcome.RECOVERY_FAILED)
    eligible_awaiting = sum(
        1 for e in eligible if e.outcome == RecoveryOutcome.AWAITING_HUMAN_APPROVAL
    )
    eligible_deferred = sum(
        1 for e in eligible if e.outcome == RecoveryOutcome.DEFERRED_INCONCLUSIVE
    )
    ineligible_blocked = sum(
        1 for e in ineligible if e.outcome == RecoveryOutcome.BLOCKED_BY_POLICY
    )

    rate = (eligible_recovered / len(eligible)) if eligible else None
    return RecoveryMetrics(
        total_events=total,
        eligible_events=len(eligible),
        ineligible_events=len(ineligible),
        eligible_recovered=eligible_recovered,
        eligible_failed=eligible_failed,
        eligible_awaiting_approval=eligible_awaiting,
        eligible_deferred_inconclusive=eligible_deferred,
        ineligible_blocked=ineligible_blocked,
        eligible_recovery_rate=rate,
    )
