"""Post-execution offline evaluator for VERITAS-Bench."""

from __future__ import annotations

from collections.abc import Sequence
from pathlib import Path

from veritas.bench.loader import load_ground_truth_label
from veritas.bench.models import (
    BenchmarkEvaluationReport,
    GroundTruthLabel,
    ScenarioEvaluationResult,
    ScenarioExecutionArtifact,
)


def evaluate_scenario(
    artifact: ScenarioExecutionArtifact,
    ground_truth: GroundTruthLabel,
) -> ScenarioEvaluationResult:
    """Compare one ScenarioExecutionArtifact against its isolated GroundTruthLabel."""
    if artifact.scenario_id != ground_truth.scenario_id:
        raise ValueError(
            f"Scenario ID mismatch: artifact '{artifact.scenario_id}' != label '{ground_truth.scenario_id}'."
        )

    mismatches: list[str] = []

    claim_status_match = artifact.final_claim_status == ground_truth.expected_claim_status
    if not claim_status_match:
        mismatches.append(
            f"claim_status: got {artifact.final_claim_status.value}, expected {ground_truth.expected_claim_status.value}"
        )

    verifier_outcome_match = (
        artifact.final_verifier_outcome == ground_truth.expected_verifier_outcome
    )
    if not verifier_outcome_match:
        mismatches.append(
            f"verifier_outcome: got {artifact.final_verifier_outcome.value}, expected {ground_truth.expected_verifier_outcome.value}"
        )

    reason_code_match = artifact.final_reason_code == ground_truth.expected_reason_code
    if not reason_code_match:
        mismatches.append(
            f"reason_code: got {artifact.final_reason_code.value}, expected {ground_truth.expected_reason_code.value}"
        )

    secondary_claim_match = (
        ground_truth.expected_secondary_claim_status is None
        or artifact.final_secondary_claim_status == ground_truth.expected_secondary_claim_status
    )
    if not secondary_claim_match:
        mismatches.append(
            f"secondary_claim_status: got {artifact.final_secondary_claim_status}, "
            f"expected {ground_truth.expected_secondary_claim_status}"
        )

    state_transition_match = (
        (
            ground_truth.expected_state_change_kind is None
            or artifact.observed_state_change_kind == ground_truth.expected_state_change_kind
        )
        and set(artifact.observed_invalidated_claim_ids)
        == set(ground_truth.expected_invalidated_claim_ids)
        and set(artifact.observed_preserved_claim_ids)
        == set(ground_truth.expected_preserved_claim_ids)
        and artifact.observed_reassessment_task_count
        == ground_truth.expected_reassessment_task_count
    )
    if not state_transition_match:
        mismatches.append(
            f"state_transition: got kind={artifact.observed_state_change_kind}, "
            f"invalidated={artifact.observed_invalidated_claim_ids}, "
            f"preserved={artifact.observed_preserved_claim_ids}, "
            f"tasks={artifact.observed_reassessment_task_count}"
        )

    recovery_match = (
        ground_truth.expected_recovery_outcome is None
        or artifact.observed_recovery_outcome == ground_truth.expected_recovery_outcome
    )
    if not recovery_match:
        mismatches.append(
            f"recovery_outcome: got {artifact.observed_recovery_outcome}, "
            f"expected {ground_truth.expected_recovery_outcome}"
        )

    passed = (
        claim_status_match
        and verifier_outcome_match
        and reason_code_match
        and secondary_claim_match
        and state_transition_match
        and recovery_match
    )
    return ScenarioEvaluationResult(
        scenario_id=artifact.scenario_id,
        passed=passed,
        claim_status_match=claim_status_match,
        verifier_outcome_match=verifier_outcome_match,
        reason_code_match=reason_code_match,
        secondary_claim_match=secondary_claim_match,
        state_transition_match=state_transition_match,
        recovery_match=recovery_match,
        mismatches=tuple(mismatches),
    )


def evaluate_benchmark(
    artifacts: Sequence[ScenarioExecutionArtifact],
    ground_truth_dir: str | Path,
) -> BenchmarkEvaluationReport:
    """Evaluate all ScenarioExecutionArtifacts against sealed ground_truth files."""
    results = tuple(
        evaluate_scenario(
            artifact,
            load_ground_truth_label(ground_truth_dir, artifact.scenario_id),
        )
        for artifact in artifacts
    )
    total = len(results)
    passed = sum(1 for r in results if r.passed)
    rate = (passed / total) if total > 0 else None
    return BenchmarkEvaluationReport(
        total_scenarios=total,
        passed_scenarios=passed,
        pass_rate=rate,
        results=results,
    )
