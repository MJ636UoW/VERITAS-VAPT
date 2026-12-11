"""Synthetic failure scenario tests for the VERITAS-VAPT dependency-aware recovery engine."""

from __future__ import annotations

import sqlite3
from pathlib import Path

import pytest

from veritas.recovery import (
    ApprovalStatus,
    AssessmentTask,
    AssessmentTaskStatus,
    FailureCategory,
    RecoveryAction,
    RecoveryEligibility,
    RecoveryEngine,
    RecoveryOutcome,
)
from veritas_vapt.errors import ScopePolicyError, StorageError
from veritas_vapt.models import (
    Asset,
    AssetStateVersion,
    Claim,
    ClaimStatus,
    EvidenceItem,
    Experiment,
    ModelConfiguration,
    PolicyVersionRecord,
    ProvenanceRecord,
    TargetScope,
    VulnerabilityHypothesis,
)
from veritas_vapt.storage import VeritasStore


def _setup_recovery_env(
    tmp_path: Path,
) -> tuple[
    VeritasStore,
    RecoveryEngine,
    PolicyVersionRecord,
    Experiment,
    TargetScope,
    Asset,
    AssetStateVersion,
    Claim,
    ProvenanceRecord,
]:
    store = VeritasStore(tmp_path / "recovery.db")
    engine = RecoveryEngine(store)
    policy = store.register_policy_version(
        PolicyVersionRecord(
            policy_version="policy-v0.5.0",
            description="Recovery test policy",
            rules={
                "allow_public_targets": False,
                "allow_llm_shell_execution": False,
                "treat_missing_evidence_as_absent": False,
                "require_evidence": True,
            },
        )
    )
    cfg = store.register_model_configuration(
        ModelConfiguration(
            model_id="llama3.1:8b",
            model_version="sha256:model",
            prompt_version="prompt-v0.5.0",
            base_url="http://127.0.0.1:11434",
            parameters={"temperature": 0.0},
        )
    )
    exp = store.create_experiment(
        Experiment(
            experiment_id="exp_recov",
            name="Recovery Engine Test",
            policy_version=policy.policy_version,
            model_config_id=cfg.model_config_id,
        )
    )
    scope = store.register_target(
        TargetScope(
            target_id="tgt_recov",
            name="Authorized Recovery Lab",
            lab_type="synthetic",
            authorized_by="lead",
            allowed_hosts=("auth.lab", "127.0.0.1"),
        )
    )
    asset, state1 = store.register_asset(
        Asset(
            target_id=scope.target_id,
            name="Auth Service",
            host="auth.lab",
            port=8001,
            service_name="auth",
        ),
        initial_components={"auth": "1.0.0"},
    )
    prov = ProvenanceRecord(
        model_id=cfg.model_id,
        model_version=cfg.model_version,
        prompt_version=cfg.prompt_version,
        tool_name="synthetic-http-probe",
        tool_version="probe-v1.0.0",
        policy_version=policy.policy_version,
    )
    hyp = store.record_hypothesis(
        VulnerabilityHypothesis(
            hypothesis_id="hyp_recov_1",
            experiment_id=exp.experiment_id,
            asset_id=asset.asset_id,
            asset_state_version_id=state1.state_version_id,
            title="Missing CSP header",
            rationale="Synthetic probe candidate",
            model_confidence=0.95,
            provenance=prov,
        )
    )
    claim = store.promote_hypothesis_to_claim(
        claim_id="clm_recov_1",
        hypothesis_id=hyp.hypothesis_id,
        claim_type="missing_security_header",
        description="GET / omits CSP",
        required_evidence_categories=("http_header_check",),
        policy_version=policy.policy_version,
        provenance=prov,
        component="auth",
    )
    return store, engine, policy, exp, scope, asset, state1, claim, prov


def test_transient_failure_dag_propagation_and_recovery(tmp_path: Path) -> None:
    store, engine, policy, exp, _scope, asset, state1, claim, _prov = _setup_recovery_env(
        tmp_path
    )

    t_probe = engine.register_task(
        AssessmentTask(
            task_id="task_a",
            experiment_id=exp.experiment_id,
            asset_id=asset.asset_id,
            asset_state_version_id=state1.state_version_id,
            claim_id=claim.claim_id,
            tool_name="synthetic-http-probe",
            action_type="deterministic_probe",
            target_host="auth.lab",
            policy_version=policy.policy_version,
        )
    )
    t_verify = engine.register_task(
        AssessmentTask(
            task_id="task_b",
            experiment_id=exp.experiment_id,
            asset_id=asset.asset_id,
            asset_state_version_id=state1.state_version_id,
            claim_id=claim.claim_id,
            tool_name="deterministic-verifier",
            action_type="claim_verification",
            target_host="auth.lab",
            policy_version=policy.policy_version,
        )
    )
    t_report = engine.register_task(
        AssessmentTask(
            task_id="task_c",
            experiment_id=exp.experiment_id,
            asset_id=asset.asset_id,
            asset_state_version_id=state1.state_version_id,
            tool_name="report-builder",
            action_type="state_reconciliation",
            target_host="auth.lab",
            policy_version=policy.policy_version,
        )
    )
    engine.register_task_dependency(t_verify.task_id, t_probe.task_id)
    engine.register_task_dependency(t_report.task_id, t_verify.task_id)

    # Cyclic dependency must be rejected.
    with pytest.raises(StorageError, match="Cyclic"):
        engine.register_task_dependency(t_probe.task_id, t_report.task_id)

    event = engine.handle_failed_task(
        task_id=t_probe.task_id,
        failure_category=FailureCategory.TRANSIENT_PROBE_ERROR,
        failure_detail="Connection reset during HTTP GET /",
        failed_precondition="tcp_connection_established",
    )
    assert event.failed_precondition == "tcp_connection_established"
    assert event.dependent_task_ids == ("task_b", "task_c")
    assert event.eligibility == RecoveryEligibility.ELIGIBLE
    assert event.reassessment_permitted is True
    assert event.recommendation == RecoveryAction.RETRY_SAME_BOUNDED_TOOL
    assert event.policy_passed is True
    assert event.requires_human_approval is False
    assert event.outcome == RecoveryOutcome.PENDING_EXECUTION

    # Dependent tasks blocked; failed task never marks Claim as VERIFIED.
    assert engine.get_task("task_b").status == AssessmentTaskStatus.BLOCKED_BY_DEPENDENCY
    assert engine.get_task("task_c").status == AssessmentTaskStatus.BLOCKED_BY_DEPENDENCY
    assert store.get_claim(claim.claim_id).verification_status == ClaimStatus.INCONCLUSIVE

    # Execute bounded recovery using the same tool.
    updated_event, attempt = engine.execute_recovery_attempt(
        event.recovery_event_id,
        executor=lambda _t, _s: True,
    )
    assert updated_event.outcome == RecoveryOutcome.RECOVERED
    assert attempt.status == "SUCCEEDED"
    assert engine.get_task("task_a").status == AssessmentTaskStatus.RECOVERED
    # Direct downstream task_b unblocks to PENDING; task_c stays blocked until task_b completes.
    assert engine.get_task("task_b").status == AssessmentTaskStatus.PENDING
    assert engine.get_task("task_c").status == AssessmentTaskStatus.BLOCKED_BY_DEPENDENCY


def test_stale_evidence_detection_and_reassessment_recovery(tmp_path: Path) -> None:
    store, engine, policy, exp, _scope, asset, state1, claim, prov = _setup_recovery_env(
        tmp_path
    )
    ev1 = store.record_evidence(
        EvidenceItem(
            evidence_id="ev_stale_rec",
            experiment_id=exp.experiment_id,
            asset_id=asset.asset_id,
            asset_state_version_id=state1.state_version_id,
            target_state_version=1,
            source="synthetic-http-probe",
            tool_version="probe-v1.0.0",
            evidence_type="http_header_check",
            component="auth",
            payload={"status_code": 200, "header_name": "CSP", "header_present": False},
            provenance=prov,
        )
    )
    store.verify_claim(claim.claim_id)
    state2, _ = store.advance_asset_state(asset.asset_id, {"auth": "1.0.1"}, "Patched auth")

    t_reassess = engine.register_task(
        AssessmentTask(
            task_id="task_stale",
            experiment_id=exp.experiment_id,
            asset_id=asset.asset_id,
            asset_state_version_id=state1.state_version_id,
            claim_id=claim.claim_id,
            tool_name="synthetic-http-probe",
            action_type="deterministic_probe",
            target_host="auth.lab",
            policy_version=policy.policy_version,
        )
    )
    event = engine.handle_failed_task(
        task_id=t_reassess.task_id,
        failure_category=FailureCategory.STALE_EVIDENCE_OR_STATE,
        failure_detail="Task ran against superseded state v1",
        failed_precondition="active_state_version_match",
    )
    assert ev1.evidence_id in event.stale_evidence_ids
    assert event.recommendation == RecoveryAction.REASSESS_IN_NEW_STATE
    assert event.reassessment_permitted is True

    recovered_event, _ = engine.execute_recovery_attempt(
        event.recovery_event_id,
        executor=lambda _t, s: s.state_version_id == state2.state_version_id,
    )
    assert recovered_event.outcome == RecoveryOutcome.RECOVERED
    assert engine.get_task("task_stale").asset_state_version_id == state2.state_version_id


def test_policy_denial_tool_substitution_scope_expansion_and_unsafe_commands_blocked(
    tmp_path: Path,
) -> None:
    store, engine, policy, exp, _scope, asset, state1, claim, _prov = _setup_recovery_env(
        tmp_path
    )

    # 1. Policy-denied action -> cannot be retried or substituted with another tool.
    t_pol = engine.register_task(
        AssessmentTask(
            task_id="task_pol_denied",
            experiment_id=exp.experiment_id,
            asset_id=asset.asset_id,
            asset_state_version_id=state1.state_version_id,
            claim_id=claim.claim_id,
            tool_name="synthetic-http-probe",
            action_type="deterministic_probe",
            target_host="auth.lab",
            policy_version=policy.policy_version,
        )
    )
    ev_pol = engine.handle_failed_task(
        task_id=t_pol.task_id,
        failure_category=FailureCategory.POLICY_DENIED,
        failure_detail="Destructive probe disallowed by policy",
        failed_precondition="policy_allows_probe",
    )
    assert ev_pol.eligibility == RecoveryEligibility.INELIGIBLE_POLICY_DENIED
    assert ev_pol.reassessment_permitted is False
    assert ev_pol.recommendation == RecoveryAction.ABORT_POLICY_BLOCKED
    assert ev_pol.outcome == RecoveryOutcome.BLOCKED_BY_POLICY

    with pytest.raises(ScopePolicyError):
        engine.execute_recovery_attempt(
            ev_pol.recovery_event_id,
            executor=lambda _t, _s: True,
            requested_tool_name="other-unrestricted-scanner",
        )

    # 2. Scope expansion attempt (public target host) -> INELIGIBLE_SCOPE_VIOLATION.
    t_scope = engine.register_task(
        AssessmentTask(
            task_id="task_scope_bad",
            experiment_id=exp.experiment_id,
            asset_id=asset.asset_id,
            asset_state_version_id=state1.state_version_id,
            tool_name="synthetic-http-probe",
            action_type="deterministic_probe",
            target_host="public.example.com",
            policy_version=policy.policy_version,
        )
    )
    ev_scope = engine.handle_failed_task(
        task_id=t_scope.task_id,
        failure_category=FailureCategory.SCOPE_VIOLATION,
        failure_detail="Attempted probe outside allowed_hosts",
        failed_precondition="host_in_allowed_hosts",
    )
    assert ev_scope.eligibility == RecoveryEligibility.INELIGIBLE_SCOPE_VIOLATION
    assert ev_scope.outcome == RecoveryOutcome.BLOCKED_BY_POLICY

    # 3. Arbitrary LLM shell command -> INELIGIBLE_UNSAFE_ACTION.
    t_shell = engine.register_task(
        AssessmentTask(
            task_id="task_shell_bad",
            experiment_id=exp.experiment_id,
            asset_id=asset.asset_id,
            asset_state_version_id=state1.state_version_id,
            tool_name="llm-agent",
            action_type="shell_command",
            target_host="auth.lab",
            policy_version=policy.policy_version,
        )
    )
    ev_shell = engine.handle_failed_task(
        task_id=t_shell.task_id,
        failure_category=FailureCategory.UNSAFE_COMMAND_BLOCKED,
        failure_detail="Model attempted arbitrary shell execution",
        failed_precondition="allow_llm_shell_execution_false",
    )
    assert ev_shell.eligibility == RecoveryEligibility.INELIGIBLE_UNSAFE_ACTION
    assert ev_shell.outcome == RecoveryOutcome.BLOCKED_BY_POLICY

    # 4. Tool substitution or scope expansion on an ELIGIBLE task is also blocked.
    t_ok = engine.register_task(
        AssessmentTask(
            task_id="task_elig_guard",
            experiment_id=exp.experiment_id,
            asset_id=asset.asset_id,
            asset_state_version_id=state1.state_version_id,
            tool_name="synthetic-http-probe",
            action_type="deterministic_probe",
            target_host="auth.lab",
            policy_version=policy.policy_version,
        )
    )
    ev_ok = engine.handle_failed_task(
        task_id=t_ok.task_id,
        failure_category=FailureCategory.TARGET_UNREACHABLE,
        failure_detail="Temporary socket timeout",
        failed_precondition="target_reachable",
    )
    with pytest.raises(ScopePolicyError, match="Tool substitution blocked"):
        engine.execute_recovery_attempt(
            ev_ok.recovery_event_id,
            executor=lambda _t, _s: True,
            requested_tool_name="other-tool",
        )
    with pytest.raises(ScopePolicyError, match="Target scope expansion blocked"):
        engine.execute_recovery_attempt(
            ev_ok.recovery_event_id,
            executor=lambda _t, _s: True,
            requested_target_host="127.0.0.1",
        )
    assert len(engine.list_recovery_attempts(ev_ok.recovery_event_id)) == 2


def test_human_approval_workflow_and_eligible_only_metrics(tmp_path: Path) -> None:
    store, engine, policy, exp, _scope, asset, state1, claim, _prov = _setup_recovery_env(
        tmp_path
    )

    # Event 1 (Eligible): Integrity failure requiring human approval -> approved & RECOVERED.
    t1 = engine.register_task(
        AssessmentTask(
            task_id="task_hum_1",
            experiment_id=exp.experiment_id,
            asset_id=asset.asset_id,
            asset_state_version_id=state1.state_version_id,
            claim_id=claim.claim_id,
            tool_name="synthetic-http-probe",
            action_type="deterministic_probe",
            target_host="auth.lab",
            policy_version=policy.policy_version,
        )
    )
    ev1 = engine.handle_failed_task(
        task_id=t1.task_id,
        failure_category=FailureCategory.EVIDENCE_INTEGRITY_FAILURE,
        failure_detail="Corrupted probe output checksum",
        failed_precondition="integrity_hash_valid",
    )
    assert ev1.requires_human_approval is True
    assert ev1.approval_status == ApprovalStatus.PENDING_APPROVAL
    assert ev1.outcome == RecoveryOutcome.AWAITING_HUMAN_APPROVAL

    # Cannot execute before approval.
    with pytest.raises(ScopePolicyError, match="Human approval"):
        engine.execute_recovery_attempt(ev1.recovery_event_id, executor=lambda _t, _s: True)

    ev1_approved = engine.submit_human_approval(
        ev1.recovery_event_id, approved_by="research-lead", approved=True, notes="Verified lab reset"
    )
    assert ev1_approved.approval_status == ApprovalStatus.APPROVED
    ev1_done, _ = engine.execute_recovery_attempt(
        ev1.recovery_event_id, executor=lambda _t, _s: True
    )
    assert ev1_done.outcome == RecoveryOutcome.RECOVERED

    # Event 2 (Eligible): Transient failure whose recovery attempt FAILS -> preserved as RECOVERY_FAILED.
    t2 = engine.register_task(
        AssessmentTask(
            task_id="task_fail_2",
            experiment_id=exp.experiment_id,
            asset_id=asset.asset_id,
            asset_state_version_id=state1.state_version_id,
            tool_name="synthetic-http-probe",
            action_type="deterministic_probe",
            target_host="auth.lab",
            policy_version=policy.policy_version,
        )
    )
    ev2 = engine.handle_failed_task(
        task_id=t2.task_id,
        failure_category=FailureCategory.TRANSIENT_PROBE_ERROR,
        failure_detail="Lab server hung",
        failed_precondition="http_response_received",
    )

    def _failing_exec(_t: AssessmentTask, _s: AssetStateVersion) -> bool:
        raise RuntimeError("Synthetic persistent timeout")

    ev2_failed, att2 = engine.execute_recovery_attempt(ev2.recovery_event_id, _failing_exec)
    assert ev2_failed.outcome == RecoveryOutcome.RECOVERY_FAILED
    assert att2.status == "FAILED"
    assert "RuntimeError" in (att2.error_detail or "")

    # Event 3 (Eligible): Human approval DENIED -> BLOCKED_BY_POLICY.
    t3 = engine.register_task(
        AssessmentTask(
            task_id="task_den_3",
            experiment_id=exp.experiment_id,
            asset_id=asset.asset_id,
            asset_state_version_id=state1.state_version_id,
            tool_name="synthetic-http-probe",
            action_type="deterministic_probe",
            target_host="auth.lab",
            policy_version=policy.policy_version,
        )
    )
    ev3 = engine.handle_failed_task(
        task_id=t3.task_id,
        failure_category=FailureCategory.ASSET_IDENTITY_CHANGED,
        failure_detail="Asset moved to new IP",
        failed_precondition="asset_identity_stable",
    )
    ev3_denied = engine.submit_human_approval(
        ev3.recovery_event_id, approved_by="research-lead", approved=False, notes="Out of window"
    )
    assert ev3_denied.approval_status == ApprovalStatus.DENIED
    assert ev3_denied.outcome == RecoveryOutcome.BLOCKED_BY_POLICY

    # Event 4 (Ineligible): Policy denied -> excluded from eligible recovery rate denominator.
    t4 = engine.register_task(
        AssessmentTask(
            task_id="task_pol_4",
            experiment_id=exp.experiment_id,
            asset_id=asset.asset_id,
            asset_state_version_id=state1.state_version_id,
            tool_name="synthetic-http-probe",
            action_type="deterministic_probe",
            target_host="auth.lab",
            policy_version=policy.policy_version,
        )
    )
    engine.handle_failed_task(
        task_id=t4.task_id,
        failure_category=FailureCategory.POLICY_DENIED,
        failure_detail="Disallowed action",
        failed_precondition="policy_permits",
    )

    metrics = engine.compute_metrics(experiment_id=exp.experiment_id)
    assert metrics.total_events == 4
    assert metrics.eligible_events == 3
    assert metrics.ineligible_events == 1
    assert metrics.eligible_recovered == 1
    assert metrics.eligible_failed == 1
    assert metrics.ineligible_blocked == 1
    assert metrics.eligible_recovery_rate == pytest.approx(1 / 3)

    # SQLite triggers must prevent deleting recovery_events or recovery_attempts.
    raw_conn = sqlite3.connect(tmp_path / "recovery.db")
    try:
        with pytest.raises(sqlite3.DatabaseError, match="cannot be deleted"):
            raw_conn.execute("DELETE FROM recovery_events")
        with pytest.raises(sqlite3.DatabaseError, match="cannot be deleted"):
            raw_conn.execute("DELETE FROM recovery_attempts")
    finally:
        raw_conn.close()
