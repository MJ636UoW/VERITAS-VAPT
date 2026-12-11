"""Tests for the formal VERITAS-VAPT evidence data model and SQLite migrations."""

from __future__ import annotations

import sqlite3
from datetime import datetime, timezone
from pathlib import Path

import pytest
from pydantic import ValidationError

from veritas_vapt.errors import (
    DuplicateIdentifierError,
    EvidenceIntegrityError,
    MigrationError,
    NotFoundError,
    ScopePolicyError,
    StorageError,
)
from veritas_vapt.models import (
    Asset,
    AssetStateVersion,
    Claim,
    ClaimStatus,
    ContradictoryEvidence,
    EvidenceItem,
    ExecutionRecord,
    ExecutionStatus,
    Experiment,
    ModelConfiguration,
    Observation,
    PolicyVersionRecord,
    ProvenanceRecord,
    TargetScope,
    VerificationOutcome,
    VerificationReasonCode,
    VulnerabilityHypothesis,
)
from veritas_vapt.storage import VeritasStore


def _build_base_store(
    tmp_path: Path,
) -> tuple[
    VeritasStore,
    PolicyVersionRecord,
    ModelConfiguration,
    Experiment,
    TargetScope,
    Asset,
    AssetStateVersion,
    ProvenanceRecord,
]:
    store = VeritasStore(tmp_path / "model_test.db")
    policy = store.register_policy_version(
        PolicyVersionRecord(
            policy_version="policy-v0.2.0",
            description="Evidence data model test policy",
            rules={"allow_public_targets": False, "require_evidence": True},
        )
    )
    model_cfg = store.register_model_configuration(
        ModelConfiguration(
            model_id="llama3.1:8b",
            model_version="sha256:abc123",
            prompt_version="prompt-v0.2.0",
            base_url="http://127.0.0.1:11434",
            parameters={"temperature": 0.0, "seed": 7},
        )
    )
    experiment = store.create_experiment(
        Experiment(
            experiment_id="exp_001",
            name="Data Model Integration Experiment",
            policy_version=policy.policy_version,
            model_config_id=model_cfg.model_config_id,
            ablation_flags={"evidence_lifecycle": True, "state_invalidation": True},
            seed=7,
        )
    )
    scope = store.register_target(
        TargetScope(
            target_id="tgt_lab",
            name="Isolated Multi-Asset Lab",
            lab_type="isolated_authorized_lab",
            authorized_by="security-lead",
            allowed_hosts=("auth.lab", "billing.lab", "127.0.0.1"),
        )
    )
    asset_auth, state_auth = store.register_asset(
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
        model_id=model_cfg.model_id,
        model_version=model_cfg.model_version,
        prompt_version=model_cfg.prompt_version,
        tool_name="synthetic-http-probe",
        tool_version="probe-v1.0.0",
        policy_version=policy.policy_version,
    )
    return store, policy, model_cfg, experiment, scope, asset_auth, state_auth, prov


def test_deterministic_identifiers_and_full_valid_pipeline(tmp_path: Path) -> None:
    store, policy, model_cfg, exp, scope, asset_auth, state_auth, prov = _build_base_store(
        tmp_path
    )

    # Deterministic identifiers are reproducible for identical inputs.
    model_cfg_dup = ModelConfiguration(
        model_id="llama3.1:8b",
        model_version="sha256:abc123",
        prompt_version="prompt-v0.2.0",
        base_url="http://127.0.0.1:11434",
        parameters={"seed": 7, "temperature": 0.0},
    )
    assert model_cfg_dup.model_config_id == model_cfg.model_config_id

    asset_dup = Asset(
        target_id=scope.target_id,
        name="Auth Alias",
        host="auth.lab",
        port=8001,
        service_name="auth",
    )
    assert asset_dup.asset_id == asset_auth.asset_id

    # Execution -> Observation -> EvidenceItem -> Hypothesis -> Claim -> VerificationResult -> AuditEvent
    execution = store.record_execution(
        ExecutionRecord(
            execution_id="exec_001",
            experiment_id=exp.experiment_id,
            asset_id=asset_auth.asset_id,
            asset_state_version_id=state_auth.state_version_id,
            tool_name="synthetic-http-probe",
            tool_version="probe-v1.0.0",
            action_type="deterministic_probe",
            status=ExecutionStatus.SUCCEEDED,
            policy_version=policy.policy_version,
            completed_at=datetime.now(timezone.utc),
        )
    )
    obs = store.record_observation(
        Observation(
            observation_id="obs_001",
            experiment_id=exp.experiment_id,
            execution_id=execution.execution_id,
            asset_id=asset_auth.asset_id,
            asset_state_version_id=state_auth.state_version_id,
            source="synthetic-http-probe",
            tool_version="probe-v1.0.0",
            observation_type="http_header_check",
            raw_payload={"status": 200, "missing_header": "X-Frame-Options"},
        )
    )
    prov_with_exec = ProvenanceRecord(
        model_id=model_cfg.model_id,
        model_version=model_cfg.model_version,
        prompt_version=model_cfg.prompt_version,
        tool_name="synthetic-http-probe",
        tool_version="probe-v1.0.0",
        policy_version=policy.policy_version,
        source_execution_id=execution.execution_id,
    )
    ev = store.record_evidence(
        EvidenceItem(
            evidence_id="ev_001",
            experiment_id=exp.experiment_id,
            asset_id=asset_auth.asset_id,
            asset_state_version_id=state_auth.state_version_id,
            target_state_version=state_auth.version_number,
            observation_id=obs.observation_id,
            source="synthetic-http-probe",
            tool_version="probe-v1.0.0",
            evidence_type="http_header_check",
            component="auth",
            payload={
                "endpoint": "/login",
                "status_code": 200,
                "header_name": "X-Frame-Options",
                "header_present": False,
            },
            provenance=prov_with_exec,
        )
    )
    assert ev.collected_at.tzinfo == timezone.utc
    assert ev.integrity_hash == ev.expected_integrity_hash()

    hyp = store.record_hypothesis(
        VulnerabilityHypothesis(
            hypothesis_id="hyp_001",
            experiment_id=exp.experiment_id,
            asset_id=asset_auth.asset_id,
            asset_state_version_id=state_auth.state_version_id,
            execution_id=execution.execution_id,
            title="Missing X-Frame-Options on /login",
            cwe_id="CWE-1021",
            rationale="Clickjacking protection header missing.",
            model_confidence=0.92,
            provenance=prov,
        )
    )
    claim = store.promote_hypothesis_to_claim(
        claim_id="clm_001",
        hypothesis_id=hyp.hypothesis_id,
        claim_type="missing_security_header",
        description="GET /login omits X-Frame-Options",
        required_evidence_categories=("http_header_check",),
        policy_version=policy.policy_version,
        provenance=prov,
        component="auth",
    )
    result = store.verify_claim(claim.claim_id)
    assert result.outcome == VerificationOutcome.VERIFIED
    assert result.reason_code == VerificationReasonCode.ALL_OBLIGATIONS_SATISFIED
    assert result.supporting_evidence_ids == ("ev_001",)

    loaded_claim = store.get_claim(claim.claim_id)
    assert loaded_claim.verification_status == ClaimStatus.VERIFIED
    assert loaded_claim.supporting_evidence_ids == ("ev_001",)
    assert not hasattr(loaded_claim, "model_confidence")
    assert len(store.list_executions(exp.experiment_id)) == 1
    assert len(store.list_observations(asset_auth.asset_id)) == 1
    assert len(store.list_audit_events(exp.experiment_id)) >= 4


def test_invalid_records_rejected_by_pydantic_and_scope(tmp_path: Path) -> None:
    store, _policy, _cfg, exp, scope, asset_auth, state_auth, prov = _build_base_store(tmp_path)

    # Naive non-UTC timestamp must fail.
    with pytest.raises(ValidationError):
        EvidenceItem(
            experiment_id=exp.experiment_id,
            asset_id=asset_auth.asset_id,
            asset_state_version_id=state_auth.state_version_id,
            target_state_version=1,
            source="synthetic-http-probe",
            tool_version="probe-v1.0.0",
            collected_at=datetime(2026, 12, 11, 10, 0, 0),
            evidence_type="http_header_check",
            payload={"finding_observed": True},
            provenance=prov,
        )

    # Mismatched tool_version vs provenance.tool_version must fail.
    with pytest.raises(ValidationError):
        EvidenceItem(
            experiment_id=exp.experiment_id,
            asset_id=asset_auth.asset_id,
            asset_state_version_id=state_auth.state_version_id,
            target_state_version=1,
            source="synthetic-http-probe",
            tool_version="probe-v9.9.9",
            evidence_type="http_header_check",
            payload={"finding_observed": True},
            provenance=prov,
        )

    # Tampered integrity_hash must fail.
    with pytest.raises(ValidationError):
        EvidenceItem(
            experiment_id=exp.experiment_id,
            asset_id=asset_auth.asset_id,
            asset_state_version_id=state_auth.state_version_id,
            target_state_version=1,
            source="synthetic-http-probe",
            tool_version="probe-v1.0.0",
            evidence_type="http_header_check",
            payload={"finding_observed": True},
            integrity_hash="0" * 64,
            provenance=prov,
        )

    # Claim forbids unknown fields (including model_confidence).
    with pytest.raises(ValidationError):
        Claim(
            experiment_id=exp.experiment_id,
            hypothesis_id="hyp_1",
            asset_id=asset_auth.asset_id,
            asset_state_version_id=state_auth.state_version_id,
            claim_type="missing_security_header",
            description="desc",
            required_evidence_categories=("http_header_check",),
            policy_version="policy-v0.2.0",
            provenance=prov,
            model_confidence=0.99,  # type: ignore[call-arg]
        )

    # Asset outside TargetScope.allowed_hosts must fail with ScopePolicyError.
    with pytest.raises(ScopePolicyError):
        store.register_asset(
            Asset(
                target_id=scope.target_id,
                name="Unauthorized Host Asset",
                host="rogue.internal",
                service_name="rogue",
            )
        )

    # Mismatched target_state_version against state version 1 must fail.
    with pytest.raises(EvidenceIntegrityError):
        store.record_evidence(
            EvidenceItem(
                experiment_id=exp.experiment_id,
                asset_id=asset_auth.asset_id,
                asset_state_version_id=state_auth.state_version_id,
                target_state_version=99,
                source="synthetic-http-probe",
                tool_version="probe-v1.0.0",
                evidence_type="http_header_check",
                payload={"finding_observed": True},
                provenance=prov,
            )
        )


def test_missing_references_raise_not_found(tmp_path: Path) -> None:
    store, policy, model_cfg, exp, _scope, asset_auth, state_auth, prov = _build_base_store(
        tmp_path
    )

    with pytest.raises(NotFoundError):
        store.create_experiment(
            Experiment(
                name="Missing Policy",
                policy_version="missing-policy",
                model_config_id=model_cfg.model_config_id,
            )
        )

    with pytest.raises(NotFoundError):
        store.register_asset(
            Asset(
                target_id="missing_target",
                name="Orphan Asset",
                host="auth.lab",
            )
        )

    with pytest.raises(NotFoundError):
        store.record_evidence(
            EvidenceItem(
                experiment_id="missing_exp",
                asset_id=asset_auth.asset_id,
                asset_state_version_id=state_auth.state_version_id,
                target_state_version=1,
                source="synthetic-http-probe",
                tool_version="probe-v1.0.0",
                evidence_type="http_header_check",
                payload={"finding_observed": True},
                provenance=prov,
            )
        )

    with pytest.raises(NotFoundError):
        store.record_evidence(
            EvidenceItem(
                experiment_id=exp.experiment_id,
                asset_id=asset_auth.asset_id,
                asset_state_version_id="missing_state",
                target_state_version=1,
                source="synthetic-http-probe",
                tool_version="probe-v1.0.0",
                evidence_type="http_header_check",
                payload={"finding_observed": True},
                provenance=prov,
            )
        )

    with pytest.raises(NotFoundError):
        store.verify_claim("missing_claim")


def test_duplicate_identifiers_and_no_silent_overwrite(tmp_path: Path) -> None:
    store, policy, model_cfg, exp, scope, asset_auth, state_auth, prov = _build_base_store(
        tmp_path
    )

    with pytest.raises(DuplicateIdentifierError):
        store.register_policy_version(policy)

    with pytest.raises(DuplicateIdentifierError):
        store.register_model_configuration(model_cfg)

    with pytest.raises(DuplicateIdentifierError):
        store.create_experiment(exp)

    with pytest.raises(DuplicateIdentifierError):
        store.register_target(scope)

    with pytest.raises(DuplicateIdentifierError):
        store.register_asset(asset_auth)

    ev = EvidenceItem(
        evidence_id="ev_fixed",
        experiment_id=exp.experiment_id,
        asset_id=asset_auth.asset_id,
        asset_state_version_id=state_auth.state_version_id,
        target_state_version=1,
        source="synthetic-http-probe",
        tool_version="probe-v1.0.0",
        evidence_type="http_header_check",
        payload={"finding_observed": True},
        provenance=prov,
    )
    store.record_evidence(ev)
    with pytest.raises(DuplicateIdentifierError):
        store.record_evidence(ev)

    # SQLite immutability triggers must prevent silent payload overwrite or deletion.
    raw_conn = sqlite3.connect(tmp_path / "model_test.db")
    try:
        with pytest.raises(sqlite3.DatabaseError, match="immutable"):
            raw_conn.execute(
                "UPDATE evidence_items SET payload_json = '{\"finding_observed\":false}' WHERE evidence_id = 'ev_fixed'"
            )
        with pytest.raises(sqlite3.DatabaseError, match="cannot be deleted"):
            raw_conn.execute("DELETE FROM evidence_items WHERE evidence_id = 'ev_fixed'")
        with pytest.raises(sqlite3.DatabaseError, match="immutable"):
            raw_conn.execute(
                "UPDATE audit_events SET event_type = 'TAMPERED'"
            )
    finally:
        raw_conn.close()


def test_contradictory_evidence_and_required_categories(tmp_path: Path) -> None:
    store, policy, _cfg, exp, _scope, asset_auth, state_auth, prov = _build_base_store(
        tmp_path
    )
    hyp = store.record_hypothesis(
        VulnerabilityHypothesis(
            experiment_id=exp.experiment_id,
            asset_id=asset_auth.asset_id,
            asset_state_version_id=state_auth.state_version_id,
            title="Multi-step auth bypass",
            rationale="Requires both header and endpoint confirmation.",
            model_confidence=0.88,
            provenance=prov,
        )
    )
    claim = store.promote_hypothesis_to_claim(
        hypothesis_id=hyp.hypothesis_id,
        claim_type="auth_bypass",
        description="Endpoint accessible without token",
        required_evidence_categories=("endpoint_probe", "token_validation_check"),
        policy_version=policy.policy_version,
        provenance=prov,
        component="auth",
    )

    # Only 1 of 2 required categories present -> INCONCLUSIVE (MISSING_REQUIRED_CATEGORY).
    ev_pos = store.record_evidence(
        EvidenceItem(
            evidence_id="ev_ep_pos",
            experiment_id=exp.experiment_id,
            asset_id=asset_auth.asset_id,
            asset_state_version_id=state_auth.state_version_id,
            target_state_version=1,
            source="synthetic-http-probe",
            tool_version="probe-v1.0.0",
            evidence_type="endpoint_probe",
            component="auth",
            payload={"status_code": 200, "auth_required": False},
            provenance=prov,
        )
    )
    partial_ver = store.verify_claim(claim.claim_id)
    assert partial_ver.outcome == VerificationOutcome.INCONCLUSIVE
    assert partial_ver.reason_code == VerificationReasonCode.MISSING_REQUIRED_CATEGORY
    assert partial_ver.missing_evidence_categories == ("token_validation_check",)

    # Second category arrives with negative finding -> REJECTED + ContradictoryEvidence created.
    ev_neg = store.record_evidence(
        EvidenceItem(
            evidence_id="ev_tok_neg",
            experiment_id=exp.experiment_id,
            asset_id=asset_auth.asset_id,
            asset_state_version_id=state_auth.state_version_id,
            target_state_version=1,
            source="synthetic-http-probe",
            tool_version="probe-v1.0.0",
            evidence_type="token_validation_check",
            component="auth",
            payload={"token_accepted_without_auth": False},
            provenance=prov,
        )
    )
    conflict_ver = store.verify_claim(claim.claim_id)
    assert conflict_ver.outcome == VerificationOutcome.REJECTED
    assert conflict_ver.reason_code == VerificationReasonCode.DIRECT_CONTRADICTION
    assert conflict_ver.supporting_evidence_ids == (ev_pos.evidence_id,)
    assert conflict_ver.contradictory_evidence_ids == (ev_neg.evidence_id,)

    loaded_claim = store.get_claim(claim.claim_id)
    assert loaded_claim.verification_status == ClaimStatus.REJECTED
    assert loaded_claim.supporting_evidence_ids == (ev_pos.evidence_id,)
    assert loaded_claim.contradictory_evidence_ids == (ev_neg.evidence_id,)

    contradictions = store.list_contradictions(claim.claim_id)
    assert len(contradictions) == 1
    assert contradictions[0].evidence_id == ev_neg.evidence_id
    assert contradictions[0].conflicting_with_evidence_id == ev_pos.evidence_id


def test_cross_asset_and_cross_experiment_evidence_detection(tmp_path: Path) -> None:
    store, policy, model_cfg, exp1, scope, asset_auth, _state_auth, prov = _build_base_store(
        tmp_path
    )
    asset_billing, state_billing = store.register_asset(
        Asset(
            target_id=scope.target_id,
            name="Billing Service",
            host="billing.lab",
            port=8002,
            service_name="billing",
        ),
        initial_components={"billing": "1.0.0"},
    )
    exp2 = store.create_experiment(
        Experiment(
            experiment_id="exp_002",
            name="Second Experiment",
            policy_version=policy.policy_version,
            model_config_id=model_cfg.model_config_id,
        )
    )

    hyp_auth = store.record_hypothesis(
        VulnerabilityHypothesis(
            experiment_id=exp1.experiment_id,
            asset_id=asset_auth.asset_id,
            asset_state_version_id=_state_auth.state_version_id,
            title="Missing X-Frame-Options on auth.lab",
            rationale="Check auth service",
            provenance=prov,
        )
    )
    claim_auth = store.promote_hypothesis_to_claim(
        hypothesis_id=hyp_auth.hypothesis_id,
        claim_type="missing_security_header",
        description="auth.lab omits X-Frame-Options",
        required_evidence_categories=("http_header_check",),
        policy_version=policy.policy_version,
        provenance=prov,
        component="auth",
    )

    ev_billing = store.record_evidence(
        EvidenceItem(
            evidence_id="ev_billing_01",
            experiment_id=exp1.experiment_id,
            asset_id=asset_billing.asset_id,
            asset_state_version_id=state_billing.state_version_id,
            target_state_version=1,
            source="synthetic-http-probe",
            tool_version="probe-v1.0.0",
            evidence_type="http_header_check",
            component="billing",
            payload={"status_code": 200, "header_name": "X-Frame-Options", "header_present": False},
            provenance=prov,
        )
    )
    ev_other_exp = store.record_evidence(
        EvidenceItem(
            evidence_id="ev_exp2_auth",
            experiment_id=exp2.experiment_id,
            asset_id=asset_auth.asset_id,
            asset_state_version_id=_state_auth.state_version_id,
            target_state_version=1,
            source="synthetic-http-probe",
            tool_version="probe-v1.0.0",
            evidence_type="http_header_check",
            component="auth",
            payload={"status_code": 200, "header_name": "X-Frame-Options", "header_present": False},
            provenance=prov,
        )
    )

    # Pool verification excludes billing.lab and exp_002 evidence -> INCONCLUSIVE.
    pool_result = store.verify_claim(claim_auth.claim_id)
    assert pool_result.outcome == VerificationOutcome.INCONCLUSIVE
    assert pool_result.reason_code == VerificationReasonCode.MISSING_EVIDENCE
    assert asset_billing.asset_id in pool_result.rationale

    # Explicit binding returns REJECTED with exact identity reason codes.
    cross_asset_res = store.verify_claim(
        claim_auth.claim_id, candidate_evidence_ids=[ev_billing.evidence_id]
    )
    assert cross_asset_res.outcome == VerificationOutcome.REJECTED
    assert cross_asset_res.reason_code == VerificationReasonCode.CROSS_ASSET_EVIDENCE

    cross_exp_res = store.verify_claim(
        claim_auth.claim_id, candidate_evidence_ids=[ev_other_exp.evidence_id]
    )
    assert cross_exp_res.outcome == VerificationOutcome.REJECTED
    assert cross_exp_res.reason_code == VerificationReasonCode.CROSS_EXPERIMENT_EVIDENCE


def test_legacy_unversioned_db_raises_migration_error(tmp_path: Path) -> None:
    legacy_db = tmp_path / "legacy.db"
    conn = sqlite3.connect(legacy_db)
    conn.execute("CREATE TABLE state_epochs (epoch_id TEXT PRIMARY KEY);")
    conn.commit()
    conn.close()

    with pytest.raises(MigrationError):
        VeritasStore(legacy_db)
