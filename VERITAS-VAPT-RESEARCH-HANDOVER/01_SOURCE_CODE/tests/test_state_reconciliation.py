"""Controlled scenario tests for the VERITAS-VAPT state reconciliation engine."""

from __future__ import annotations

from pathlib import Path

import pytest

from veritas.state import (
    DependencyMatchMode,
    PropertyDependency,
    ReassessmentStatus,
    StateChangeKind,
    StateReconciliationEngine,
)
from veritas_vapt.errors import ScopePolicyError
from veritas_vapt.models import (
    Asset,
    AssetStateVersion,
    Claim,
    ClaimStatus,
    EvidenceItem,
    EvidenceStatus,
    Experiment,
    ModelConfiguration,
    PolicyVersionRecord,
    ProvenanceRecord,
    TargetScope,
    VerificationOutcome,
    VerificationReasonCode,
    VulnerabilityHypothesis,
)
from veritas_vapt.storage import VeritasStore


def _setup_lab(
    tmp_path: Path,
) -> tuple[
    VeritasStore,
    StateReconciliationEngine,
    PolicyVersionRecord,
    Experiment,
    TargetScope,
    Asset,
    AssetStateVersion,
    ProvenanceRecord,
]:
    store = VeritasStore(tmp_path / "reconcile.db")
    engine = StateReconciliationEngine(store)
    policy = store.register_policy_version(
        PolicyVersionRecord(
            policy_version="policy-v0.4.0",
            description="State reconciliation test policy",
            rules={
                "allow_public_targets": False,
                "treat_missing_evidence_as_absent": False,
                "require_evidence": True,
            },
        )
    )
    cfg = store.register_model_configuration(
        ModelConfiguration(
            model_id="llama3.1:8b",
            model_version="sha256:model",
            prompt_version="prompt-v0.4.0",
            base_url="http://127.0.0.1:11434",
            parameters={"temperature": 0.0},
        )
    )
    exp = store.create_experiment(
        Experiment(
            experiment_id="exp_rec",
            name="State Reconciliation Experiment",
            policy_version=policy.policy_version,
            model_config_id=cfg.model_config_id,
        )
    )
    scope = store.register_target(
        TargetScope(
            target_id="tgt_rec",
            name="Synthetic Multi-Property Lab",
            lab_type="synthetic",
            authorized_by="lead",
            allowed_hosts=("app.lab", "app-v2.lab"),
        )
    )
    asset, state1 = store.register_asset(
        Asset(
            target_id=scope.target_id,
            name="Web App",
            host="app.lab",
            port=8080,
            service_name="web-app",
        ),
        initial_components={
            "asset.host": "app.lab",
            "asset.port": "8080",
            "asset.service_name": "web-app",
            "service.auth.version": "1.0.0",
            "service.auth.config_hash": "cfg_auth_1",
            "service.billing.version": "2.0.0",
            "service.billing.config_hash": "cfg_bill_1",
            "ui.theme": "light",
        },
    )
    prov = ProvenanceRecord(
        model_id=cfg.model_id,
        model_version=cfg.model_version,
        prompt_version=cfg.prompt_version,
        tool_name="synthetic-http-probe",
        tool_version="probe-v1.0.0",
        policy_version=policy.policy_version,
    )
    return store, engine, policy, exp, scope, asset, state1, prov


def _make_verified_claim(
    store: VeritasStore,
    engine: StateReconciliationEngine,
    exp: Experiment,
    policy: PolicyVersionRecord,
    asset: Asset,
    state: AssetStateVersion,
    prov: ProvenanceRecord,
    cid: str,
    claim_type: str,
    evidence_type: str,
    payload: dict[str, object],
    deps: tuple[PropertyDependency, ...],
    component: str | None = None,
) -> tuple[Claim, EvidenceItem]:
    hyp = store.record_hypothesis(
        VulnerabilityHypothesis(
            hypothesis_id=f"hyp_{cid}",
            experiment_id=exp.experiment_id,
            asset_id=asset.asset_id,
            asset_state_version_id=state.state_version_id,
            title=f"Hyp {cid}",
            rationale="Controlled scenario",
            model_confidence=0.90,
            provenance=prov,
        )
    )
    claim = store.promote_hypothesis_to_claim(
        claim_id=f"clm_{cid}",
        hypothesis_id=hyp.hypothesis_id,
        claim_type=claim_type,
        description=f"Claim {cid}",
        required_evidence_categories=(evidence_type,),
        policy_version=policy.policy_version,
        provenance=prov,
        component=component,
    )
    ev = store.record_evidence(
        EvidenceItem(
            evidence_id=f"ev_{cid}",
            experiment_id=exp.experiment_id,
            asset_id=asset.asset_id,
            asset_state_version_id=state.state_version_id,
            target_state_version=state.version_number,
            source="synthetic-http-probe",
            tool_version="probe-v1.0.0",
            evidence_type=evidence_type,
            component=component,
            payload=payload,
            provenance=prov,
        )
    )
    engine.register_evidence_dependencies(ev.evidence_id, deps)
    res, _tasks = engine.reverify_after_reassessment(claim.claim_id)
    assert res.outcome == VerificationOutcome.VERIFIED
    return store.get_claim(claim.claim_id), ev


def test_scenario_no_target_change(tmp_path: Path) -> None:
    store, engine, policy, exp, _scope, asset, state1, prov = _setup_lab(tmp_path)
    claim_auth, ev_auth = _make_verified_claim(
        store,
        engine,
        exp,
        policy,
        asset,
        state1,
        prov,
        cid="auth_hdr",
        claim_type="missing_security_header",
        evidence_type="http_header_check",
        payload={"status_code": 200, "header_name": "CSP", "header_present": False},
        deps=(PropertyDependency(property_pattern="service.auth.config_hash"),),
    )

    state_after, event, tasks = engine.reconcile_state_change(
        asset_id=asset.asset_id,
        new_properties=dict(state1.components),
        reason="Periodic state poll confirmed no changes",
    )
    assert state_after.state_version_id == state1.state_version_id
    assert state_after.version_number == 1
    assert event.change_kind == StateChangeKind.NO_CHANGE
    assert event.property_diffs == ()
    assert event.affected_evidence_ids == ()
    assert event.invalidated_claim_ids == ()
    assert tasks == ()
    assert store.get_claim(claim_auth.claim_id).verification_status == ClaimStatus.VERIFIED
    assert {e.evidence_id: e.status for e in store.list_evidence(asset.asset_id)}[
        ev_auth.evidence_id
    ] == EvidenceStatus.VALID


def test_scenarios_relevant_and_unrelated_configuration_change(tmp_path: Path) -> None:
    store, engine, policy, exp, _scope, asset, state1, prov = _setup_lab(tmp_path)

    claim_auth, ev_auth = _make_verified_claim(
        store,
        engine,
        exp,
        policy,
        asset,
        state1,
        prov,
        cid="auth_cfg",
        claim_type="missing_security_header",
        evidence_type="http_header_check",
        payload={"status_code": 200, "header_name": "CSP", "header_present": False},
        deps=(PropertyDependency(property_pattern="service.auth.config_hash"),),
    )
    claim_ui, ev_ui = _make_verified_claim(
        store,
        engine,
        exp,
        policy,
        asset,
        state1,
        prov,
        cid="ui_cookie",
        claim_type="insecure_cookie",
        evidence_type="cookie_flag_check",
        payload={"cookie_name": "theme_pref", "http_only": False, "secure": True},
        deps=(PropertyDependency(property_pattern="ui.theme"),),
    )

    # Scenario: Unrelated configuration change (ui.theme changes -> auth config claim stays VERIFIED).
    props_v2 = dict(state1.components)
    props_v2["ui.theme"] = "dark"
    state2, event2, tasks2 = engine.reconcile_state_change(
        asset_id=asset.asset_id,
        new_properties=props_v2,
        reason="Updated UI theme from light to dark",
    )
    assert state2.version_number == 2
    assert event2.change_kind == StateChangeKind.CONFIGURATION_CHANGE
    assert event2.affected_evidence_ids == (ev_ui.evidence_id,)
    assert event2.invalidated_claim_ids == (claim_ui.claim_id,)
    assert len(tasks2) == 1
    assert tasks2[0].claim_id == claim_ui.claim_id
    assert tasks2[0].affected_property_keys == ("ui.theme",)
    assert store.get_claim(claim_auth.claim_id).verification_status == ClaimStatus.VERIFIED
    assert store.get_claim(claim_ui.claim_id).verification_status == ClaimStatus.STALE

    # Re-verifying unrelated auth claim in state2 still passes without new evidence!
    recheck_auth, _ = engine.reverify_after_reassessment(claim_auth.claim_id)
    assert recheck_auth.outcome == VerificationOutcome.VERIFIED

    # Scenario: Relevant configuration change (service.auth.config_hash changes).
    props_v3 = dict(props_v2)
    props_v3["service.auth.config_hash"] = "cfg_auth_2"
    state3, event3, tasks3 = engine.reconcile_state_change(
        asset_id=asset.asset_id,
        new_properties=props_v3,
        reason="Updated auth reverse proxy security headers config",
    )
    assert state3.version_number == 3
    assert event3.change_kind == StateChangeKind.CONFIGURATION_CHANGE
    assert event3.affected_evidence_ids == (ev_auth.evidence_id,)
    assert event3.invalidated_claim_ids == (claim_auth.claim_id,)
    assert len(tasks3) == 1
    assert tasks3[0].claim_id == claim_auth.claim_id
    assert tasks3[0].affected_property_keys == ("service.auth.config_hash",)
    assert store.get_claim(claim_auth.claim_id).verification_status == ClaimStatus.STALE


def test_scenario_service_version_change_and_prefix_dependencies(tmp_path: Path) -> None:
    store, engine, policy, exp, _scope, asset, state1, prov = _setup_lab(tmp_path)

    claim_auth, ev_auth = _make_verified_claim(
        store,
        engine,
        exp,
        policy,
        asset,
        state1,
        prov,
        cid="auth_dbg",
        claim_type="exposed_debug_endpoint",
        evidence_type="endpoint_probe",
        payload={
            "path": "/auth/debug",
            "status_code": 200,
            "auth_required": False,
            "sensitive_body_observed": True,
        },
        deps=(
            PropertyDependency(
                property_pattern="service.auth.",
                match_mode=DependencyMatchMode.PREFIX,
            ),
        ),
    )
    claim_bill, ev_bill = _make_verified_claim(
        store,
        engine,
        exp,
        policy,
        asset,
        state1,
        prov,
        cid="bill_ck",
        claim_type="insecure_cookie",
        evidence_type="cookie_flag_check",
        payload={"cookie_name": "bill_sid", "http_only": False, "secure": False},
        deps=(
            PropertyDependency(
                property_pattern="service.billing.",
                match_mode=DependencyMatchMode.PREFIX,
            ),
        ),
    )

    props_v2 = dict(state1.components)
    props_v2["service.auth.version"] = "1.0.1"
    state2, event, tasks = engine.reconcile_state_change(
        asset_id=asset.asset_id,
        new_properties=props_v2,
        reason="Upgraded auth service to 1.0.1",
    )
    assert state2.version_number == 2
    assert event.change_kind == StateChangeKind.SERVICE_VERSION_CHANGE
    assert event.affected_evidence_ids == (ev_auth.evidence_id,)
    assert event.invalidated_claim_ids == (claim_auth.claim_id,)
    assert len(tasks) == 1
    assert tasks[0].affected_property_keys == ("service.auth.version",)
    assert store.get_claim(claim_auth.claim_id).verification_status == ClaimStatus.STALE
    assert store.get_claim(claim_bill.claim_id).verification_status == ClaimStatus.VERIFIED
    assert {e.evidence_id: e.status for e in store.list_evidence(asset.asset_id)}[
        ev_bill.evidence_id
    ] == EvidenceStatus.VALID


def test_scenario_asset_identity_change(tmp_path: Path) -> None:
    store, engine, policy, exp, _scope, asset, state1, prov = _setup_lab(tmp_path)

    claim_auth, ev_auth = _make_verified_claim(
        store,
        engine,
        exp,
        policy,
        asset,
        state1,
        prov,
        cid="id_hdr",
        claim_type="missing_security_header",
        evidence_type="http_header_check",
        payload={"status_code": 200, "header_name": "HSTS", "header_present": False},
        deps=(PropertyDependency(property_pattern="service.auth.config_hash"),),
    )

    # Unauthorized host identity change must be rejected by ScopePolicyError.
    with pytest.raises(ScopePolicyError):
        engine.reconcile_asset_identity_change(
            asset_id=asset.asset_id,
            new_host="outside.example.com",
            reason="Unauthorized move",
        )

    updated_asset, state2, event, tasks = engine.reconcile_asset_identity_change(
        asset_id=asset.asset_id,
        new_host="app-v2.lab",
        new_port=8443,
        reason="Migrated web-app to new authorized host and TLS port",
    )
    assert updated_asset.host == "app-v2.lab"
    assert updated_asset.port == 8443
    assert state2.version_number == 2
    assert event.change_kind == StateChangeKind.ASSET_IDENTITY_CHANGE
    assert event.affected_evidence_ids == (ev_auth.evidence_id,)
    assert event.invalidated_claim_ids == (claim_auth.claim_id,)
    assert len(tasks) == 1
    assert set(tasks[0].affected_property_keys) == {"asset.host", "asset.port"}
    assert store.get_claim(claim_auth.claim_id).verification_status == ClaimStatus.STALE


def test_scenarios_before_after_evidence_and_conflicting_observations(
    tmp_path: Path,
) -> None:
    store, engine, policy, exp, _scope, asset, state1, prov = _setup_lab(tmp_path)

    # Evidence collected BEFORE the change.
    claim, ev_before = _make_verified_claim(
        store,
        engine,
        exp,
        policy,
        asset,
        state1,
        prov,
        cid="hdr_lifecycle",
        claim_type="missing_security_header",
        evidence_type="http_header_check",
        payload={"status_code": 200, "header_name": "X-Frame-Options", "header_present": False},
        deps=(PropertyDependency(property_pattern="service.auth.config_hash"),),
    )

    # State changes -> pre-change evidence preserved as STALE, task created.
    props_v2 = dict(state1.components)
    props_v2["service.auth.config_hash"] = "cfg_auth_patched"
    state2, event2, tasks = engine.reconcile_state_change(
        asset_id=asset.asset_id,
        new_properties=props_v2,
        reason="Applied X-Frame-Options patch in auth config",
    )
    assert len(tasks) == 1
    assert tasks[0].status == ReassessmentStatus.PENDING
    assert store.get_claim(claim.claim_id).verification_status == ClaimStatus.STALE

    # Historical evidence is preserved intact in SQLite.
    ev_history = {e.evidence_id: e for e in store.list_evidence(asset.asset_id)}
    assert ev_history[ev_before.evidence_id].status == EvidenceStatus.STALE
    assert ev_history[ev_before.evidence_id].payload["header_present"] is False

    # Conflicting observations collected AFTER the change (one positive, one negative).
    ev_after_pos = store.record_evidence(
        EvidenceItem(
            evidence_id="ev_after_pos",
            experiment_id=exp.experiment_id,
            asset_id=asset.asset_id,
            asset_state_version_id=state2.state_version_id,
            target_state_version=2,
            source="synthetic-http-probe",
            tool_version="probe-v1.0.0",
            evidence_type="http_header_check",
            payload={"status_code": 200, "header_name": "X-Frame-Options", "header_present": False},
            provenance=prov,
        )
    )
    ev_after_neg = store.record_evidence(
        EvidenceItem(
            evidence_id="ev_after_neg",
            experiment_id=exp.experiment_id,
            asset_id=asset.asset_id,
            asset_state_version_id=state2.state_version_id,
            target_state_version=2,
            source="synthetic-http-probe",
            tool_version="probe-v1.0.0",
            evidence_type="http_header_check",
            payload={"status_code": 200, "header_name": "X-Frame-Options", "header_present": True},
            provenance=prov,
        )
    )

    # Re-verification detects conflict -> REJECTED (DIRECT_CONTRADICTION) and closes task.
    conflict_res, updated_tasks = engine.reverify_after_reassessment(claim.claim_id)
    assert conflict_res.outcome == VerificationOutcome.REJECTED
    assert conflict_res.reason_code == VerificationReasonCode.DIRECT_CONTRADICTION
    assert conflict_res.supporting_evidence_ids == (ev_after_pos.evidence_id,)
    assert conflict_res.contradictory_evidence_ids == (ev_after_neg.evidence_id,)
    assert len(store.list_contradictions(claim.claim_id)) == 1
    assert updated_tasks[0].status == ReassessmentStatus.COMPLETED
    assert updated_tasks[0].resulting_verification_id == conflict_res.verification_id

    # Clean post-change reassessment on a second claim (confirmed still vulnerable after state3).
    claim_reconfirm, _ = _make_verified_claim(
        store,
        engine,
        exp,
        policy,
        asset,
        state2,
        prov,
        cid="dbg_reconfirm",
        claim_type="exposed_debug_endpoint",
        evidence_type="endpoint_probe",
        payload={
            "path": "/debug",
            "status_code": 200,
            "auth_required": False,
            "sensitive_body_observed": True,
        },
        deps=(PropertyDependency(property_pattern="service.auth.config_hash"),),
    )
    props_v3 = dict(props_v2)
    props_v3["service.auth.config_hash"] = "cfg_auth_3"
    state3, _, tasks3 = engine.reconcile_state_change(
        asset_id=asset.asset_id,
        new_properties=props_v3,
        reason="Rotated auth TLS config",
    )
    assert len(tasks3) == 1
    ev_after_clean = store.record_evidence(
        EvidenceItem(
            evidence_id="ev_after_clean",
            experiment_id=exp.experiment_id,
            asset_id=asset.asset_id,
            asset_state_version_id=state3.state_version_id,
            target_state_version=3,
            source="synthetic-http-probe",
            tool_version="probe-v1.0.0",
            evidence_type="endpoint_probe",
            payload={
                "path": "/debug",
                "status_code": 200,
                "auth_required": False,
                "sensitive_body_observed": True,
            },
            provenance=prov,
        )
    )
    reverified, done_tasks = engine.reverify_after_reassessment(claim_reconfirm.claim_id)
    assert reverified.outcome == VerificationOutcome.VERIFIED
    assert reverified.supporting_evidence_ids == (ev_after_clean.evidence_id,)
    assert done_tasks[0].status == ReassessmentStatus.COMPLETED
    assert len(engine.list_state_change_events(asset.asset_id)) == 2
    assert len(engine.list_reassessment_tasks(asset.asset_id, ReassessmentStatus.COMPLETED)) == 2
    assert event2.change_event_id
