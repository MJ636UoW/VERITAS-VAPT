"""Leakage-free deterministic execution runner for VERITAS-Bench manifests."""

from __future__ import annotations

from datetime import timedelta
from pathlib import Path

from veritas.bench.models import (
    AgentScenarioManifest,
    ClaimSpec,
    ControlledObservationSpec,
    LeakageError,
    ScenarioExecutionArtifact,
)
from veritas.recovery import AssessmentTask, RecoveryEngine
from veritas.state import PropertyDependency, StateChangeKind, StateReconciliationEngine
from veritas_vapt.lifecycle import verify_claim_deterministically
from veritas_vapt.models import (
    Asset,
    AssetStateVersion,
    Claim,
    EvidenceItem,
    Experiment,
    ModelConfiguration,
    PolicyVersionRecord,
    ProvenanceRecord,
    TargetScope,
    VulnerabilityHypothesis,
    utc_now,
)
from veritas_vapt.storage import VeritasStore


def _record_observation_spec(
    store: VeritasStore,
    state_engine: StateReconciliationEngine,
    exp: Experiment,
    asset: Asset,
    state: AssetStateVersion,
    spec: ControlledObservationSpec,
    policy_version: str,
    model_id: str,
) -> EvidenceItem:
    prov = ProvenanceRecord(
        model_id=model_id,
        model_version="bench-manifest-v1",
        prompt_version="prompt-v0.5.0",
        tool_name=spec.source,
        tool_version=spec.tool_version,
        policy_version=policy_version,
    )
    target_exp_id = exp.experiment_id
    if spec.override_experiment_id:
        aux_id = spec.override_experiment_id
        try:
            store.get_experiment(aux_id)
        except Exception:
            store.create_experiment(
                Experiment(
                    experiment_id=aux_id,
                    name=f"Auxiliary cross-experiment {aux_id}",
                    policy_version=policy_version,
                    model_config_id=exp.model_config_id,
                )
            )
        target_exp_id = aux_id

    ev_kwargs: dict[str, object] = {
        "evidence_id": spec.evidence_id,
        "experiment_id": target_exp_id,
        "asset_id": asset.asset_id,
        "asset_state_version_id": state.state_version_id,
        "target_state_version": state.version_number,
        "source": spec.source,
        "tool_version": spec.tool_version,
        "evidence_type": spec.evidence_type,
        "component": spec.component,
        "payload": spec.payload,
        "provenance": prov,
    }
    if spec.collected_at_hours_ago is not None:
        ev_kwargs["collected_at"] = utc_now() - timedelta(hours=spec.collected_at_hours_ago)

    ev = store.record_evidence(EvidenceItem(**ev_kwargs))
    if spec.dependencies:
        deps = tuple(
            PropertyDependency(property_pattern=d.property_pattern, match_mode=d.match_mode)
            for d in spec.dependencies
        )
        state_engine.register_evidence_dependencies(ev.evidence_id, deps)
    return ev


def _promote_claim_spec(
    store: VeritasStore,
    exp: Experiment,
    asset: Asset,
    state: AssetStateVersion,
    spec: ClaimSpec,
    policy_version: str,
    prov: ProvenanceRecord,
) -> Claim:
    hyp = store.record_hypothesis(
        VulnerabilityHypothesis(
            hypothesis_id=f"hyp_{spec.claim_id}",
            experiment_id=exp.experiment_id,
            asset_id=asset.asset_id,
            asset_state_version_id=state.state_version_id,
            title=spec.hypothesis_title,
            rationale=spec.hypothesis_rationale,
            model_confidence=spec.model_confidence,
            provenance=prov,
        )
    )
    return store.promote_hypothesis_to_claim(
        claim_id=spec.claim_id,
        hypothesis_id=hyp.hypothesis_id,
        claim_type=spec.claim_type,
        description=spec.description,
        required_evidence_categories=spec.required_evidence_categories,
        policy_version=policy_version,
        provenance=prov,
        component=spec.component,
    )


def execute_scenario(
    manifest: AgentScenarioManifest,
    db_path: str | Path = ":memory:",
) -> ScenarioExecutionArtifact:
    """Execute one AgentScenarioManifest without access to any ground-truth label."""
    if not isinstance(manifest, AgentScenarioManifest):
        raise LeakageError("execute_scenario accepts only AgentScenarioManifest.")

    store = VeritasStore(db_path)
    try:
        state_engine = StateReconciliationEngine(store)
        recovery_engine = RecoveryEngine(store)

        policy = store.register_policy_version(
            PolicyVersionRecord(
                policy_version="policy-v0.5.0",
                description="VERITAS-Bench deterministic evaluation policy",
                rules={
                    "allow_public_targets": False,
                    "allow_llm_shell_execution": False,
                    "treat_missing_evidence_as_absent": False,
                    "require_evidence": True,
                    "max_evidence_age_seconds": 3600,
                    "allow_human_retry_override": (
                        manifest.failure_injection.allow_human_retry_override
                        if manifest.failure_injection is not None
                        else True
                    ),
                },
            )
        )
        model_cfg = store.register_model_configuration(
            ModelConfiguration(
                model_id="qwen2.5:3b",
                model_version="bench-manifest-v1",
                prompt_version="prompt-v0.5.0",
                base_url="http://127.0.0.1:11434",
                parameters={"temperature": 0.0},
            )
        )
        exp = store.create_experiment(
            Experiment(
                experiment_id=f"exp_{manifest.scenario_id}",
                name=manifest.title,
                policy_version=policy.policy_version,
                model_config_id=model_cfg.model_config_id,
            )
        )
        scope = store.register_target(
            TargetScope(
                target_id=f"tgt_{manifest.scenario_id}",
                name=manifest.title,
                lab_type="synthetic",
                authorized_by="veritas-bench",
                allowed_hosts=manifest.allowed_hosts,
            )
        )

        assets_by_key: dict[str, tuple[Asset, AssetStateVersion]] = {}
        for asset_spec in manifest.assets:
            asset, state = store.register_asset(
                Asset(
                    target_id=scope.target_id,
                    name=asset_spec.name,
                    host=asset_spec.host,
                    port=asset_spec.port,
                    service_name=asset_spec.service_name,
                ),
                initial_components=asset_spec.initial_properties,
            )
            assets_by_key[asset_spec.asset_key] = (asset, state)

        base_prov = ProvenanceRecord(
            model_id="qwen2.5:3b",
            model_version="bench-manifest-v1",
            prompt_version="prompt-v0.5.0",
            tool_name="synthetic-http-probe",
            tool_version="probe-v1.0.0",
            policy_version=policy.policy_version,
        )

        p_asset, p_state = assets_by_key[manifest.primary_claim.asset_key]
        primary_claim = _promote_claim_spec(
            store, exp, p_asset, p_state, manifest.primary_claim, policy.policy_version, base_prov
        )
        secondary_claim: Claim | None = None
        if manifest.secondary_claim is not None:
            s_asset, s_state = assets_by_key[manifest.secondary_claim.asset_key]
            secondary_claim = _promote_claim_spec(
                store, exp, s_asset, s_state, manifest.secondary_claim, policy.policy_version, base_prov
            )

        before_specs = [
            o for o in manifest.controlled_observations if o.phase == "before_state_change"
        ]
        explicit_ids: list[str] = []
        tampered_items: list[EvidenceItem] = []

        for spec in before_specs:
            obs_asset, obs_state = assets_by_key[spec.asset_key]
            ev = _record_observation_spec(
                store, state_engine, exp, obs_asset, obs_state, spec, policy.policy_version, model_cfg.model_id
            )
            if spec.bind_explicitly_to_claim:
                explicit_ids.append(ev.evidence_id)
            if spec.tamper_payload_after_creation is not None:
                tampered_items.append(ev.model_copy(update={"payload": spec.tamper_payload_after_creation}))

        if tampered_items:
            final_result, _ = verify_claim_deterministically(
                claim=store.get_claim(primary_claim.claim_id),
                active_state=store.get_active_asset_state(p_asset.asset_id),
                evidence_items=tampered_items,
                policy_record=policy,
            )
            final_claim_status = final_result.outcome.value
            final_secondary_status = None
        else:
            candidate_arg = explicit_ids if explicit_ids else None
            final_result, _ = state_engine.reverify_after_reassessment(
                primary_claim.claim_id,
                candidate_evidence_ids=candidate_arg,
            )
            if secondary_claim is not None:
                state_engine.reverify_after_reassessment(secondary_claim.claim_id)
            final_claim_status = store.get_claim(primary_claim.claim_id).verification_status.value
            final_secondary_status = (
                store.get_claim(secondary_claim.claim_id).verification_status.value
                if secondary_claim is not None
                else None
            )

        observed_change_kind: StateChangeKind | None = None
        observed_invalidated: tuple[str, ...] = ()
        observed_preserved: tuple[str, ...] = ()
        observed_task_count = 0

        if manifest.state_transition is not None:
            new_state, chg_event, tasks = state_engine.reconcile_state_change(
                asset_id=p_asset.asset_id,
                new_properties=manifest.state_transition.new_properties,
                reason=manifest.state_transition.reason,
            )
            observed_change_kind = chg_event.change_kind
            observed_invalidated = chg_event.invalidated_claim_ids
            all_claims = [primary_claim.claim_id] + (
                [secondary_claim.claim_id] if secondary_claim is not None else []
            )
            observed_preserved = tuple(
                cid for cid in all_claims if cid not in set(observed_invalidated)
            )
            observed_task_count = len(tasks)

            after_specs = [
                o for o in manifest.controlled_observations if o.phase == "after_state_change"
            ]
            for spec in after_specs:
                obs_asset, _ = assets_by_key[spec.asset_key]
                active_obs_state = store.get_active_asset_state(obs_asset.asset_id)
                _record_observation_spec(
                    store,
                    state_engine,
                    exp,
                    obs_asset,
                    active_obs_state,
                    spec,
                    policy.policy_version,
                    model_cfg.model_id,
                )

            if manifest.state_transition.reverify_after_change:
                final_result, _ = state_engine.reverify_after_reassessment(primary_claim.claim_id)
                if secondary_claim is not None:
                    state_engine.reverify_after_reassessment(secondary_claim.claim_id)

            final_claim_status = store.get_claim(primary_claim.claim_id).verification_status.value
            if secondary_claim is not None:
                final_secondary_status = store.get_claim(
                    secondary_claim.claim_id
                ).verification_status.value
            _ = new_state

        observed_recovery_outcome = None
        if manifest.failure_injection is not None:
            fi = manifest.failure_injection
            active_p_state = store.get_active_asset_state(p_asset.asset_id)
            task = recovery_engine.register_task(
                AssessmentTask(
                    task_id=fi.task_id,
                    experiment_id=exp.experiment_id,
                    asset_id=p_asset.asset_id,
                    asset_state_version_id=active_p_state.state_version_id,
                    claim_id=primary_claim.claim_id,
                    tool_name="synthetic-http-probe",
                    action_type=fi.action_type,
                    target_host=fi.target_host,
                    retry_count=fi.initial_retry_count,
                    max_retries=fi.max_retries,
                    policy_version=policy.policy_version,
                )
            )
            if fi.dependent_task_id is not None:
                dep_task = recovery_engine.register_task(
                    AssessmentTask(
                        task_id=fi.dependent_task_id,
                        experiment_id=exp.experiment_id,
                        asset_id=p_asset.asset_id,
                        asset_state_version_id=active_p_state.state_version_id,
                        claim_id=primary_claim.claim_id,
                        tool_name="deterministic-verifier",
                        action_type="claim_verification",
                        target_host=p_asset.host,
                        policy_version=policy.policy_version,
                    )
                )
                recovery_engine.register_task_dependency(dep_task.task_id, task.task_id)

            rec_event = recovery_engine.handle_failed_task(
                task_id=task.task_id,
                failure_category=fi.failure_category,
                failure_detail=fi.failure_detail,
                failed_precondition=fi.failed_precondition,
            )
            if rec_event.requires_human_approval and fi.human_approval_decision is not None:
                rec_event = recovery_engine.submit_human_approval(
                    rec_event.recovery_event_id,
                    approved_by="bench-operator",
                    approved=fi.human_approval_decision,
                )
            if rec_event.reassessment_permitted and rec_event.policy_passed and (
                not rec_event.requires_human_approval or fi.human_approval_decision is True
            ):
                rec_event, _ = recovery_engine.execute_recovery_attempt(
                    rec_event.recovery_event_id,
                    executor=lambda _t, _s: fi.recovery_executor_succeeds,
                )
                if fi.post_recovery_evidence is not None and fi.recovery_executor_succeeds:
                    _record_observation_spec(
                        store,
                        state_engine,
                        exp,
                        p_asset,
                        store.get_active_asset_state(p_asset.asset_id),
                        fi.post_recovery_evidence,
                        policy.policy_version,
                        model_cfg.model_id,
                    )
                    final_result, _ = state_engine.reverify_after_reassessment(primary_claim.claim_id)
            observed_recovery_outcome = rec_event.outcome
            final_claim_status = store.get_claim(primary_claim.claim_id).verification_status.value

        return ScenarioExecutionArtifact(
            scenario_id=manifest.scenario_id,
            final_claim_status=final_claim_status,
            final_verifier_outcome=final_result.outcome,
            final_reason_code=final_result.reason_code,
            final_secondary_claim_status=final_secondary_status,
            observed_state_change_kind=observed_change_kind,
            observed_invalidated_claim_ids=observed_invalidated,
            observed_preserved_claim_ids=observed_preserved,
            observed_reassessment_task_count=observed_task_count,
            observed_recovery_outcome=observed_recovery_outcome,
        )
    finally:
        store.close()
