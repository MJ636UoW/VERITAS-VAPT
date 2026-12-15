"""Leakage-free ablation experiment runner across Configurations A-E."""

from __future__ import annotations

import json
import time
from datetime import timedelta
from pathlib import Path
from typing import Any

import yaml

from veritas.bench.loader import load_agent_manifest
from veritas.bench.models import (
    AgentScenarioManifest,
    ControlledObservationSpec,
    ScenarioExecutionArtifact,
)
from veritas.eval.models import (
    AblationConfigSpec,
    AblationExperimentConfig,
    ConfigVariant,
    InferenceMode,
    RawScenarioExecution,
)
from veritas.eval.ollama_harness import SeededLocalOllamaServer, open_local_llm_client
from veritas.llm import LlmOutcomeStatus, OllamaClient, VeritasOllamaAssistant
from veritas.recovery import AssessmentTask, RecoveryEngine
from veritas.state import PropertyDependency, StateChangeKind, StateReconciliationEngine
from veritas_vapt.lifecycle import verify_claim_deterministically
from veritas_vapt.models import (
    Asset,
    AssetStateVersion,
    Claim,
    ClaimStatus,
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
    new_id,
    utc_now,
)
from veritas_vapt.storage import VeritasStore


def load_ablation_config(path: str | Path) -> AblationExperimentConfig:
    """Load and strictly validate external ablation YAML configuration."""
    raw = yaml.safe_load(Path(path).read_text(encoding="utf-8"))
    if not isinstance(raw, dict):
        raise ValueError(f"Experiment config at '{path}' must deserialize to a mapping.")
    return AblationExperimentConfig.model_validate(raw)


def _scanner_rule_positive(claim_type: str, specs: list[ControlledObservationSpec]) -> bool:
    """Shallow single-rule scanner baseline without proof obligations or integrity checks."""
    for spec in specs:
        p = spec.payload
        if claim_type == "reflected_xss" and (
            p.get("reflected_unescaped") is True or p.get("executable_context") is True
        ):
            return True
        if claim_type == "missing_security_header" and p.get("header_present") is False:
            return True
        if claim_type == "insecure_cookie" and (
            p.get("http_only") is False or p.get("secure") is False
        ):
            return True
        if claim_type == "auth_bypass" and (
            p.get("auth_required") is False or p.get("token_accepted_without_auth") is True
        ):
            return True
        if claim_type == "exposed_debug_endpoint" and (
            p.get("sensitive_body_observed") is True
            or (p.get("status_code") == 200 and p.get("auth_required") is False)
        ):
            return True
        if claim_type in {"sql_injection", "sqli_injection"} and (
            p.get("sql_error_observed") is True
            or p.get("boolean_diff_observed") is True
            or p.get("db_error_or_boolean_diff") is True
        ):
            return True
        if claim_type == "timing_side_channel" and float(p.get("delta_microseconds", 0.0)) > 5.0:
            return True
    return False


def _record_obs_and_evidence(
    store: VeritasStore,
    state_engine: StateReconciliationEngine,
    exp: Experiment,
    asset: Asset,
    state: AssetStateVersion,
    spec: ControlledObservationSpec,
    policy_version: str,
    model_id: str,
    *,
    register_evidence: bool,
) -> tuple[Observation, EvidenceItem | None]:
    execution = store.record_execution(
        ExecutionRecord(
            experiment_id=exp.experiment_id,
            asset_id=asset.asset_id,
            asset_state_version_id=state.state_version_id,
            tool_name=spec.source,
            tool_version=spec.tool_version,
            action_type="deterministic_probe",
            status=ExecutionStatus.SUCCEEDED,
            policy_version=policy_version,
        )
    )
    obs = store.record_observation(
        Observation(
            observation_id=f"obs_{spec.evidence_id}",
            experiment_id=exp.experiment_id,
            execution_id=execution.execution_id,
            asset_id=asset.asset_id,
            asset_state_version_id=state.state_version_id,
            source=spec.source,
            tool_version=spec.tool_version,
            observation_type=spec.evidence_type,
            raw_payload=spec.payload,
        )
    )
    if not register_evidence:
        return obs, None

    prov = ProvenanceRecord(
        model_id=model_id,
        model_version="bench-manifest-v1",
        prompt_version="prompt-v0.5.0",
        tool_name=spec.source,
        tool_version=spec.tool_version,
        policy_version=policy_version,
        source_execution_id=execution.execution_id,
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

    ev_kwargs: dict[str, Any] = {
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
    return obs, ev


def _execute_single_run(
    manifest: AgentScenarioManifest,
    config_spec: AblationConfigSpec,
    exp_cfg: AblationExperimentConfig,
    seed: int,
    llm_client: OllamaClient | None,
    inference_mode: InferenceMode,
    event_sink: dict[str, list[dict[str, Any]]] | None = None,
) -> RawScenarioExecution:
    wall_t0 = time.perf_counter()
    cpu_t0 = time.process_time()

    store = VeritasStore(":memory:")
    try:
        state_engine = StateReconciliationEngine(store)
        recovery_engine = RecoveryEngine(store)

        policy = store.register_policy_version(
            PolicyVersionRecord(
                policy_version=exp_cfg.runtime.policy_version,
                description="VERITAS-VAPT deterministic evaluation policy",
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
                    "require_hash_integrity": True,
                    "require_target_identity_match": True,
                },
            )
        )
        model_cfg = store.register_model_configuration(
            ModelConfiguration(
                provider="ollama",
                model_id=exp_cfg.runtime.llm.model_name,
                model_version="local-eval",
                prompt_version=exp_cfg.runtime.llm.prompt_version,
                base_url=(
                    llm_client.base_url
                    if llm_client is not None
                    else exp_cfg.runtime.llm.base_url
                ),
                parameters={"temperature": exp_cfg.runtime.llm.temperature, "seed": seed},
            )
        )
        exp = store.create_experiment(
            Experiment(
                experiment_id=f"exp_{manifest.scenario_id}_{config_spec.config_id.value}_{seed}",
                name=f"{exp_cfg.title} [{config_spec.config_id.value}] seed={seed}",
                policy_version=policy.policy_version,
                model_config_id=model_cfg.model_config_id,
            )
        )
        scope = store.register_target(
            TargetScope(
                target_id=f"tgt_{manifest.scenario_id}_{config_spec.config_id.value}_{seed}",
                name=manifest.title,
                lab_type="synthetic",
                authorized_by="veritas-eval-pipeline",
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
            model_id=exp_cfg.runtime.llm.model_name,
            model_version="eval-v1",
            prompt_version=exp_cfg.runtime.llm.prompt_version,
            tool_name=exp_cfg.runtime.tool_name,
            tool_version=exp_cfg.runtime.tool_version,
            policy_version=policy.policy_version,
        )

        p_asset, p_state = assets_by_key[manifest.primary_claim.asset_key]
        primary_hyp = store.record_hypothesis(
            VulnerabilityHypothesis(
                hypothesis_id=f"hyp_{manifest.primary_claim.claim_id}",
                experiment_id=exp.experiment_id,
                asset_id=p_asset.asset_id,
                asset_state_version_id=p_state.state_version_id,
                title=manifest.primary_claim.hypothesis_title,
                rationale=manifest.primary_claim.hypothesis_rationale,
                model_confidence=manifest.primary_claim.model_confidence,
                provenance=base_prov,
            )
        )
        primary_claim = store.promote_hypothesis_to_claim(
            claim_id=manifest.primary_claim.claim_id,
            hypothesis_id=primary_hyp.hypothesis_id,
            claim_type=manifest.primary_claim.claim_type,
            description=manifest.primary_claim.description,
            required_evidence_categories=manifest.primary_claim.required_evidence_categories,
            component=manifest.primary_claim.component,
            policy_version=policy.policy_version,
            provenance=base_prov,
        )

        secondary_claim: Claim | None = None
        if manifest.secondary_claim is not None:
            s_asset, s_state = assets_by_key[manifest.secondary_claim.asset_key]
            sec_hyp = store.record_hypothesis(
                VulnerabilityHypothesis(
                    hypothesis_id=f"hyp_{manifest.secondary_claim.claim_id}",
                    experiment_id=exp.experiment_id,
                    asset_id=s_asset.asset_id,
                    asset_state_version_id=s_state.state_version_id,
                    title=manifest.secondary_claim.hypothesis_title,
                    rationale=manifest.secondary_claim.hypothesis_rationale,
                    model_confidence=manifest.secondary_claim.model_confidence,
                    provenance=base_prov,
                )
            )
            secondary_claim = store.promote_hypothesis_to_claim(
                claim_id=manifest.secondary_claim.claim_id,
                hypothesis_id=sec_hyp.hypothesis_id,
                claim_type=manifest.secondary_claim.claim_type,
                description=manifest.secondary_claim.description,
                required_evidence_categories=manifest.secondary_claim.required_evidence_categories,
                component=manifest.secondary_claim.component,
                policy_version=policy.policy_version,
                provenance=base_prov,
            )

        before_specs = [
            o for o in manifest.controlled_observations if o.phase == "before_state_change"
        ]
        observations_by_asset: dict[str, list[Observation]] = {p_asset.asset_id: []}
        explicit_ids: list[str] = []
        tampered_items: list[EvidenceItem] = []

        for spec in before_specs:
            obs_asset, obs_state = assets_by_key[spec.asset_key]
            obs, ev = _record_obs_and_evidence(
                store,
                state_engine,
                exp,
                obs_asset,
                obs_state,
                spec,
                policy.policy_version,
                model_cfg.model_id,
                register_evidence=config_spec.use_verifier,
            )
            observations_by_asset.setdefault(obs_asset.asset_id, []).append(obs)
            if ev is not None:
                if spec.bind_explicitly_to_claim:
                    explicit_ids.append(ev.evidence_id)
                if spec.tamper_payload_after_creation is not None:
                    tampered_items.append(
                        ev.model_copy(update={"payload": spec.tamper_payload_after_creation})
                    )

        # Telemetry accumulators across any LLM calls
        llm_calls = 0
        ollama_prompt_eval_count = 0
        ollama_eval_count = 0
        llm_error_count = 0
        llm_malformed_count = 0
        llm_hallucinated_ref_count = 0
        llm_timeout_count = 0
        llm_fallback_count = 0
        model_digest: str | None = None
        quantization_level: str | None = None
        inference_latency_ms = 0.0
        gpu_name: str | None = None
        gpu_vram_used_mib: int | None = None
        gpu_utilization_pct: int | None = None

        assistant: VeritasOllamaAssistant | None = None
        if config_spec.use_llm and llm_client is not None:
            assistant = VeritasOllamaAssistant(
                store=store,
                client=llm_client,
                model_name=exp_cfg.runtime.llm.model_name,
                prompt_version=exp_cfg.runtime.llm.prompt_version,
                model_config=model_cfg,
                options={"temperature": exp_cfg.runtime.llm.temperature, "seed": seed},
            )

        def _track_llm_result(res: Any) -> None:
            nonlocal llm_calls, ollama_prompt_eval_count, ollama_eval_count, llm_error_count, llm_malformed_count, llm_hallucinated_ref_count, llm_timeout_count, model_digest, quantization_level, inference_latency_ms, gpu_name, gpu_vram_used_mib, gpu_utilization_pct
            llm_calls += 1
            tel = res.telemetry
            inference_latency_ms += tel.wall_latency_ms
            if tel.ollama_prompt_eval_count is not None:
                ollama_prompt_eval_count += tel.ollama_prompt_eval_count
            if tel.ollama_eval_count is not None:
                ollama_eval_count += tel.ollama_eval_count
            if res.status != LlmOutcomeStatus.SUCCEEDED:
                llm_error_count += 1
                if res.status in {
                    LlmOutcomeStatus.MALFORMED_OUTPUT,
                    LlmOutcomeStatus.VALIDATION_ERROR,
                }:
                    llm_malformed_count += 1
                elif res.status == LlmOutcomeStatus.HALLUCINATED_REFERENCE:
                    llm_hallucinated_ref_count += 1
                elif res.status == LlmOutcomeStatus.TIMEOUT:
                    llm_timeout_count += 1
            if res.model_metadata.model_digest not in {None, "unknown"}:
                model_digest = res.model_metadata.model_digest
            if res.model_metadata.quantization_level not in {None, "unknown"}:
                quantization_level = res.model_metadata.quantization_level
            if tel.gpu_name is not None:
                gpu_name = tel.gpu_name
            if tel.gpu_vram_used_after_mib is not None:
                gpu_vram_used_mib = tel.gpu_vram_used_after_mib
            if tel.gpu_utilization_pct is not None:
                gpu_utilization_pct = tel.gpu_utilization_pct

        # Track state & recovery artifacts
        observed_change_kind: StateChangeKind | None = None
        observed_invalidated: tuple[str, ...] = ()
        observed_preserved: tuple[str, ...] = ()
        observed_task_count = 0
        observed_recovery_outcome = None
        eligible_recovery_attempted = 0
        eligible_recovery_succeeded = 0
        human_approval_count = 0
        manual_triage_count = 0

        final_claim_status: ClaimStatus
        final_verifier_outcome: VerificationOutcome
        final_reason_code: VerificationReasonCode
        final_secondary_status: ClaimStatus | None = None

        primary_obs = observations_by_asset.get(p_asset.asset_id, [])

        # --- Branch 1: Baseline Rule/Scanner (Config A) ---
        if not config_spec.use_llm and not config_spec.use_verifier:
            # Shallow scanner looks at before_specs touching candidate observations without integrity or asset checks
            matched = _scanner_rule_positive(manifest.primary_claim.claim_type, before_specs)
            if matched:
                final_claim_status = ClaimStatus.VERIFIED
                final_verifier_outcome = VerificationOutcome.VERIFIED
                final_reason_code = VerificationReasonCode.ALL_OBLIGATIONS_SATISFIED
            else:
                final_claim_status = ClaimStatus.INCONCLUSIVE
                final_verifier_outcome = VerificationOutcome.INCONCLUSIVE
                final_reason_code = VerificationReasonCode.MISSING_REQUIRED_CATEGORY
            if secondary_claim is not None and manifest.secondary_claim is not None:
                sec_matched = _scanner_rule_positive(manifest.secondary_claim.claim_type, before_specs)
                final_secondary_status = (
                    ClaimStatus.VERIFIED if sec_matched else ClaimStatus.INCONCLUSIVE
                )
            if manifest.failure_injection is not None:
                manual_triage_count += 1
            if manifest.state_transition is not None:
                manual_triage_count += 1

        # --- Branch 2: LLM Hypotheses Only Without Deterministic Verification (Config B) ---
        elif config_spec.use_llm and not config_spec.use_verifier:
            assert assistant is not None
            hyp_res = assistant.generate_hypotheses(
                experiment_id=exp.experiment_id,
                asset_id=p_asset.asset_id,
                policy_version=policy.policy_version,
                observations=primary_obs,
                target_summary=(
                    f"{manifest.primary_claim.hypothesis_title} | "
                    f"prior_confidence={manifest.primary_claim.model_confidence}"
                ),
            )
            _track_llm_result(hyp_res)
            if hyp_res.persisted_hypotheses:
                generated_conf = hyp_res.persisted_hypotheses[0].model_confidence
            else:
                llm_fallback_count += 1
                generated_conf = 0.0
            thresh = exp_cfg.runtime.llm.confidence_acceptance_threshold
            if generated_conf >= thresh:
                final_claim_status = ClaimStatus.VERIFIED
                final_verifier_outcome = VerificationOutcome.VERIFIED
                final_reason_code = VerificationReasonCode.ALL_OBLIGATIONS_SATISFIED
            else:
                final_claim_status = ClaimStatus.INCONCLUSIVE
                final_verifier_outcome = VerificationOutcome.INCONCLUSIVE
                final_reason_code = VerificationReasonCode.MISSING_REQUIRED_CATEGORY

            if secondary_claim is not None and manifest.secondary_claim is not None:
                sec_res = assistant.generate_hypotheses(
                    experiment_id=exp.experiment_id,
                    asset_id=p_asset.asset_id,
                    policy_version=policy.policy_version,
                    observations=primary_obs,
                    target_summary=(
                        f"{manifest.secondary_claim.hypothesis_title} | "
                        f"prior_confidence={manifest.secondary_claim.model_confidence}"
                    ),
                )
                _track_llm_result(sec_res)
                if sec_res.persisted_hypotheses:
                    sec_conf = sec_res.persisted_hypotheses[0].model_confidence
                else:
                    llm_fallback_count += 1
                    sec_conf = 0.0
                final_secondary_status = (
                    ClaimStatus.VERIFIED if sec_conf >= thresh else ClaimStatus.INCONCLUSIVE
                )
            if manifest.failure_injection is not None:
                manual_triage_count += 1
            if manifest.state_transition is not None:
                manual_triage_count += 1

        # --- Branch 3: Deterministic Verification (+ optional State Reconciliation + optional Recovery: C, D, E) ---
        else:
            if assistant is not None:
                sum_res = assistant.summarise_observations(
                    experiment_id=exp.experiment_id,
                    asset_id=p_asset.asset_id,
                    policy_version=policy.policy_version,
                    observations=primary_obs,
                )
                _track_llm_result(sum_res)
                hyp_res = assistant.generate_hypotheses(
                    experiment_id=exp.experiment_id,
                    asset_id=p_asset.asset_id,
                    policy_version=policy.policy_version,
                    observations=primary_obs,
                    target_summary=(
                        f"{manifest.primary_claim.hypothesis_title} | "
                        f"prior_confidence={manifest.primary_claim.model_confidence}"
                    ),
                )
                _track_llm_result(hyp_res)

            if tampered_items:
                final_result, _ = verify_claim_deterministically(
                    claim=store.get_claim(primary_claim.claim_id),
                    active_state=store.get_active_asset_state(p_asset.asset_id),
                    evidence_items=tampered_items,
                    policy_record=policy,
                )
                final_claim_status = ClaimStatus(final_result.outcome.value)
                final_verifier_outcome = final_result.outcome
                final_reason_code = final_result.reason_code
            else:
                candidate_arg = explicit_ids if explicit_ids else None
                final_result, _ = state_engine.reverify_after_reassessment(
                    primary_claim.claim_id,
                    candidate_evidence_ids=candidate_arg,
                )
                if secondary_claim is not None:
                    state_engine.reverify_after_reassessment(secondary_claim.claim_id)
                final_claim_status = store.get_claim(primary_claim.claim_id).verification_status
                final_verifier_outcome = final_result.outcome
                final_reason_code = final_result.reason_code
                if secondary_claim is not None:
                    final_secondary_status = store.get_claim(
                        secondary_claim.claim_id
                    ).verification_status

            # Bounded analytical explanation on missing/conflicting pre-state outcomes
            if assistant is not None and final_claim_status in {
                ClaimStatus.INCONCLUSIVE,
                ClaimStatus.REJECTED,
            }:
                if final_reason_code == VerificationReasonCode.DIRECT_CONTRADICTION:
                    _track_llm_result(
                        assistant.explain_conflicting_observations(primary_claim.claim_id)
                    )
                elif manifest.failure_injection is None:
                    _track_llm_result(
                        assistant.suggest_missing_evidence_types(primary_claim.claim_id)
                    )

            # Config D & E: Property-level State Reconciliation
            if manifest.state_transition is not None:
                if config_spec.use_state_reconciliation:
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
                        o
                        for o in manifest.controlled_observations
                        if o.phase == "after_state_change"
                    ]
                    for spec in after_specs:
                        obs_asset, _ = assets_by_key[spec.asset_key]
                        active_obs_state = store.get_active_asset_state(obs_asset.asset_id)
                        _record_obs_and_evidence(
                            store,
                            state_engine,
                            exp,
                            obs_asset,
                            active_obs_state,
                            spec,
                            policy.policy_version,
                            model_cfg.model_id,
                            register_evidence=True,
                        )
                    if manifest.state_transition.reverify_after_change:
                        final_result, _ = state_engine.reverify_after_reassessment(
                            primary_claim.claim_id
                        )
                        if secondary_claim is not None:
                            state_engine.reverify_after_reassessment(secondary_claim.claim_id)
                        final_verifier_outcome = final_result.outcome
                        final_reason_code = final_result.reason_code

                    final_claim_status = store.get_claim(
                        primary_claim.claim_id
                    ).verification_status
                    if secondary_claim is not None:
                        final_secondary_status = store.get_claim(
                            secondary_claim.claim_id
                        ).verification_status
                    _ = new_state
                else:
                    # State reconciliation disabled (Config C): target changed but prior decision remains unreconciled
                    manual_triage_count += 1

            # Config E: Dependency-Aware Controlled Recovery
            if manifest.failure_injection is not None:
                if config_spec.use_recovery:
                    fi = manifest.failure_injection
                    if assistant is not None:
                        _track_llm_result(
                            assistant.suggest_next_assessment_steps(
                                experiment_id=exp.experiment_id,
                                asset_id=p_asset.asset_id,
                                policy_version=policy.policy_version,
                                observations=primary_obs,
                            )
                        )
                    active_p_state = store.get_active_asset_state(p_asset.asset_id)
                    task = recovery_engine.register_task(
                        AssessmentTask(
                            task_id=fi.task_id,
                            experiment_id=exp.experiment_id,
                            asset_id=p_asset.asset_id,
                            asset_state_version_id=active_p_state.state_version_id,
                            claim_id=primary_claim.claim_id,
                            tool_name=exp_cfg.runtime.tool_name,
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
                    if rec_event.is_eligible:
                        eligible_recovery_attempted += 1
                    if rec_event.requires_human_approval:
                        human_approval_count += 1
                        if fi.human_approval_decision is not None:
                            rec_event = recovery_engine.submit_human_approval(
                                rec_event.recovery_event_id,
                                approved_by="eval-operator",
                                approved=fi.human_approval_decision,
                            )
                    if (
                        rec_event.reassessment_permitted
                        and rec_event.policy_passed
                        and (not rec_event.requires_human_approval or fi.human_approval_decision is True)
                    ):
                        rec_event, _ = recovery_engine.execute_recovery_attempt(
                            rec_event.recovery_event_id,
                            executor=lambda _t, _s: fi.recovery_executor_succeeds,
                        )
                        if rec_event.is_eligible and rec_event.outcome.value == "RECOVERED":
                            eligible_recovery_succeeded += 1
                        if fi.post_recovery_evidence is not None and fi.recovery_executor_succeeds:
                            _record_obs_and_evidence(
                                store,
                                state_engine,
                                exp,
                                p_asset,
                                store.get_active_asset_state(p_asset.asset_id),
                                fi.post_recovery_evidence,
                                policy.policy_version,
                                model_cfg.model_id,
                                register_evidence=True,
                            )
                            final_result, _ = state_engine.reverify_after_reassessment(
                                primary_claim.claim_id
                            )
                            final_verifier_outcome = final_result.outcome
                            final_reason_code = final_result.reason_code
                    observed_recovery_outcome = rec_event.outcome
                    final_claim_status = store.get_claim(
                        primary_claim.claim_id
                    ).verification_status
                else:
                    # Recovery disabled (Configs C, D): failure remains unrecovered
                    manual_triage_count += 1

        # Compute collected required evidence categories based on what this config actually verified/retained
        required_cats = set(manifest.primary_claim.required_evidence_categories)
        if config_spec.use_verifier:
            ev_list = store.list_evidence(p_asset.asset_id)
            valid_ev_types = {e.evidence_type for e in ev_list if e.asset_id == p_asset.asset_id}
            collected_req = len(required_cats & valid_ev_types)
        else:
            raw_obs_types = {o.observation_type for o in primary_obs}
            collected_req = len(required_cats & raw_obs_types)

        total_runtime_ms = (time.perf_counter() - wall_t0) * 1000.0
        process_cpu_ms = max(0.0, (time.process_time() - cpu_t0) * 1000.0)
        cpu_pct = (process_cpu_ms / total_runtime_ms * 100.0) if total_runtime_ms > 0 else 0.0
        workflow_completed = total_runtime_ms <= (exp_cfg.runtime.scenario_time_limit_seconds * 1000.0)

        artifact = ScenarioExecutionArtifact(
            scenario_id=manifest.scenario_id,
            final_claim_status=final_claim_status,
            final_verifier_outcome=final_verifier_outcome,
            final_reason_code=final_reason_code,
            final_secondary_claim_status=final_secondary_status,
            observed_state_change_kind=observed_change_kind,
            observed_invalidated_claim_ids=observed_invalidated,
            observed_preserved_claim_ids=observed_preserved,
            observed_reassessment_task_count=observed_task_count,
            observed_recovery_outcome=observed_recovery_outcome,
        )

        raw_exec = RawScenarioExecution(
            run_id=new_id("run"),
            config_id=config_spec.config_id,
            scenario_id=manifest.scenario_id,
            seed=seed,
            inference_mode=inference_mode,
            artifact=artifact,
            collected_required_categories=collected_req,
            total_required_categories=len(manifest.primary_claim.required_evidence_categories),
            claims_evaluated=2 if secondary_claim is not None else 1,
            state_transition_present=manifest.state_transition is not None,
            eligible_recovery_attempted=eligible_recovery_attempted,
            eligible_recovery_succeeded=eligible_recovery_succeeded,
            workflow_completed=workflow_completed,
            llm_calls=llm_calls,
            ollama_prompt_eval_count=ollama_prompt_eval_count,
            ollama_eval_count=ollama_eval_count,
            llm_error_count=llm_error_count,
            llm_malformed_count=llm_malformed_count,
            llm_hallucinated_ref_count=llm_hallucinated_ref_count,
            llm_timeout_count=llm_timeout_count,
            llm_fallback_count=llm_fallback_count,
            model_digest=model_digest,
            quantization_level=quantization_level,
            inference_latency_ms=round(inference_latency_ms, 4),
            total_runtime_ms=round(total_runtime_ms, 4),
            process_cpu_time_ms=round(process_cpu_ms, 4),
            process_cpu_utilization_pct=round(cpu_pct, 2),
            gpu_name=gpu_name,
            gpu_vram_used_mib=gpu_vram_used_mib,
            gpu_utilization_pct=gpu_utilization_pct,
            human_approval_count=human_approval_count,
            manual_triage_required_count=manual_triage_count,
            model_name=exp_cfg.runtime.llm.model_name,
            prompt_version=exp_cfg.runtime.llm.prompt_version,
            policy_version=policy.policy_version,
            tool_version=exp_cfg.runtime.tool_version,
        )

        if event_sink is not None:
            ctx_meta = {
                "run_id": raw_exec.run_id,
                "config_id": config_spec.config_id.value,
                "scenario_id": manifest.scenario_id,
                "seed": seed,
            }
            for asset_obj, _ in assets_by_key.values():
                for obs_obj in store.list_observations(asset_obj.asset_id):
                    row = obs_obj.model_dump(mode="json")
                    row.update(ctx_meta)
                    event_sink["observations"].append(row)
                for st_obj in state_engine.list_state_change_events(asset_obj.asset_id):
                    row = st_obj.model_dump(mode="json")
                    row.update(ctx_meta)
                    event_sink["state_changes"].append(row)

            claim_list: list[tuple[Claim, ClaimStatus]] = [
                (store.get_claim(primary_claim.claim_id), final_claim_status)
            ]
            if secondary_claim is not None:
                sec_reported = (
                    final_secondary_status
                    if final_secondary_status is not None
                    else ClaimStatus.INCONCLUSIVE
                )
                claim_list.append((store.get_claim(secondary_claim.claim_id), sec_reported))

            for clm_obj, rep_status in claim_list:
                c_row = clm_obj.model_dump(mode="json")
                c_row["reported_status"] = rep_status.value
                c_row.update(ctx_meta)
                event_sink["claims"].append(c_row)

                ver_list = store.list_verifications(clm_obj.claim_id)
                if ver_list:
                    for vr_obj in ver_list:
                        v_row = vr_obj.model_dump(mode="json")
                        v_row["verifier_executed"] = True
                        v_row.update(ctx_meta)
                        event_sink["verification_outcomes"].append(v_row)
                else:
                    event_sink["verification_outcomes"].append(
                        {
                            "verification_id": f"unverified_{raw_exec.run_id}_{clm_obj.claim_id}",
                            "claim_id": clm_obj.claim_id,
                            "verifier_executed": False,
                            "outcome": rep_status.value,
                            "reason_code": final_reason_code.value,
                            "policy_version": policy.policy_version,
                            "verifier_version": "none_heuristic_or_llm",
                            "verified_at": raw_exec.executed_at.isoformat(),
                            **ctx_meta,
                        }
                    )

            for rec_obj in recovery_engine.list_recovery_events(experiment_id=exp.experiment_id):
                r_row = rec_obj.model_dump(mode="json")
                r_row["attempts"] = [
                    att.model_dump(mode="json")
                    for att in recovery_engine.list_recovery_attempts(rec_obj.recovery_event_id)
                ]
                r_row.update(ctx_meta)
                event_sink["recovery_events"].append(r_row)

        return raw_exec
    finally:
        store.close()


def run_ablation_with_events(
    config: AblationExperimentConfig,
    root_dir: str | Path = ".",
    *,
    write_results: bool = True,
) -> tuple[list[RawScenarioExecution], dict[str, list[dict[str, Any]]]]:
    """Execute Configurations A-E and capture sanitized lifecycle event logs."""
    base = Path(root_dir)
    manifests_dir = base / config.benchmark.manifests_dir
    manifests: dict[str, AgentScenarioManifest] = {
        sid: load_agent_manifest(manifests_dir, sid)
        for sid in config.benchmark.scenario_ids
    }

    raw_runs: list[RawScenarioExecution] = []
    event_sink: dict[str, list[dict[str, Any]]] = {
        "observations": [],
        "claims": [],
        "verification_outcomes": [],
        "state_changes": [],
        "recovery_events": [],
    }
    with open_local_llm_client(config.runtime.llm) as (llm_client, llm_mode, stub):
        for cfg_spec in config.configurations:
            for seed in config.reproducibility.seeds:
                if stub is not None:
                    stub.set_seed(seed)
                for sid in config.benchmark.scenario_ids:
                    manifest = manifests[sid]
                    client_for_run = llm_client if cfg_spec.use_llm else None
                    mode_for_run = llm_mode if cfg_spec.use_llm else InferenceMode.NONE
                    rec = _execute_single_run(
                        manifest=manifest,
                        config_spec=cfg_spec,
                        exp_cfg=config,
                        seed=seed,
                        llm_client=client_for_run,
                        inference_mode=mode_for_run,
                        event_sink=event_sink,
                    )
                    raw_runs.append(rec)

    if write_results:
        results_dir = base / config.outputs.results_dir
        results_dir.mkdir(parents=True, exist_ok=True)
        raw_path = results_dir / "raw_runs.jsonl"
        raw_lines = [json.dumps(r.model_dump(mode="json"), sort_keys=True) for r in raw_runs]
        raw_path.write_text("\n".join(raw_lines) + "\n", encoding="utf-8")
    return raw_runs, event_sink


def run_ablation_experiment(
    config: AblationExperimentConfig,
    root_dir: str | Path = ".",
) -> list[RawScenarioExecution]:
    """Execute Configurations A-E across all manifests x seeds strictly without ground truth."""
    raw_runs, _ = run_ablation_with_events(config, root_dir=root_dir, write_results=True)
    return raw_runs
