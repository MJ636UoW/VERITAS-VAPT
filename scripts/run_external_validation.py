"""Execute Stage 16 external validation (EXP-EXT-V3) against ExternalPortalAppServer.

Evaluates VERITAS verification and selective state reconciliation on an unseen
application topology and route set without touching VB-01..VB-24 or SyntheticLabHttpServer.
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Any

from veritas.bench.models import FORBIDDEN_AGENT_KEYS
from veritas.lab import (
    BoundedHttpProbeRunner,
    EXTERNAL_ALLOWED_PATHS,
    ExternalPortalAppServer,
    ExternalPortalTargetState,
    HttpProbeSpec,
)
from veritas.llm import OllamaClient, VeritasOllamaAssistant
from veritas.state import PropertyDependency, StateReconciliationEngine
from veritas_vapt.models import (
    Asset,
    ClaimStatus,
    Experiment,
    ModelConfiguration,
    PolicyVersionRecord,
    ProvenanceRecord,
    TargetScope,
    VerificationReasonCode,
    VulnerabilityHypothesis,
)
from veritas_vapt.storage import VeritasStore


DEFAULT_SUITE_DIR = Path("benchmarks/external_validation_v3")
DEFAULT_OUT_DIR = Path("experiments/v3/external_validation")


def _load_manifests_leakage_free(manifests_dir: Path) -> list[dict[str, Any]]:
    items: list[dict[str, Any]] = []
    for path in sorted(manifests_dir.glob("EXT-*.json")):
        data = json.loads(path.read_text(encoding="utf-8"))
        leaked = set(data.keys()) & FORBIDDEN_AGENT_KEYS
        if leaked:
            raise ValueError(f"Leakage detected in external manifest {path}: {sorted(leaked)}")
        if "expected_final_status" in data or "expected_reason_code" in data:
            raise ValueError(f"Ground-truth key found in external manifest {path}.")
        items.append(data)
    return items


def run_external_validation(
    *,
    suite_dir: str | Path = DEFAULT_SUITE_DIR,
    output_dir: str | Path = DEFAULT_OUT_DIR,
    use_live_llm: bool = True,
) -> dict[str, Any]:
    suite = Path(suite_dir)
    out = Path(output_dir)
    out.mkdir(parents=True, exist_ok=True)
    db_path = out / "external_validation_v3.db"
    if db_path.exists():
        db_path.unlink()

    manifests = _load_manifests_leakage_free(suite / "manifests")
    store = VeritasStore(db_path)

    llm_telemetry: dict[str, Any] = {"executed": False}
    baseline_records: list[dict[str, Any]] = []
    veritas_records: list[dict[str, Any]] = []

    try:
        state_engine = StateReconciliationEngine(store)
        probe_runner = BoundedHttpProbeRunner(
            store,
            state_engine,
            allowed_paths=EXTERNAL_ALLOWED_PATHS,
        )
        policy = store.register_policy_version(
            PolicyVersionRecord(
                policy_version="policy-v0.5.0",
                description="Stage 16 external portal validation policy",
                rules={
                    "allow_public_targets": False,
                    "allow_llm_shell_execution": False,
                    "treat_missing_evidence_as_absent": False,
                    "require_evidence": True,
                    "max_evidence_age_seconds": 3600,
                },
            )
        )
        ollama_client = OllamaClient("http://127.0.0.1:11434", timeout_seconds=120)
        live_ok = bool(use_live_llm and ollama_client.is_available())
        model_cfg = store.register_model_configuration(
            ModelConfiguration(
                provider="ollama",
                model_id="qwen2.5:3b",
                model_version="live-357c53fb659c" if live_ok else "offline-disabled",
                prompt_version="prompt-v0.5.0",
                base_url="http://127.0.0.1:11434",
                parameters={"temperature": 0.0, "seed": 101},
            )
        )
        exp = store.create_experiment(
            Experiment(
                experiment_id="exp_external_val_v3",
                name="Stage 16 External Validation on ExternalPortalAppServer",
                policy_version=policy.policy_version,
                model_config_id=model_cfg.model_config_id,
            )
        )
        scope = store.register_target(
            TargetScope(
                target_id="tgt_external_portal_v3",
                name="External Service Portal Scope",
                lab_type="isolated_authorized_lab",
                authorized_by="veritas-stage16-external-validation",
                allowed_hosts=("127.0.0.1",),
            )
        )
        base_prov = ProvenanceRecord(
            model_id="qwen2.5:3b",
            model_version="external-val-v3",
            prompt_version="prompt-v0.5.0",
            tool_name=probe_runner.TOOL_NAME,
            tool_version=probe_runner.TOOL_VERSION,
            policy_version=policy.policy_version,
        )

        # Agent execution loop (zero ground-truth reads!)
        all_obs_for_llm = []
        primary_asset_id_for_llm: str | None = None

        for item in manifests:
            sid = item["scenario_id"]
            init_state = ExternalPortalTargetState(**item["initial_portal_state"])
            srv = ExternalPortalAppServer(init_state)
            srv.start()
            other_srv: ExternalPortalAppServer | None = None

            try:
                asset, state_v1 = store.register_asset(
                    Asset(
                        target_id=scope.target_id,
                        name=f"External Portal ({sid})",
                        host="127.0.0.1",
                        port=srv.port,
                        service_name=f"external-portal-{sid.lower()}",
                    ),
                    initial_components=init_state.to_asset_properties(),
                )
                if primary_asset_id_for_llm is None:
                    primary_asset_id_for_llm = asset.asset_id

                # Unverified LLM/candidate baseline always treats high-confidence hypothesis as VERIFIED
                baseline_status = (
                    ClaimStatus.VERIFIED.value
                    if float(item["candidate_llm_confidence"]) >= 0.75
                    else ClaimStatus.INCONCLUSIVE.value
                )
                baseline_records.append(
                    {
                        "scenario_id": sid,
                        "predicted_status": baseline_status,
                        "predicted_post_transition_status": baseline_status
                        if item["state_transition"] is not None
                        else None,
                    }
                )

                hyp = store.record_hypothesis(
                    VulnerabilityHypothesis(
                        hypothesis_id=f"hyp_{sid.lower()}",
                        experiment_id=exp.experiment_id,
                        asset_id=asset.asset_id,
                        asset_state_version_id=state_v1.state_version_id,
                        title=f"Candidate {item['claim_type']} ({sid})",
                        rationale=item["description"],
                        model_confidence=float(item["candidate_llm_confidence"]),
                        provenance=base_prov,
                    )
                )
                claim = store.promote_hypothesis_to_claim(
                    claim_id=f"clm_{sid.lower()}",
                    hypothesis_id=hyp.hypothesis_id,
                    claim_type=item["claim_type"],
                    description=item["description"],
                    required_evidence_categories=tuple(item["required_evidence_categories"]),
                    component=item["component"],
                    policy_version=policy.policy_version,
                    provenance=base_prov,
                )

                explicit_candidate_ids: list[str] = []
                probe_specs_objs: list[HttpProbeSpec] = []
                for p in item["probes"]:
                    pspec = HttpProbeSpec(
                        evidence_type=p["evidence_type"],
                        path=p["path"],
                        query_param=p.get("query_param"),
                        probe_marker=p.get("probe_marker"),
                        header_name=p.get("header_name"),
                        cookie_name=p.get("cookie_name"),
                        component=p.get("component"),
                        dependencies=(PropertyDependency(property_pattern=p["dep"]),),
                        request_headers=p.get("request_headers", {}),
                    )
                    probe_specs_objs.append(pspec)

                    if p.get("from_other_asset"):
                        other_srv = ExternalPortalAppServer(init_state)
                        other_srv.start()
                        other_asset, other_state = store.register_asset(
                            Asset(
                                target_id=scope.target_id,
                                name=f"Secondary Portal ({sid})",
                                host="127.0.0.1",
                                port=other_srv.port,
                                service_name=f"external-portal-other-{sid.lower()}",
                            ),
                            initial_components=init_state.to_asset_properties(),
                        )
                        obs, ev = probe_runner.run_probe(
                            experiment=exp,
                            target_scope=scope,
                            asset=other_asset,
                            active_state=other_state,
                            base_url=other_srv.base_url,
                            spec=pspec,
                            policy_version=policy.policy_version,
                        )
                        explicit_candidate_ids.append(ev.evidence_id)
                    else:
                        obs, ev = probe_runner.run_probe(
                            experiment=exp,
                            target_scope=scope,
                            asset=asset,
                            active_state=state_v1,
                            base_url=srv.base_url,
                            spec=pspec,
                            policy_version=policy.policy_version,
                        )
                        if sid == "EXT-01":
                            all_obs_for_llm.append(obs)

                if explicit_candidate_ids:
                    res = store.verify_claim(
                        claim.claim_id,
                        candidate_evidence_ids=explicit_candidate_ids,
                    )
                else:
                    res, _ = state_engine.reverify_after_reassessment(claim.claim_id)

                post_transition_status: str | None = None
                reassessment_tasks = 0

                if item["state_transition"] is not None:
                    tr = item["state_transition"]
                    patched = init_state.model_copy(
                        update={k: v for k, v in tr.items() if k != "reason"}
                    )
                    srv.update_state(patched)
                    state_v2, _chg, tasks = state_engine.reconcile_state_change(
                        asset_id=asset.asset_id,
                        new_properties=patched.to_asset_properties(),
                        reason=tr["reason"],
                    )
                    reassessment_tasks = len(tasks)
                    post_transition_status = store.get_claim(claim.claim_id).verification_status.value

                    if item["reprobe_after_transition"]:
                        for pspec in probe_specs_objs:
                            probe_runner.run_probe(
                                experiment=exp,
                                target_scope=scope,
                                asset=asset,
                                active_state=state_v2,
                                base_url=srv.base_url,
                                spec=pspec,
                                policy_version=policy.policy_version,
                            )
                        res, _ = state_engine.reverify_after_reassessment(claim.claim_id)
                    else:
                        # Explicitly re-verify stale/unaffected claim in state_v2 without fabricating fresh probes
                        res, _ = state_engine.reverify_after_reassessment(claim.claim_id)

                final_claim = store.get_claim(claim.claim_id)
                veritas_records.append(
                    {
                        "scenario_id": sid,
                        "condition": item["condition"],
                        "claim_type": item["claim_type"],
                        "observed_final_status": final_claim.verification_status.value,
                        "observed_reason_code": res.reason_code.value,
                        "observed_post_transition_status": post_transition_status,
                        "observed_reassessment_tasks": reassessment_tasks,
                    }
                )
            finally:
                srv.close()
                if other_srv is not None:
                    other_srv.close()

        if live_ok and all_obs_for_llm and primary_asset_id_for_llm:
            assistant = VeritasOllamaAssistant(
                store=store,
                client=ollama_client,
                model_name="qwen2.5:3b",
                prompt_version="prompt-v0.5.0",
                model_config=model_cfg,
                options={"temperature": 0.0, "seed": 101},
            )
            sum_res = assistant.summarise_observations(
                exp.experiment_id, primary_asset_id_for_llm, policy.policy_version, all_obs_for_llm
            )
            hyp_res = assistant.generate_hypotheses(
                exp.experiment_id,
                primary_asset_id_for_llm,
                policy.policy_version,
                all_obs_for_llm,
                target_summary="ExternalPortalAppServer isolated HTTP validation",
            )
            llm_telemetry = {
                "executed": True,
                "model": "qwen2.5:3b",
                "summarise_status": sum_res.status.value,
                "summarise_latency_ms": sum_res.telemetry.wall_latency_ms,
                "hypotheses_status": hyp_res.status.value,
                "hypotheses_latency_ms": hyp_res.telemetry.wall_latency_ms,
            }
    finally:
        store.close()

    # Post-hoc Ground-Truth Evaluation
    gt_map = {
        p.stem: json.loads(p.read_text(encoding="utf-8"))
        for p in sorted((suite / "ground_truth").glob("EXT-*.json"))
    }
    eval_rows: list[dict[str, Any]] = []
    veritas_pass = 0
    baseline_pass = 0
    baseline_unsupported = 0
    veritas_unsupported = 0

    for vrec, brec in zip(veritas_records, baseline_records):
        sid = vrec["scenario_id"]
        gt = gt_map[sid]
        v_ok = (
            vrec["observed_final_status"] == gt["expected_final_status"]
            and vrec["observed_reason_code"] == gt["expected_reason_code"]
            and vrec["observed_post_transition_status"] == gt["expected_post_transition_status"]
            and vrec["observed_reassessment_tasks"] == gt["expected_reassessment_tasks"]
        )
        b_ok = brec["predicted_status"] == gt["expected_final_status"]
        if v_ok:
            veritas_pass += 1
        if b_ok:
            baseline_pass += 1
        if brec["predicted_status"] == "VERIFIED" and gt["expected_final_status"] != "VERIFIED":
            baseline_unsupported += 1
        if vrec["observed_final_status"] == "VERIFIED" and gt["expected_final_status"] != "VERIFIED":
            veritas_unsupported += 1

        eval_rows.append(
            {
                **vrec,
                "baseline_predicted_status": brec["predicted_status"],
                "expected_final_status": gt["expected_final_status"],
                "expected_reason_code": gt["expected_reason_code"],
                "expected_post_transition_status": gt["expected_post_transition_status"],
                "expected_reassessment_tasks": gt["expected_reassessment_tasks"],
                "veritas_passed": v_ok,
                "baseline_passed": b_ok,
            }
        )

    n_ext = len(eval_rows)
    report = {
        "experiment_id": "exp_external_val_v3",
        "total_scenarios": n_ext,
        "veritas_passed": veritas_pass,
        "veritas_pass_rate": round(veritas_pass / n_ext, 4) if n_ext else 0.0,
        "baseline_passed": baseline_pass,
        "baseline_pass_rate": round(baseline_pass / n_ext, 4) if n_ext else 0.0,
        "veritas_unsupported_claims": veritas_unsupported,
        "baseline_unsupported_claims": baseline_unsupported,
        "llm_telemetry": llm_telemetry,
        "scenarios": eval_rows,
    }
    (out / "external_validation_report.json").write_text(
        json.dumps(report, indent=2), encoding="utf-8"
    )
    return report


def main() -> None:
    parser = argparse.ArgumentParser(description="Run Stage 16 external validation.")
    parser.add_argument("--no-llm", action="store_true", help="Skip live Ollama advisory call.")
    args = parser.parse_args()
    rep = run_external_validation(use_live_llm=not args.no_llm)
    print(
        f"EXP-EXT-V3: veritas_passed={rep['veritas_passed']}/{rep['total_scenarios']} "
        f"| baseline_passed={rep['baseline_passed']}/{rep['total_scenarios']} "
        f"| baseline_unsupported={rep['baseline_unsupported_claims']} "
        f"| veritas_unsupported={rep['veritas_unsupported_claims']}"
    )
    for row in rep["scenarios"]:
        print(
            f"  {row['scenario_id']} ({row['condition']}): "
            f"obs={row['observed_final_status']} ({row['observed_reason_code']}) "
            f"post={row['observed_post_transition_status']} pass={row['veritas_passed']}"
        )


if __name__ == "__main__":
    main()
