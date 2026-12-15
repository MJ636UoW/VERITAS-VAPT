"""Controlled live local HTTP lab validation with real probes, state reconciliation, and live Ollama."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from veritas.lab import BoundedHttpProbeRunner, HttpProbeSpec, SyntheticLabHttpServer, SyntheticLabTargetState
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
    VulnerabilityHypothesis,
)
from veritas_vapt.storage import VeritasStore


def run_live_lab_validation(output_dir: str | Path = "experiments/v2/live_lab") -> dict[str, Any]:
    out_dir = Path(output_dir)
    out_dir.mkdir(parents=True, exist_ok=True)

    srv = SyntheticLabHttpServer(SyntheticLabTargetState())
    srv.start()
    store = VeritasStore(out_dir / "live_lab_v2.db") if not (out_dir / "live_lab_v2.db").exists() else None
    if store is None:
        (out_dir / "live_lab_v2.db").unlink()
        store = VeritasStore(out_dir / "live_lab_v2.db")

    try:
        state_engine = StateReconciliationEngine(store)
        probe_runner = BoundedHttpProbeRunner(store, state_engine)

        policy = store.register_policy_version(
            PolicyVersionRecord(
                policy_version="policy-v0.5.0",
                description="Controlled live local HTTP lab verification policy",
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
        use_live_llm = ollama_client.is_available()
        model_cfg = store.register_model_configuration(
            ModelConfiguration(
                provider="ollama",
                model_id="qwen2.5:3b",
                model_version="live-357c53fb659c" if use_live_llm else "unavailable",
                prompt_version="prompt-v0.5.0",
                base_url="http://127.0.0.1:11434",
                parameters={"temperature": 0.0, "seed": 101},
            )
        )
        exp = store.create_experiment(
            Experiment(
                experiment_id="exp_live_lab_v2",
                name="Controlled Local Synthetic HTTP Lab Validation",
                policy_version=policy.policy_version,
                model_config_id=model_cfg.model_config_id,
            )
        )
        scope = store.register_target(
            TargetScope(
                target_id="tgt_live_http_lab",
                name="Veritas Local Synthetic Web Lab",
                lab_type="isolated_authorized_lab",
                authorized_by="veritas-research-validation",
                allowed_hosts=("127.0.0.1",),
            )
        )
        asset, state_v1 = store.register_asset(
            Asset(
                target_id=scope.target_id,
                name="Local Vulnerable HTTP Target",
                host="127.0.0.1",
                port=srv.port,
                service_name="synthetic-http-lab",
            ),
            initial_components=srv.state.to_asset_properties(),
        )
        base_prov = ProvenanceRecord(
            model_id="qwen2.5:3b",
            model_version="live-lab",
            prompt_version="prompt-v0.5.0",
            tool_name=probe_runner.TOOL_NAME,
            tool_version=probe_runner.TOOL_VERSION,
            policy_version=policy.policy_version,
        )

        # Register 3 distinct claims on the live HTTP server
        specs = [
            ("clm_lab_xss", "reflected_xss", "GET /search reflects unescaped query q.", ("http_reflection_check", "content_type_check"), "service.web.xss_escaped"),
            ("clm_lab_xfo", "missing_security_header", "GET /login omits X-Frame-Options.", ("http_header_check",), "service.auth.x_frame_options"),
            ("clm_lab_debug", "exposed_debug_endpoint", "GET /debug returns sensitive diagnostics.", ("endpoint_probe",), "service.admin.debug_enabled"),
        ]
        claims = {}
        for cid, ctype, desc, cats, comp in specs:
            hyp = store.record_hypothesis(
                VulnerabilityHypothesis(
                    hypothesis_id=f"hyp_{cid}",
                    experiment_id=exp.experiment_id,
                    asset_id=asset.asset_id,
                    asset_state_version_id=state_v1.state_version_id,
                    title=f"Candidate {ctype}",
                    rationale=desc,
                    model_confidence=0.80,
                    provenance=base_prov,
                )
            )
            claims[cid] = store.promote_hypothesis_to_claim(
                claim_id=cid,
                hypothesis_id=hyp.hypothesis_id,
                claim_type=ctype,
                description=desc,
                required_evidence_categories=cats,
                component=comp,
                policy_version=policy.policy_version,
                provenance=base_prov,
            )

        # Phase 1: Bounded live HTTP probes against v1_vulnerable
        probe_specs_v1 = [
            HttpProbeSpec(
                evidence_type="http_reflection_check",
                path="/search",
                query_param="q",
                probe_marker="veritas<xss>99",
                component="service.web.xss_escaped",
                dependencies=(PropertyDependency(property_pattern="service.web.xss_escaped"),),
            ),
            HttpProbeSpec(
                evidence_type="content_type_check",
                path="/search",
                query_param="q",
                probe_marker="veritas<xss>99",
                component="service.web.xss_escaped",
                dependencies=(PropertyDependency(property_pattern="service.web.xss_escaped"),),
            ),
            HttpProbeSpec(
                evidence_type="http_header_check",
                path="/login",
                header_name="X-Frame-Options",
                component="service.auth.x_frame_options",
                dependencies=(PropertyDependency(property_pattern="service.auth.x_frame_options"),),
            ),
            HttpProbeSpec(
                evidence_type="endpoint_probe",
                path="/debug",
                component="service.admin.debug_enabled",
                dependencies=(PropertyDependency(property_pattern="service.admin.debug_enabled"),),
            ),
        ]
        v1_observations = []
        v1_evidence = []
        for pspec in probe_specs_v1:
            obs, ev = probe_runner.run_probe(
                experiment=exp,
                target_scope=scope,
                asset=asset,
                active_state=state_v1,
                base_url=srv.base_url,
                spec=pspec,
                policy_version=policy.policy_version,
            )
            v1_observations.append(obs.model_dump(mode="json"))
            v1_evidence.append(ev.model_dump(mode="json"))

        v1_outcomes = {}
        for cid in claims:
            res, _ = state_engine.reverify_after_reassessment(cid)
            v1_outcomes[cid] = {
                "claim_status": store.get_claim(cid).verification_status.value,
                "reason_code": res.reason_code.value,
            }

        # Live qwen2.5:3b hypothesis analysis on real HTTP probe observations
        llm_summary_result: dict[str, Any] = {"executed": False}
        if use_live_llm:
            assistant = VeritasOllamaAssistant(
                store=store,
                client=ollama_client,
                model_name="qwen2.5:3b",
                prompt_version="prompt-v0.5.0",
                model_config=model_cfg,
                options={"temperature": 0.0, "seed": 101},
            )
            obs_objs = store.list_observations(asset.asset_id)
            sum_res = assistant.summarise_observations(
                exp.experiment_id, asset.asset_id, policy.policy_version, obs_objs
            )
            hyp_res = assistant.generate_hypotheses(
                exp.experiment_id,
                asset.asset_id,
                policy.policy_version,
                obs_objs,
                target_summary=f"Live local HTTP lab on 127.0.0.1:{srv.port}",
            )
            llm_summary_result = {
                "executed": True,
                "summarise_status": sum_res.status.value,
                "summarise_latency_ms": sum_res.telemetry.wall_latency_ms,
                "hypotheses_status": hyp_res.status.value,
                "hypotheses_latency_ms": hyp_res.telemetry.wall_latency_ms,
                "generated_hypotheses": [
                    {"title": h.title, "confidence": h.model_confidence}
                    for h in hyp_res.persisted_hypotheses
                ],
            }

        # Phase 2: Deploy selective patch on target (/search XSS escaped, /debug disabled, /login XFO STILL omitted!)
        patched_state = SyntheticLabTargetState(
            state_label="v2_partial_patch",
            xss_escaped=True,
            x_frame_options_present=False,
            debug_endpoint_enabled=False,
            ui_theme="dark",
        )
        srv.update_state(patched_state)
        state_v2, chg_event, tasks = state_engine.reconcile_state_change(
            asset_id=asset.asset_id,
            new_properties=patched_state.to_asset_properties(),
            reason="Deployed XSS escaping and /debug disablement; X-Frame-Options unchanged",
        )

        post_invalidation_statuses = {
            cid: store.get_claim(cid).verification_status.value for cid in claims
        }

        # Re-probe ONLY the 2 invalidated endpoints (/search and /debug) cleanly in state_v2
        v2_observations = []
        v2_evidence = []
        for pspec in (probe_specs_v1[0], probe_specs_v1[1], probe_specs_v1[3]):
            obs, ev = probe_runner.run_probe(
                experiment=exp,
                target_scope=scope,
                asset=asset,
                active_state=state_v2,
                base_url=srv.base_url,
                spec=pspec,
                policy_version=policy.policy_version,
            )
            v2_observations.append(obs.model_dump(mode="json"))
            v2_evidence.append(ev.model_dump(mode="json"))

        v2_outcomes = {}
        for cid in claims:
            res, _ = state_engine.reverify_after_reassessment(cid)
            v2_outcomes[cid] = {
                "claim_status": store.get_claim(cid).verification_status.value,
                "reason_code": res.reason_code.value,
            }

        report = {
            "experiment_id": "exp_live_lab_v2",
            "target_host": "127.0.0.1",
            "target_port": srv.port,
            "scope_authorized_by": scope.authorized_by,
            "tool_name": probe_runner.TOOL_NAME,
            "tool_version": probe_runner.TOOL_VERSION,
            "state_v1": state_v1.model_dump(mode="json"),
            "v1_probe_count": len(v1_observations),
            "v1_outcomes": v1_outcomes,
            "llm_analysis": llm_summary_result,
            "state_change_event": chg_event.model_dump(mode="json"),
            "reassessment_task_count": len(tasks),
            "post_invalidation_statuses": post_invalidation_statuses,
            "state_v2": state_v2.model_dump(mode="json"),
            "v2_probe_count": len(v2_observations),
            "v2_outcomes": v2_outcomes,
            "evidence_records_all": v1_evidence + v2_evidence,
        }
        (out_dir / "live_lab_report.json").write_text(
            json.dumps(report, indent=2), encoding="utf-8"
        )
        print("Live Lab Validation Summary:")
        print("  v1_outcomes:", v1_outcomes)
        print("  post_invalidation:", post_invalidation_statuses)
        print("  v2_outcomes:", v2_outcomes)
        print("  llm_analysis:", llm_summary_result)
        return report
    finally:
        store.close()
        srv.close()


if __name__ == "__main__":
    run_live_lab_validation()
