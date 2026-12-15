"""Tests for expanded 24-scenario VERITAS-Bench v2 and controlled live HTTP lab probes."""

from __future__ import annotations

from pathlib import Path

import pytest

from veritas.bench.evaluator import evaluate_benchmark
from veritas.bench.loader import load_all_agent_manifests
from veritas.bench.models import ScenarioCategory
from veritas.bench.runner import execute_scenario
from veritas.lab import (
    BoundedHttpProbeRunner,
    HttpProbeSpec,
    SyntheticLabHttpServer,
    SyntheticLabTargetState,
)
from veritas.state import PropertyDependency, StateReconciliationEngine
from veritas_vapt.errors import ScopePolicyError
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


def test_expanded_veritas_bench_v2_all_24_scenarios_pass() -> None:
    root = Path(__file__).resolve().parents[1]
    v2_dir = root / "benchmarks" / "veritas_bench_v2"
    manifests = load_all_agent_manifests(v2_dir / "manifests")
    assert len(manifests) == 24
    assert {m.category for m in manifests} == set(ScenarioCategory)
    artifacts = [execute_scenario(m) for m in manifests]
    report = evaluate_benchmark(artifacts, v2_dir / "ground_truth")
    assert report.total_scenarios == 24
    assert report.passed_scenarios == 24
    assert report.pass_rate == 1.0


def test_live_http_lab_bounded_probes_state_patch_and_scope_blocks() -> None:
    srv = SyntheticLabHttpServer(SyntheticLabTargetState())
    srv.start()
    store = VeritasStore(":memory:")
    try:
        state_engine = StateReconciliationEngine(store)
        runner = BoundedHttpProbeRunner(store, state_engine)

        policy = store.register_policy_version(
            PolicyVersionRecord(
                policy_version="policy-v0.5.0",
                description="Test policy",
                rules={
                    "allow_public_targets": False,
                    "allow_llm_shell_execution": False,
                    "treat_missing_evidence_as_absent": False,
                    "require_evidence": True,
                },
            )
        )
        mcfg = store.register_model_configuration(
            ModelConfiguration(
                model_id="qwen2.5:3b",
                model_version="test",
                prompt_version="prompt-v0.5.0",
                base_url="http://127.0.0.1:11434",
            )
        )
        exp = store.create_experiment(
            Experiment(
                experiment_id="exp_test_lab",
                name="Test Live Lab",
                policy_version=policy.policy_version,
                model_config_id=mcfg.model_config_id,
            )
        )
        scope = store.register_target(
            TargetScope(
                target_id="tgt_test_lab",
                name="Local Lab",
                lab_type="isolated_authorized_lab",
                authorized_by="pytest",
                allowed_hosts=("127.0.0.1",),
            )
        )
        asset, st1 = store.register_asset(
            Asset(target_id=scope.target_id, name="Web", host="127.0.0.1", port=srv.port),
            initial_components=srv.state.to_asset_properties(),
        )
        prov = ProvenanceRecord(
            model_id="qwen2.5:3b",
            model_version="test",
            prompt_version="prompt-v0.5.0",
            tool_name=runner.TOOL_NAME,
            tool_version=runner.TOOL_VERSION,
            policy_version=policy.policy_version,
        )
        hyp = store.record_hypothesis(
            VulnerabilityHypothesis(
                hypothesis_id="hyp_lab_xss",
                experiment_id=exp.experiment_id,
                asset_id=asset.asset_id,
                asset_state_version_id=st1.state_version_id,
                title="Reflected XSS",
                rationale="Unescaped q parameter",
                model_confidence=0.82,
                provenance=prov,
            )
        )
        clm = store.promote_hypothesis_to_claim(
            claim_id="clm_lab_xss",
            hypothesis_id=hyp.hypothesis_id,
            claim_type="reflected_xss",
            description="Reflected XSS in /search",
            required_evidence_categories=("http_reflection_check", "content_type_check"),
            component="service.web.xss_escaped",
            policy_version=policy.policy_version,
            provenance=prov,
        )

        # Public host & disallowed path must be blocked
        with pytest.raises(ScopePolicyError):
            runner.run_probe(
                experiment=exp,
                target_scope=scope,
                asset=asset,
                active_state=st1,
                base_url="http://example.com",
                spec=HttpProbeSpec(evidence_type="http_header_check", path="/login", header_name="X-Frame-Options"),
                policy_version=policy.policy_version,
            )
        with pytest.raises(ScopePolicyError):
            runner.run_probe(
                experiment=exp,
                target_scope=scope,
                asset=asset,
                active_state=st1,
                base_url=srv.base_url,
                spec=HttpProbeSpec(evidence_type="endpoint_probe", path="/etc/passwd"),
                policy_version=policy.policy_version,
            )

        # Real GET probes verify XSS in v1
        for et in ("http_reflection_check", "content_type_check"):
            runner.run_probe(
                experiment=exp,
                target_scope=scope,
                asset=asset,
                active_state=st1,
                base_url=srv.base_url,
                spec=HttpProbeSpec(
                    evidence_type=et,
                    path="/search",
                    query_param="q",
                    probe_marker="veritas<xss>99",
                    component="service.web.xss_escaped",
                    dependencies=(PropertyDependency(property_pattern="service.web.xss_escaped"),),
                ),
                policy_version=policy.policy_version,
            )
        res1, _ = state_engine.reverify_after_reassessment(clm.claim_id)
        assert store.get_claim(clm.claim_id).verification_status == ClaimStatus.VERIFIED
        assert res1.reason_code == VerificationReasonCode.ALL_OBLIGATIONS_SATISFIED

        # Deploy XSS escaping patch, reconcile state, and re-probe -> REJECTED (DIRECT_CONTRADICTION)
        patched = SyntheticLabTargetState(state_label="v2_patched", xss_escaped=True)
        srv.update_state(patched)
        st2, _, _ = state_engine.reconcile_state_change(
            asset_id=asset.asset_id,
            new_properties=patched.to_asset_properties(),
            reason="Escaped XSS output",
        )
        assert store.get_claim(clm.claim_id).verification_status == ClaimStatus.STALE

        for et in ("http_reflection_check", "content_type_check"):
            runner.run_probe(
                experiment=exp,
                target_scope=scope,
                asset=asset,
                active_state=st2,
                base_url=srv.base_url,
                spec=HttpProbeSpec(
                    evidence_type=et,
                    path="/search",
                    query_param="q",
                    probe_marker="veritas<xss>99",
                    component="service.web.xss_escaped",
                    dependencies=(PropertyDependency(property_pattern="service.web.xss_escaped"),),
                ),
                policy_version=policy.policy_version,
            )
        res2, _ = state_engine.reverify_after_reassessment(clm.claim_id)
        assert store.get_claim(clm.claim_id).verification_status == ClaimStatus.REJECTED
        assert res2.reason_code == VerificationReasonCode.DIRECT_CONTRADICTION
    finally:
        store.close()
        srv.close()
