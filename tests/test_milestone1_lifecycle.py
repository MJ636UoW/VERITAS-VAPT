"""Unit and integration tests for core config, host policy, lifecycle, and logging."""

from __future__ import annotations

import json
import logging
from pathlib import Path

import pytest
from pydantic import ValidationError

from veritas_vapt.config import load_config
from veritas_vapt.errors import ConfigError, StorageError
from veritas_vapt.lifecycle import verify_claim_deterministically
from veritas_vapt.logging_setup import JsonLogFormatter
from veritas_vapt.models import (
    Asset,
    ClaimStatus,
    EvidenceItem,
    EvidenceStatus,
    Experiment,
    HypothesisStatus,
    ModelConfiguration,
    PolicyVersionRecord,
    ProvenanceRecord,
    TargetScope,
    VerificationOutcome,
    VerificationReasonCode,
    VulnerabilityHypothesis,
)
from veritas_vapt.storage import VeritasStore


def _setup_context(
    store: VeritasStore, tool_name: str = "synthetic-http-probe"
) -> tuple[PolicyVersionRecord, ModelConfiguration, Experiment, TargetScope, Asset, object, ProvenanceRecord]:
    policy = store.register_policy_version(
        PolicyVersionRecord(
            policy_version="policy-v0.1.0",
            description="Baseline lab epistemic policy",
            rules={"allow_public_targets": False, "allow_llm_shell_execution": False},
        )
    )
    model_cfg = store.register_model_configuration(
        ModelConfiguration(
            model_id="llama3.1:8b",
            model_version="sha256:test-model",
            prompt_version="prompt-v0.1.0",
            base_url="http://127.0.0.1:11434",
            parameters={"temperature": 0.0, "seed": 42},
        )
    )
    exp = store.create_experiment(
        Experiment(
            name="Milestone Lifecycle Test",
            policy_version=policy.policy_version,
            model_config_id=model_cfg.model_config_id,
            seed=42,
        )
    )
    scope = store.register_target(
        TargetScope(
            name="Synthetic Auth Lab",
            lab_type="synthetic",
            authorized_by="research-lead",
            allowed_hosts=("127.0.0.1", "auth.lab", "billing.lab"),
            description="Isolated synthetic target for lifecycle verification tests.",
        )
    )
    asset, state = store.register_asset(
        Asset(
            target_id=scope.target_id,
            name="Auth Service",
            host="auth.lab",
            port=8001,
            service_name="auth",
        ),
        initial_components={"auth_service": "1.0.0", "billing_adapter": "1.0.0"},
    )
    prov = ProvenanceRecord(
        model_id=model_cfg.model_id,
        model_version=model_cfg.model_version,
        prompt_version=model_cfg.prompt_version,
        tool_name=tool_name,
        tool_version="tool-v0.1.0",
        policy_version=policy.policy_version,
    )
    return policy, model_cfg, exp, scope, asset, state, prov


def test_load_default_config() -> None:
    cfg = load_config(Path("config/default.yaml"))
    assert cfg.app.name == "veritas-vapt"
    assert cfg.policy.allow_public_targets is False
    assert cfg.policy.allow_llm_shell_execution is False
    assert cfg.policy.treat_missing_evidence_as_absent is False
    assert cfg.llm.provider == "ollama"


def test_load_config_missing_file_raises_config_error(tmp_path: Path) -> None:
    with pytest.raises(ConfigError):
        load_config(tmp_path / "does_not_exist.yaml")


def test_config_rejects_public_target_and_external_llm_url(tmp_path: Path) -> None:
    bad_policy_cfg = tmp_path / "bad_policy.yaml"
    bad_policy_cfg.write_text(
        """
app:
  name: veritas-vapt
  environment: test
storage:
  sqlite_path: data/test.db
policy:
  policy_version: policy-v0.1.0
  allowed_lab_types: [synthetic]
  allow_public_targets: true
llm:
  provider: ollama
  base_url: http://127.0.0.1:11434
  default_model: llama3.1:8b
  prompt_version: prompt-v0.1.0
  timeout_seconds: 30
""".strip(),
        encoding="utf-8",
    )
    with pytest.raises(ConfigError):
        load_config(bad_policy_cfg)

    bad_llm_cfg = tmp_path / "bad_llm.yaml"
    bad_llm_cfg.write_text(
        """
app:
  name: veritas-vapt
  environment: test
storage:
  sqlite_path: data/test.db
policy:
  policy_version: policy-v0.1.0
  allowed_lab_types: [synthetic]
llm:
  provider: ollama
  base_url: https://api.openai.com/v1
  default_model: gpt-4o
  prompt_version: prompt-v0.1.0
  timeout_seconds: 30
""".strip(),
        encoding="utf-8",
    )
    with pytest.raises(ConfigError):
        load_config(bad_llm_cfg)


@pytest.mark.parametrize(
    "bad_host",
    [
        "example.com",
        "8.8.8.8",
        "0.0.0.0",
        "169.254.169.254",
        "evil.com/x.lab",
        "evil.com?.local",
        "user@auth.lab",
        "   ",
    ],
)
def test_target_scope_rejects_public_or_bypass_hosts(bad_host: str) -> None:
    with pytest.raises(ValidationError):
        TargetScope(
            name="Forbidden Target",
            lab_type="isolated_authorized_lab",
            authorized_by="research-lead",
            allowed_hosts=(bad_host,),
        )


def test_in_memory_sqlite_store_works_end_to_end() -> None:
    store = VeritasStore(":memory:")
    try:
        assert store.schema_version() == 2
        _policy, _cfg, _exp, _scope, asset, state, _prov = _setup_context(store)
        assert store.get_active_asset_state(asset.asset_id).state_version_id == state.state_version_id
    finally:
        store.close()


def test_high_confidence_hypothesis_without_evidence_stays_inconclusive(
    tmp_path: Path,
) -> None:
    store = VeritasStore(tmp_path / "veritas.db")
    policy, _cfg, exp, _scope, asset, state, prov = _setup_context(store)

    hypothesis = store.record_hypothesis(
        VulnerabilityHypothesis(
            experiment_id=exp.experiment_id,
            asset_id=asset.asset_id,
            asset_state_version_id=state.state_version_id,
            title="Reflected XSS on /search",
            cwe_id="CWE-79",
            rationale="LLM inferred unescaped query parameter.",
            model_confidence=0.99,
            provenance=prov,
        )
    )
    assert hypothesis.status == HypothesisStatus.PROPOSED

    claim = store.promote_hypothesis_to_claim(
        hypothesis_id=hypothesis.hypothesis_id,
        claim_type="reflected_xss",
        description="GET /search?q=<probe> reflects unescaped marker",
        required_evidence_categories=("http_reflection_check", "content_type_check"),
        policy_version=policy.policy_version,
        provenance=prov,
    )
    assert claim.verification_status == ClaimStatus.UNVERIFIED

    with pytest.raises(StorageError):
        store.promote_hypothesis_to_claim(
            hypothesis_id=hypothesis.hypothesis_id,
            claim_type="reflected_xss",
            description="Duplicate promotion",
            required_evidence_categories=("http_reflection_check", "content_type_check"),
            policy_version=policy.policy_version,
            provenance=prov,
        )

    verification = store.verify_claim(claim.claim_id)
    assert verification.outcome == VerificationOutcome.INCONCLUSIVE
    assert verification.reason_code == VerificationReasonCode.MISSING_EVIDENCE
    assert verification.supporting_evidence_ids == ()

    updated_claim = store.get_claim(claim.claim_id)
    assert updated_claim.verification_status == ClaimStatus.INCONCLUSIVE
    assert updated_claim.supporting_evidence_ids == ()


def test_selective_state_invalidation_preserves_unrelated_claims(tmp_path: Path) -> None:
    store = VeritasStore(tmp_path / "veritas.db")
    policy, _cfg, exp, _scope, asset, state1, prov = _setup_context(store)

    hyp_auth = store.record_hypothesis(
        VulnerabilityHypothesis(
            experiment_id=exp.experiment_id,
            asset_id=asset.asset_id,
            asset_state_version_id=state1.state_version_id,
            title="Auth service debug endpoint",
            rationale="Check /debug on auth",
            provenance=prov,
        )
    )
    claim_auth = store.promote_hypothesis_to_claim(
        hypothesis_id=hyp_auth.hypothesis_id,
        claim_type="exposed_debug_endpoint",
        description="/debug exposed on auth_service",
        required_evidence_categories=("endpoint_probe",),
        policy_version=policy.policy_version,
        provenance=prov,
        component="auth_service",
    )
    ev_auth = store.record_evidence(
        EvidenceItem(
            experiment_id=exp.experiment_id,
            asset_id=asset.asset_id,
            asset_state_version_id=state1.state_version_id,
            target_state_version=1,
            source="synthetic-http-probe",
            tool_version="tool-v0.1.0",
            evidence_type="endpoint_probe",
            component="auth_service",
            payload={
                "path": "/debug",
                "status_code": 200,
                "auth_required": False,
                "sensitive_body_observed": True,
            },
            provenance=prov,
        )
    )
    assert store.verify_claim(claim_auth.claim_id).outcome == VerificationOutcome.VERIFIED

    hyp_billing = store.record_hypothesis(
        VulnerabilityHypothesis(
            experiment_id=exp.experiment_id,
            asset_id=asset.asset_id,
            asset_state_version_id=state1.state_version_id,
            title="Billing adapter debug endpoint",
            rationale="Check /debug on billing_adapter",
            provenance=prov,
        )
    )
    claim_billing = store.promote_hypothesis_to_claim(
        hypothesis_id=hyp_billing.hypothesis_id,
        claim_type="exposed_debug_endpoint",
        description="/debug exposed on billing_adapter",
        required_evidence_categories=("endpoint_probe",),
        policy_version=policy.policy_version,
        provenance=prov,
        component="billing_adapter",
    )
    ev_billing = store.record_evidence(
        EvidenceItem(
            experiment_id=exp.experiment_id,
            asset_id=asset.asset_id,
            asset_state_version_id=state1.state_version_id,
            target_state_version=1,
            source="synthetic-http-probe",
            tool_version="tool-v0.1.0",
            evidence_type="endpoint_probe",
            component="billing_adapter",
            payload={
                "path": "/debug",
                "status_code": 200,
                "auth_required": False,
                "sensitive_body_observed": True,
            },
            provenance=prov,
        )
    )
    assert store.verify_claim(claim_billing.claim_id).outcome == VerificationOutcome.VERIFIED

    state2, event = store.advance_asset_state(
        asset_id=asset.asset_id,
        new_components={"auth_service": "1.0.0", "billing_adapter": "1.0.1"},
        reason="Patched billing_adapter /debug endpoint in 1.0.1",
    )
    assert state2.version_number == 2
    assert event.changed_components == ("billing_adapter",)
    assert event.invalidated_evidence_ids == (ev_billing.evidence_id,)
    assert event.downgraded_claim_ids == (claim_billing.claim_id,)

    assert store.get_claim(claim_billing.claim_id).verification_status == ClaimStatus.STALE
    assert store.get_claim(claim_auth.claim_id).verification_status == ClaimStatus.VERIFIED

    evidence_by_id = {ev.evidence_id: ev for ev in store.list_evidence(asset.asset_id)}
    assert evidence_by_id[ev_billing.evidence_id].status == EvidenceStatus.STALE
    assert evidence_by_id[ev_auth.evidence_id].status == EvidenceStatus.VALID
    assert store.verify_claim(claim_auth.claim_id).outcome == VerificationOutcome.VERIFIED
    assert store.verify_claim(claim_billing.claim_id).outcome == VerificationOutcome.STALE


def test_explicit_evidence_invalidation_and_tamper_detection(tmp_path: Path) -> None:
    store = VeritasStore(tmp_path / "veritas.db")
    policy, _cfg, exp, _scope, asset, state, prov = _setup_context(store)

    hyp = store.record_hypothesis(
        VulnerabilityHypothesis(
            experiment_id=exp.experiment_id,
            asset_id=asset.asset_id,
            asset_state_version_id=state.state_version_id,
            title="Weak cookie flag",
            rationale="Check HttpOnly",
            provenance=prov,
        )
    )
    claim = store.promote_hypothesis_to_claim(
        hypothesis_id=hyp.hypothesis_id,
        claim_type="insecure_cookie",
        description="Session cookie missing HttpOnly",
        required_evidence_categories=("cookie_flag_check",),
        policy_version=policy.policy_version,
        provenance=prov,
        component="auth_service",
    )
    ev = store.record_evidence(
        EvidenceItem(
            experiment_id=exp.experiment_id,
            asset_id=asset.asset_id,
            asset_state_version_id=state.state_version_id,
            target_state_version=1,
            source="synthetic-http-probe",
            tool_version="tool-v0.1.0",
            evidence_type="cookie_flag_check",
            component="auth_service",
            payload={"cookie_name": "sid", "http_only": False, "secure": True},
            provenance=prov,
        )
    )
    store.verify_claim(claim.claim_id)
    downgraded = store.invalidate_evidence(ev.evidence_id, "Probe misconfigured")
    assert downgraded == (claim.claim_id,)
    assert store.get_claim(claim.claim_id).verification_status == ClaimStatus.STALE

    tampered = ev.model_copy(
        update={
            "status": EvidenceStatus.VALID,
            "invalidation_reason": None,
            "payload": {"cookie_name": "sid", "http_only": True, "secure": True},
        }
    )
    tamper_result, _ = verify_claim_deterministically(
        claim=store.get_claim(claim.claim_id),
        active_state=state,
        evidence_items=[tampered],
        policy_record=policy,
    )
    assert tamper_result.outcome == VerificationOutcome.REJECTED
    assert tamper_result.reason_code == VerificationReasonCode.INTEGRITY_HASH_MISMATCH


def test_json_log_formatter_emits_valid_json() -> None:
    formatter = JsonLogFormatter()
    record = logging.LogRecord(
        name="veritas_vapt.test",
        level=logging.INFO,
        pathname=__file__,
        lineno=1,
        msg="Milestone check",
        args=(),
        exc_info=None,
    )
    record.claim_id = "clm_123"
    parsed = json.loads(formatter.format(record))
    assert parsed["level"] == "INFO"
    assert parsed["message"] == "Milestone check"
    assert parsed["context"]["claim_id"] == "clm_123"
