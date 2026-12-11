"""Unit and integration tests for Milestone 1 core lifecycle, audit fixes, and persistence."""

from __future__ import annotations

import json
import logging
from pathlib import Path

import pytest
from pydantic import ValidationError

from veritas_vapt.config import load_config
from veritas_vapt.errors import ConfigError, EvidenceIntegrityError, StorageError
from veritas_vapt.lifecycle import verify_claim_deterministically
from veritas_vapt.logging_setup import JsonLogFormatter
from veritas_vapt.models import (
    ClaimStatus,
    EvidenceRecord,
    EvidenceStatus,
    Hypothesis,
    HypothesisStatus,
    ProvenanceManifest,
    TargetScope,
    VerificationOutcome,
)
from veritas_vapt.storage import VeritasStore


def _sample_provenance(tool_name: str = "synthetic-http-probe") -> ProvenanceManifest:
    return ProvenanceManifest(
        model_id="llama3.1:8b",
        model_version="sha256:test-model",
        prompt_version="prompt-v0.1.0",
        tool_name=tool_name,
        tool_version="tool-v0.1.0",
        policy_version="policy-v0.1.0",
    )


def _sample_scope(name: str = "Synthetic Auth Lab") -> TargetScope:
    return TargetScope(
        name=name,
        lab_type="synthetic",
        authorized_by="research-lead",
        allowed_hosts=("127.0.0.1", "auth.lab", "billing.lab"),
        description="Isolated synthetic target for Milestone 1 verification tests.",
    )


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
        scope, epoch = store.register_target(_sample_scope(), {"auth_service": "1.0.0"})
        assert store.get_active_epoch(scope.target_id).epoch_id == epoch.epoch_id
    finally:
        store.close()


def test_high_confidence_hypothesis_without_evidence_stays_indeterminate(
    tmp_path: Path,
) -> None:
    store = VeritasStore(tmp_path / "veritas.db")
    provenance = _sample_provenance()
    scope, _epoch = store.register_target(_sample_scope(), {"app_version": "1.0.0"})

    hypothesis = store.record_hypothesis(
        Hypothesis(
            target_id=scope.target_id,
            asset_id="auth.lab",
            title="Reflected XSS on /search",
            cwe_id="CWE-79",
            rationale="LLM inferred unescaped query parameter.",
            model_confidence=0.99,
            provenance=provenance,
        )
    )
    assert hypothesis.status == HypothesisStatus.PROPOSED

    claim = store.promote_hypothesis_to_claim(
        hypothesis_id=hypothesis.hypothesis_id,
        predicate="GET /search?q=<probe> reflects unescaped marker",
        expected_observation_type="http_reflection_check",
        provenance=provenance,
    )
    assert claim.status == ClaimStatus.UNVERIFIED

    # Promoting the same hypothesis a second time must fail.
    with pytest.raises(StorageError):
        store.promote_hypothesis_to_claim(
            hypothesis_id=hypothesis.hypothesis_id,
            predicate="Duplicate promotion",
            expected_observation_type="http_reflection_check",
            provenance=provenance,
        )

    verification = store.verify_claim(claim.claim_id)
    assert verification.outcome == VerificationOutcome.INDETERMINATE_MISSING_EVIDENCE
    assert verification.checked_evidence_ids == ()

    updated_claim = store.get_claim(claim.claim_id)
    assert updated_claim.status == ClaimStatus.INDETERMINATE_MISSING_EVIDENCE
    assert updated_claim.supporting_evidence_ids == []


def test_cross_asset_and_cross_target_evidence_detection(tmp_path: Path) -> None:
    store = VeritasStore(tmp_path / "veritas.db")
    provenance = _sample_provenance()
    scope1, epoch1 = store.register_target(_sample_scope("Lab 1"), {"auth": "1.0", "billing": "1.0"})
    scope2, epoch2 = store.register_target(_sample_scope("Lab 2"), {"auth": "1.0"})

    hyp_auth = store.record_hypothesis(
        Hypothesis(
            target_id=scope1.target_id,
            asset_id="auth.lab",
            title="Missing X-Frame-Options on auth.lab",
            rationale="Check auth login framing header.",
            provenance=provenance,
        )
    )
    claim_auth = store.promote_hypothesis_to_claim(
        hypothesis_id=hyp_auth.hypothesis_id,
        predicate="auth.lab omits X-Frame-Options",
        expected_observation_type="header_absence_check",
        provenance=provenance,
        component="auth",
    )

    # Evidence comes from billing.lab (same target, same observation_type, different asset).
    ev_billing = store.record_evidence(
        EvidenceRecord(
            target_id=scope1.target_id,
            asset_id="billing.lab",
            component="billing",
            state_epoch_id=epoch1.epoch_id,
            source_tool="synthetic-http-probe",
            observation_type="header_absence_check",
            payload={"endpoint": "/", "finding_observed": True},
            provenance=provenance,
        )
    )
    # Evidence from an entirely different target.
    ev_other_target = store.record_evidence(
        EvidenceRecord(
            target_id=scope2.target_id,
            asset_id="auth.lab",
            component="auth",
            state_epoch_id=epoch2.epoch_id,
            source_tool="synthetic-http-probe",
            observation_type="header_absence_check",
            payload={"endpoint": "/", "finding_observed": True},
            provenance=provenance,
        )
    )

    # Pool scan must exclude billing.lab evidence and stay INDETERMINATE.
    ver = store.verify_claim(claim_auth.claim_id)
    assert ver.outcome == VerificationOutcome.INDETERMINATE_MISSING_EVIDENCE
    assert ver.checked_evidence_ids == ()
    assert "billing.lab" in ver.rationale

    # Explicit binding to wrong asset or wrong target must be detected and rejected.
    with pytest.raises(EvidenceIntegrityError, match="Cross-asset mismatch"):
        store.verify_claim(
            claim_auth.claim_id,
            candidate_evidence_ids=[ev_billing.evidence_id],
        )

    with pytest.raises(EvidenceIntegrityError, match="Cross-target mismatch"):
        store.verify_claim(
            claim_auth.claim_id,
            candidate_evidence_ids=[ev_other_target.evidence_id],
        )


def test_deterministic_verification_present_refuted_and_conflicting(
    tmp_path: Path,
) -> None:
    store = VeritasStore(tmp_path / "veritas.db")
    http_prov = _sample_provenance("synthetic-http-probe")
    sqli_prov = _sample_provenance("synthetic-sqli-probe")
    scope, epoch = store.register_target(_sample_scope(), {"app_version": "1.0.0"})

    hyp_a = store.record_hypothesis(
        Hypothesis(
            target_id=scope.target_id,
            asset_id="auth.lab",
            title="Missing X-Frame-Options header",
            cwe_id="CWE-1021",
            rationale="Header might be omitted.",
            model_confidence=0.40,
            provenance=http_prov,
        )
    )
    claim_a = store.promote_hypothesis_to_claim(
        hypothesis_id=hyp_a.hypothesis_id,
        predicate="Response omits X-Frame-Options",
        expected_observation_type="header_absence_check",
        provenance=http_prov,
        component="app_version",
    )
    ev_pos = store.record_evidence(
        EvidenceRecord(
            target_id=scope.target_id,
            asset_id="auth.lab",
            component="app_version",
            state_epoch_id=epoch.epoch_id,
            source_tool="synthetic-http-probe",
            observation_type="header_absence_check",
            payload={"endpoint": "/", "finding_observed": True},
            provenance=http_prov,
        )
    )

    ver_a = store.verify_claim(claim_a.claim_id)
    assert ver_a.outcome == VerificationOutcome.VERIFIED_PRESENT
    assert ver_a.checked_evidence_ids == (ev_pos.evidence_id,)
    assert store.get_claim(claim_a.claim_id).status == ClaimStatus.VERIFIED_PRESENT

    # Negative observation refutes tested predicate and is preserved.
    hyp_b = store.record_hypothesis(
        Hypothesis(
            target_id=scope.target_id,
            asset_id="auth.lab",
            title="SQLi on /login",
            cwe_id="CWE-89",
            rationale="Candidate parameter username.",
            model_confidence=0.85,
            provenance=sqli_prov,
        )
    )
    claim_b = store.promote_hypothesis_to_claim(
        hypothesis_id=hyp_b.hypothesis_id,
        predicate="Parameterized error triggered on /login",
        expected_observation_type="sqli_probe",
        provenance=sqli_prov,
        component="app_version",
    )
    ev_neg = store.record_evidence(
        EvidenceRecord(
            target_id=scope.target_id,
            asset_id="auth.lab",
            component="app_version",
            state_epoch_id=epoch.epoch_id,
            source_tool="synthetic-sqli-probe",
            observation_type="sqli_probe",
            payload={"endpoint": "/login", "finding_observed": False},
            provenance=sqli_prov,
        )
    )
    ver_b = store.verify_claim(claim_b.claim_id)
    assert ver_b.outcome == VerificationOutcome.REFUTED
    assert store.get_claim(claim_b.claim_id).status == ClaimStatus.REFUTED

    # Conflicting observation in same epoch yields indeterminate rather than overwriting.
    store.record_evidence(
        EvidenceRecord(
            target_id=scope.target_id,
            asset_id="auth.lab",
            component="app_version",
            state_epoch_id=epoch.epoch_id,
            source_tool="synthetic-sqli-probe",
            observation_type="sqli_probe",
            payload={"endpoint": "/login", "finding_observed": True},
            provenance=sqli_prov,
        )
    )
    ver_b2 = store.verify_claim(claim_b.claim_id)
    assert ver_b2.outcome == VerificationOutcome.INDETERMINATE_MISSING_EVIDENCE
    assert len(store.list_verifications(claim_b.claim_id)) == 2
    assert ev_neg.evidence_id in ver_b2.checked_evidence_ids


def test_selective_state_invalidation_preserves_unrelated_claims(tmp_path: Path) -> None:
    store = VeritasStore(tmp_path / "veritas.db")
    provenance = _sample_provenance()
    scope, epoch1 = store.register_target(
        _sample_scope(),
        {"auth_service": "1.0.0", "billing_service": "1.0.0"},
    )

    hyp_auth = store.record_hypothesis(
        Hypothesis(
            target_id=scope.target_id,
            asset_id="auth.lab",
            title="Auth service debug endpoint",
            rationale="Check /debug on auth",
            provenance=provenance,
        )
    )
    claim_auth = store.promote_hypothesis_to_claim(
        hypothesis_id=hyp_auth.hypothesis_id,
        predicate="/debug exposed on auth.lab",
        expected_observation_type="endpoint_probe",
        provenance=provenance,
        component="auth_service",
    )
    ev_auth = store.record_evidence(
        EvidenceRecord(
            target_id=scope.target_id,
            asset_id="auth.lab",
            component="auth_service",
            state_epoch_id=epoch1.epoch_id,
            source_tool="synthetic-http-probe",
            observation_type="endpoint_probe",
            payload={"path": "/debug", "finding_observed": True},
            provenance=provenance,
        )
    )
    assert store.verify_claim(claim_auth.claim_id).outcome == VerificationOutcome.VERIFIED_PRESENT

    hyp_billing = store.record_hypothesis(
        Hypothesis(
            target_id=scope.target_id,
            asset_id="billing.lab",
            title="Billing service debug endpoint",
            rationale="Check /debug on billing",
            provenance=provenance,
        )
    )
    claim_billing = store.promote_hypothesis_to_claim(
        hypothesis_id=hyp_billing.hypothesis_id,
        predicate="/debug exposed on billing.lab",
        expected_observation_type="endpoint_probe",
        provenance=provenance,
        component="billing_service",
    )
    ev_billing = store.record_evidence(
        EvidenceRecord(
            target_id=scope.target_id,
            asset_id="billing.lab",
            component="billing_service",
            state_epoch_id=epoch1.epoch_id,
            source_tool="synthetic-http-probe",
            observation_type="endpoint_probe",
            payload={"path": "/debug", "finding_observed": True},
            provenance=provenance,
        )
    )
    assert store.verify_claim(claim_billing.claim_id).outcome == VerificationOutcome.VERIFIED_PRESENT

    # Patch ONLY billing_service; auth_service remains unchanged.
    epoch2, event = store.advance_state_epoch(
        target_id=scope.target_id,
        new_components={"auth_service": "1.0.0", "billing_service": "1.0.1"},
        reason="Patched billing_service /debug endpoint in 1.0.1",
    )
    assert epoch2.state_version == 2
    assert event.changed_components == ("billing_service",)
    assert event.invalidated_evidence_ids == (ev_billing.evidence_id,)
    assert event.downgraded_claim_ids == (claim_billing.claim_id,)

    # Billing claim & evidence are invalidated; auth claim & evidence remain valid!
    assert store.get_claim(claim_billing.claim_id).status == ClaimStatus.INVALIDATED_STALE
    assert store.get_claim(claim_auth.claim_id).status == ClaimStatus.VERIFIED_PRESENT

    evidence_by_id = {ev.evidence_id: ev for ev in store.list_evidence(scope.target_id)}
    assert evidence_by_id[ev_billing.evidence_id].status == EvidenceStatus.STALE
    assert evidence_by_id[ev_auth.evidence_id].status == EvidenceStatus.VALID

    # Re-verifying auth claim in epoch 2 still succeeds using unchanged auth_service evidence.
    assert store.verify_claim(claim_auth.claim_id).outcome == VerificationOutcome.VERIFIED_PRESENT

    # Recording VALID evidence into the old inactive epoch must be rejected.
    with pytest.raises(EvidenceIntegrityError):
        store.record_evidence(
            EvidenceRecord(
                target_id=scope.target_id,
                asset_id="billing.lab",
                component="billing_service",
                state_epoch_id=epoch1.epoch_id,
                source_tool="synthetic-http-probe",
                observation_type="endpoint_probe",
                payload={"path": "/debug", "finding_observed": True},
                provenance=provenance,
            )
        )

    # Advancing with identical components must fail explicitly.
    with pytest.raises(StorageError):
        store.advance_state_epoch(
            target_id=scope.target_id,
            new_components={"auth_service": "1.0.0", "billing_service": "1.0.1"},
            reason="No-op state update",
        )


def test_explicit_evidence_invalidation_tamper_and_provenance_checks(
    tmp_path: Path,
) -> None:
    store = VeritasStore(tmp_path / "veritas.db")
    provenance = _sample_provenance()
    scope, epoch = store.register_target(_sample_scope(), {"app_version": "1.0.0"})

    # Mismatched source_tool vs provenance.tool_name must fail validation.
    with pytest.raises(ValidationError):
        EvidenceRecord(
            target_id=scope.target_id,
            asset_id="auth.lab",
            state_epoch_id=epoch.epoch_id,
            source_tool="different-tool",
            observation_type="cookie_flag_check",
            payload={"cookie": "sid", "finding_observed": True},
            provenance=provenance,
        )

    # Non-JSON-serializable payload must fail validation before hitting SQLite.
    with pytest.raises(ValidationError):
        EvidenceRecord(
            target_id=scope.target_id,
            asset_id="auth.lab",
            state_epoch_id=epoch.epoch_id,
            source_tool="synthetic-http-probe",
            observation_type="cookie_flag_check",
            payload={"bad": {1, 2, 3}, "finding_observed": True},
            provenance=provenance,
        )

    hyp = store.record_hypothesis(
        Hypothesis(
            target_id=scope.target_id,
            asset_id="auth.lab",
            title="Weak cookie flag",
            rationale="Check HttpOnly",
            provenance=provenance,
        )
    )
    claim = store.promote_hypothesis_to_claim(
        hypothesis_id=hyp.hypothesis_id,
        predicate="Session cookie missing HttpOnly",
        expected_observation_type="cookie_flag_check",
        provenance=provenance,
        component="app_version",
    )
    ev = store.record_evidence(
        EvidenceRecord(
            target_id=scope.target_id,
            asset_id="auth.lab",
            component="app_version",
            state_epoch_id=epoch.epoch_id,
            source_tool="synthetic-http-probe",
            observation_type="cookie_flag_check",
            payload={"cookie": "sid", "finding_observed": True},
            provenance=provenance,
        )
    )
    store.verify_claim(claim.claim_id)
    downgraded = store.invalidate_evidence(ev.evidence_id, "Probe misconfigured")
    assert downgraded == (claim.claim_id,)
    assert store.get_claim(claim.claim_id).status == ClaimStatus.INVALIDATED_STALE
    assert len(store.list_invalidation_events(scope.target_id)) == 1

    # Tampered evidence payload raises EvidenceIntegrityError during verification.
    tampered = ev.model_copy(
        update={
            "status": EvidenceStatus.VALID,
            "invalidation_reason": None,
            "payload": {"cookie": "sid", "finding_observed": False},
        }
    )
    with pytest.raises(EvidenceIntegrityError):
        verify_claim_deterministically(
            claim=store.get_claim(claim.claim_id),
            active_epoch=epoch,
            evidence_records=[tampered],
        )


def test_json_log_formatter_emits_valid_json() -> None:
    formatter = JsonLogFormatter()
    record = logging.LogRecord(
        name="veritas_vapt.test",
        level=logging.INFO,
        pathname=__file__,
        lineno=1,
        msg="Milestone 1 check",
        args=(),
        exc_info=None,
    )
    record.claim_id = "clm_123"
    parsed = json.loads(formatter.format(record))
    assert parsed["level"] == "INFO"
    assert parsed["message"] == "Milestone 1 check"
    assert parsed["context"]["claim_id"] == "clm_123"
