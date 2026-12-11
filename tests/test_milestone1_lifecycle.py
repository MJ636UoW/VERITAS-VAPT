"""Unit and integration tests for Milestone 1 core lifecycle and persistence."""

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


def _sample_provenance() -> ProvenanceManifest:
    return ProvenanceManifest(
        model_id="llama3.1:8b",
        model_version="sha256:test-model",
        prompt_version="prompt-v0.1.0",
        tool_name="synthetic-http-probe",
        tool_version="tool-v0.1.0",
        policy_version="policy-v0.1.0",
    )


def _sample_scope() -> TargetScope:
    return TargetScope(
        name="Synthetic Auth Lab",
        lab_type="synthetic",
        authorized_by="research-lead",
        allowed_hosts=("127.0.0.1", "auth.lab"),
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


def test_config_rejects_public_target_policy_override(tmp_path: Path) -> None:
    bad_cfg = tmp_path / "bad.yaml"
    bad_cfg.write_text(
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
        load_config(bad_cfg)


def test_target_scope_rejects_public_hosts() -> None:
    with pytest.raises(ValidationError):
        TargetScope(
            name="Forbidden Public Target",
            lab_type="isolated_authorized_lab",
            authorized_by="research-lead",
            allowed_hosts=("example.com",),
        )

    with pytest.raises(ValidationError):
        TargetScope(
            name="Forbidden Public IP",
            lab_type="isolated_authorized_lab",
            authorized_by="research-lead",
            allowed_hosts=("8.8.8.8",),
        )


def test_high_confidence_hypothesis_without_evidence_stays_indeterminate(
    tmp_path: Path,
) -> None:
    store = VeritasStore(tmp_path / "veritas.db")
    provenance = _sample_provenance()
    scope, _epoch = store.register_target(_sample_scope(), {"app_version": "1.0.0"})

    hypothesis = store.record_hypothesis(
        Hypothesis(
            target_id=scope.target_id,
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

    verification = store.verify_claim(claim.claim_id)
    assert verification.outcome == VerificationOutcome.INDETERMINATE_MISSING_EVIDENCE
    assert verification.checked_evidence_ids == ()

    updated_claim = store.get_claim(claim.claim_id)
    assert updated_claim.status == ClaimStatus.INDETERMINATE_MISSING_EVIDENCE
    assert updated_claim.supporting_evidence_ids == []


def test_deterministic_verification_present_refuted_and_conflicting(
    tmp_path: Path,
) -> None:
    store = VeritasStore(tmp_path / "veritas.db")
    provenance = _sample_provenance()
    scope, epoch = store.register_target(_sample_scope(), {"app_version": "1.0.0"})

    hyp_a = store.record_hypothesis(
        Hypothesis(
            target_id=scope.target_id,
            title="Missing X-Frame-Options header",
            cwe_id="CWE-1021",
            rationale="Header might be omitted.",
            model_confidence=0.40,
            provenance=provenance,
        )
    )
    claim_a = store.promote_hypothesis_to_claim(
        hypothesis_id=hyp_a.hypothesis_id,
        predicate="Response omits X-Frame-Options",
        expected_observation_type="header_absence_check",
        provenance=provenance,
    )
    ev_pos = store.record_evidence(
        EvidenceRecord(
            target_id=scope.target_id,
            state_epoch_id=epoch.epoch_id,
            source_tool="synthetic-http-probe",
            observation_type="header_absence_check",
            payload={"endpoint": "/", "finding_observed": True},
            provenance=provenance,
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
            title="SQLi on /login",
            cwe_id="CWE-89",
            rationale="Candidate parameter username.",
            model_confidence=0.85,
            provenance=provenance,
        )
    )
    claim_b = store.promote_hypothesis_to_claim(
        hypothesis_id=hyp_b.hypothesis_id,
        predicate="Parameterized error triggered on /login",
        expected_observation_type="sqli_probe",
        provenance=provenance,
    )
    ev_neg = store.record_evidence(
        EvidenceRecord(
            target_id=scope.target_id,
            state_epoch_id=epoch.epoch_id,
            source_tool="synthetic-sqli-probe",
            observation_type="sqli_probe",
            payload={"endpoint": "/login", "finding_observed": False},
            provenance=provenance,
        )
    )
    ver_b = store.verify_claim(claim_b.claim_id)
    assert ver_b.outcome == VerificationOutcome.REFUTED
    assert store.get_claim(claim_b.claim_id).status == ClaimStatus.REFUTED

    # Conflicting observation in same epoch yields indeterminate rather than overwriting.
    store.record_evidence(
        EvidenceRecord(
            target_id=scope.target_id,
            state_epoch_id=epoch.epoch_id,
            source_tool="synthetic-sqli-probe",
            observation_type="sqli_probe",
            payload={"endpoint": "/login", "finding_observed": True},
            provenance=provenance,
        )
    )
    ver_b2 = store.verify_claim(claim_b.claim_id)
    assert ver_b2.outcome == VerificationOutcome.INDETERMINATE_MISSING_EVIDENCE
    assert len(store.list_verifications(claim_b.claim_id)) == 2
    assert ev_neg.evidence_id in ver_b2.checked_evidence_ids


def test_state_epoch_advancement_invalidates_prior_evidence_and_claims(
    tmp_path: Path,
) -> None:
    store = VeritasStore(tmp_path / "veritas.db")
    provenance = _sample_provenance()
    scope, epoch1 = store.register_target(_sample_scope(), {"app_version": "1.0.0"})

    hyp = store.record_hypothesis(
        Hypothesis(
            target_id=scope.target_id,
            title="Debug endpoint exposed",
            rationale="Check /debug",
            model_confidence=0.6,
            provenance=provenance,
        )
    )
    claim = store.promote_hypothesis_to_claim(
        hypothesis_id=hyp.hypothesis_id,
        predicate="/debug returns HTTP 200",
        expected_observation_type="endpoint_probe",
        provenance=provenance,
    )
    ev1 = store.record_evidence(
        EvidenceRecord(
            target_id=scope.target_id,
            state_epoch_id=epoch1.epoch_id,
            source_tool="synthetic-http-probe",
            observation_type="endpoint_probe",
            payload={"path": "/debug", "status_code": 200, "finding_observed": True},
            provenance=provenance,
        )
    )
    assert store.verify_claim(claim.claim_id).outcome == VerificationOutcome.VERIFIED_PRESENT

    # Advance target state: patch deployed.
    epoch2, event = store.advance_state_epoch(
        target_id=scope.target_id,
        new_components={"app_version": "1.0.1"},
        reason="Disabled /debug endpoint in release 1.0.1",
    )
    assert epoch2.state_version == 2
    assert epoch2.is_active is True
    assert event.previous_epoch_id == epoch1.epoch_id
    assert event.new_epoch_id == epoch2.epoch_id
    assert event.invalidated_evidence_ids == (ev1.evidence_id,)
    assert event.downgraded_claim_ids == (claim.claim_id,)

    # Prior evidence is preserved as STALE, and claim is INVALIDATED_STALE.
    all_evidence = store.list_evidence(scope.target_id)
    assert len(all_evidence) == 1
    assert all_evidence[0].status == EvidenceStatus.STALE
    assert store.get_claim(claim.claim_id).status == ClaimStatus.INVALIDATED_STALE
    assert len(store.list_invalidation_events(scope.target_id)) == 1

    # Recording VALID evidence into the old inactive epoch must be rejected.
    with pytest.raises(EvidenceIntegrityError):
        store.record_evidence(
            EvidenceRecord(
                target_id=scope.target_id,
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
            new_components={"app_version": "1.0.1"},
            reason="No-op state update",
        )


def test_explicit_evidence_invalidation_and_tamper_detection(tmp_path: Path) -> None:
    store = VeritasStore(tmp_path / "veritas.db")
    provenance = _sample_provenance()
    scope, epoch = store.register_target(_sample_scope(), {"app_version": "1.0.0"})

    hyp = store.record_hypothesis(
        Hypothesis(
            target_id=scope.target_id,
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
    )
    ev = store.record_evidence(
        EvidenceRecord(
            target_id=scope.target_id,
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

    # Tampered evidence payload raises EvidenceIntegrityError during verification.
    tampered = ev.model_copy(
        update={
            "status": EvidenceStatus.VALID,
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
