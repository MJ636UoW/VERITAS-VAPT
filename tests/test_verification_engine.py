"""Comprehensive unit and integration tests for the deterministic verification engine."""

from __future__ import annotations

import sqlite3
from datetime import timedelta
from pathlib import Path

from veritas_vapt.lifecycle import verify_claim_deterministically
from veritas_vapt.migrations import MIGRATIONS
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


def _make_prov(
    policy_version: str = "policy-v0.3.0",
    tool_name: str = "synthetic-http-probe",
    tool_version: str = "probe-v1.0.0",
) -> ProvenanceRecord:
    return ProvenanceRecord(
        model_id="llama3.1:8b",
        model_version="sha256:model",
        prompt_version="prompt-v0.3.0",
        tool_name=tool_name,
        tool_version=tool_version,
        policy_version=policy_version,
    )


def _setup_env(
    tmp_path: Path,
    rules: dict[str, object] | None = None,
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
    store = VeritasStore(tmp_path / "engine.db")
    policy = store.register_policy_version(
        PolicyVersionRecord(
            policy_version="policy-v0.3.0",
            description="Deterministic engine policy",
            rules=rules
            if rules is not None
            else {
                "allow_public_targets": False,
                "treat_missing_evidence_as_absent": False,
                "require_evidence": True,
                "max_evidence_age_seconds": 3600,
            },
        )
    )
    model_cfg = store.register_model_configuration(
        ModelConfiguration(
            model_id="llama3.1:8b",
            model_version="sha256:model",
            prompt_version="prompt-v0.3.0",
            base_url="http://127.0.0.1:11434",
            parameters={"temperature": 0.0},
        )
    )
    exp = store.create_experiment(
        Experiment(
            experiment_id="exp_eng",
            name="Verification Engine Test",
            policy_version=policy.policy_version,
            model_config_id=model_cfg.model_config_id,
        )
    )
    scope = store.register_target(
        TargetScope(
            target_id="tgt_eng",
            name="Lab Target",
            lab_type="synthetic",
            authorized_by="lead",
            allowed_hosts=("auth.lab", "billing.lab"),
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
        initial_components={"auth": "1.0.0", "cache": "1.0.0"},
    )
    prov = _make_prov(policy_version=policy.policy_version)
    return store, policy, model_cfg, exp, scope, asset, state, prov


def test_all_21_verification_reason_codes_covered(tmp_path: Path) -> None:
    """Exercise and assert every VerificationReasonCode in the engine."""
    store, policy, _cfg, exp, scope, asset_auth, state_auth, prov = _setup_env(tmp_path)
    seen_codes: set[VerificationReasonCode] = set()

    def _new_claim(
        cid: str,
        claim_type: str,
        cats: tuple[str, ...],
        component: str | None = "auth",
    ) -> Claim:
        hyp = store.record_hypothesis(
            VulnerabilityHypothesis(
                hypothesis_id=f"hyp_{cid}",
                experiment_id=exp.experiment_id,
                asset_id=asset_auth.asset_id,
                asset_state_version_id=state_auth.state_version_id,
                title=f"Hypothesis {cid}",
                rationale="Test rationale",
                model_confidence=0.95,
                provenance=prov,
            )
        )
        return store.promote_hypothesis_to_claim(
            claim_id=f"clm_{cid}",
            hypothesis_id=hyp.hypothesis_id,
            claim_type=claim_type,
            description=f"Claim {cid}",
            required_evidence_categories=cats,
            policy_version=policy.policy_version,
            provenance=prov,
            component=component,
        )

    # 1. MISSING_EVIDENCE
    c_missing = _new_claim("missing", "missing_security_header", ("http_header_check",))
    res = store.verify_claim(c_missing.claim_id)
    assert res.outcome == VerificationOutcome.INCONCLUSIVE
    assert res.reason_code == VerificationReasonCode.MISSING_EVIDENCE
    seen_codes.add(res.reason_code)

    # 2. ALL_OBLIGATIONS_SATISFIED
    ev_hdr = store.record_evidence(
        EvidenceItem(
            evidence_id="ev_hdr_ok",
            experiment_id=exp.experiment_id,
            asset_id=asset_auth.asset_id,
            asset_state_version_id=state_auth.state_version_id,
            target_state_version=1,
            source="synthetic-http-probe",
            tool_version="probe-v1.0.0",
            evidence_type="http_header_check",
            component="auth",
            payload={"status_code": 200, "header_name": "CSP", "header_present": False},
            provenance=prov,
        )
    )
    res = store.verify_claim(c_missing.claim_id, candidate_evidence_ids=[ev_hdr.evidence_id])
    assert res.outcome == VerificationOutcome.VERIFIED
    assert res.reason_code == VerificationReasonCode.ALL_OBLIGATIONS_SATISFIED
    seen_codes.add(res.reason_code)

    # 3. MISSING_REQUIRED_CATEGORY (claim omits second category required for reflected_xss)
    c_omit_cat = _new_claim("omit_cat", "reflected_xss", ("http_reflection_check",))
    res = store.verify_claim(c_omit_cat.claim_id)
    assert res.outcome == VerificationOutcome.INCONCLUSIVE
    assert res.reason_code == VerificationReasonCode.MISSING_REQUIRED_CATEGORY
    seen_codes.add(res.reason_code)

    # 4. UNSUPPORTED_CLAIM_TYPE
    c_unsup = _new_claim("unsup", "novel_unknown_vuln_class", ("custom_probe",))
    res = store.verify_claim(c_unsup.claim_id)
    assert res.outcome == VerificationOutcome.INCONCLUSIVE
    assert res.reason_code == VerificationReasonCode.UNSUPPORTED_CLAIM_TYPE
    seen_codes.add(res.reason_code)

    # 5. MALFORMED_EVIDENCE_PAYLOAD
    ev_malformed = store.record_evidence(
        EvidenceItem(
            evidence_id="ev_malformed",
            experiment_id=exp.experiment_id,
            asset_id=asset_auth.asset_id,
            asset_state_version_id=state_auth.state_version_id,
            target_state_version=1,
            source="synthetic-http-probe",
            tool_version="probe-v1.0.0",
            evidence_type="http_header_check",
            component="auth",
            payload={"unexpected": "missing_required_fields"},
            provenance=prov,
        )
    )
    res = store.verify_claim(c_missing.claim_id, candidate_evidence_ids=[ev_malformed.evidence_id])
    assert res.outcome == VerificationOutcome.INCONCLUSIVE
    assert res.reason_code == VerificationReasonCode.MALFORMED_EVIDENCE_PAYLOAD
    seen_codes.add(res.reason_code)

    # 6. INCOMPLETE_PROOF_OBLIGATION (SQLi single noisy non-reproducible trial)
    c_sqli = _new_claim("sqli", "sqli_injection", ("sqli_differential_probe",))
    ev_sqli_noisy = store.record_evidence(
        EvidenceItem(
            evidence_id="ev_sqli_noisy",
            experiment_id=exp.experiment_id,
            asset_id=asset_auth.asset_id,
            asset_state_version_id=state_auth.state_version_id,
            target_state_version=1,
            source="synthetic-http-probe",
            tool_version="probe-v1.0.0",
            evidence_type="sqli_differential_probe",
            component="auth",
            payload={
                "parameter": "id",
                "baseline_status": 200,
                "probe_status": 500,
                "db_error_or_boolean_diff": True,
                "reproducible_across_trials": False,
            },
            provenance=prov,
        )
    )
    res = store.verify_claim(c_sqli.claim_id, candidate_evidence_ids=[ev_sqli_noisy.evidence_id])
    assert res.outcome == VerificationOutcome.INCONCLUSIVE
    assert res.reason_code == VerificationReasonCode.INCOMPLETE_PROOF_OBLIGATION
    seen_codes.add(res.reason_code)

    # 7. DIRECT_CONTRADICTION
    ev_hdr_present = store.record_evidence(
        EvidenceItem(
            evidence_id="ev_hdr_present",
            experiment_id=exp.experiment_id,
            asset_id=asset_auth.asset_id,
            asset_state_version_id=state_auth.state_version_id,
            target_state_version=1,
            source="synthetic-http-probe",
            tool_version="probe-v1.0.0",
            evidence_type="http_header_check",
            component="auth",
            payload={"status_code": 200, "header_name": "CSP", "header_present": True},
            provenance=prov,
        )
    )
    res = store.verify_claim(c_missing.claim_id, candidate_evidence_ids=[ev_hdr_present.evidence_id])
    assert res.outcome == VerificationOutcome.REJECTED
    assert res.reason_code == VerificationReasonCode.DIRECT_CONTRADICTION
    seen_codes.add(res.reason_code)

    # 8. INTEGRITY_HASH_MISMATCH
    ev_tampered = ev_hdr.model_copy(
        update={"payload": {"status_code": 200, "header_name": "CSP", "header_present": True}}
    )
    res_tamp, _ = verify_claim_deterministically(
        claim=c_missing,
        active_state=state_auth,
        evidence_items=[ev_tampered],
        policy_record=policy,
    )
    assert res_tamp.outcome == VerificationOutcome.REJECTED
    assert res_tamp.reason_code == VerificationReasonCode.INTEGRITY_HASH_MISMATCH
    seen_codes.add(res_tamp.reason_code)

    # 9. CROSS_TARGET_EVIDENCE
    scope2 = store.register_target(
        TargetScope(
            target_id="tgt_other",
            name="Other Lab",
            lab_type="synthetic",
            authorized_by="lead",
            allowed_hosts=("other.lab",),
        )
    )
    asset_other_tgt, state_other_tgt = store.register_asset(
        Asset(target_id=scope2.target_id, name="Other", host="other.lab"),
        initial_components={"auth": "1.0.0"},
    )
    ev_other_tgt = store.record_evidence(
        EvidenceItem(
            evidence_id="ev_other_tgt",
            experiment_id=exp.experiment_id,
            asset_id=asset_other_tgt.asset_id,
            asset_state_version_id=state_other_tgt.state_version_id,
            target_state_version=1,
            source="synthetic-http-probe",
            tool_version="probe-v1.0.0",
            evidence_type="http_header_check",
            component="auth",
            payload={"status_code": 200, "header_name": "CSP", "header_present": False},
            provenance=prov,
        )
    )
    res = store.verify_claim(c_missing.claim_id, candidate_evidence_ids=[ev_other_tgt.evidence_id])
    assert res.outcome == VerificationOutcome.REJECTED
    assert res.reason_code == VerificationReasonCode.CROSS_TARGET_EVIDENCE
    seen_codes.add(res.reason_code)

    # 10. CROSS_ASSET_EVIDENCE
    asset_billing, state_billing = store.register_asset(
        Asset(target_id=scope.target_id, name="Billing", host="billing.lab"),
        initial_components={"billing": "1.0.0"},
    )
    ev_billing = store.record_evidence(
        EvidenceItem(
            evidence_id="ev_billing",
            experiment_id=exp.experiment_id,
            asset_id=asset_billing.asset_id,
            asset_state_version_id=state_billing.state_version_id,
            target_state_version=1,
            source="synthetic-http-probe",
            tool_version="probe-v1.0.0",
            evidence_type="http_header_check",
            component="billing",
            payload={"status_code": 200, "header_name": "CSP", "header_present": False},
            provenance=prov,
        )
    )
    res = store.verify_claim(c_missing.claim_id, candidate_evidence_ids=[ev_billing.evidence_id])
    assert res.outcome == VerificationOutcome.REJECTED
    assert res.reason_code == VerificationReasonCode.CROSS_ASSET_EVIDENCE
    seen_codes.add(res.reason_code)

    # 11. CROSS_EXPERIMENT_EVIDENCE
    exp2 = store.create_experiment(
        Experiment(
            experiment_id="exp_other",
            name="Other Exp",
            policy_version=policy.policy_version,
            model_config_id=_cfg.model_config_id,
        )
    )
    ev_other_exp = store.record_evidence(
        EvidenceItem(
            evidence_id="ev_other_exp",
            experiment_id=exp2.experiment_id,
            asset_id=asset_auth.asset_id,
            asset_state_version_id=state_auth.state_version_id,
            target_state_version=1,
            source="synthetic-http-probe",
            tool_version="probe-v1.0.0",
            evidence_type="http_header_check",
            component="auth",
            payload={"status_code": 200, "header_name": "CSP", "header_present": False},
            provenance=prov,
        )
    )
    res = store.verify_claim(c_missing.claim_id, candidate_evidence_ids=[ev_other_exp.evidence_id])
    assert res.outcome == VerificationOutcome.REJECTED
    assert res.reason_code == VerificationReasonCode.CROSS_EXPERIMENT_EVIDENCE
    seen_codes.add(res.reason_code)

    # 12. COMPONENT_MISMATCH
    ev_other_comp = store.record_evidence(
        EvidenceItem(
            evidence_id="ev_other_comp",
            experiment_id=exp.experiment_id,
            asset_id=asset_auth.asset_id,
            asset_state_version_id=state_auth.state_version_id,
            target_state_version=1,
            source="synthetic-http-probe",
            tool_version="probe-v1.0.0",
            evidence_type="http_header_check",
            component="cache",
            payload={"status_code": 200, "header_name": "CSP", "header_present": False},
            provenance=prov,
        )
    )
    res = store.verify_claim(c_missing.claim_id, candidate_evidence_ids=[ev_other_comp.evidence_id])
    assert res.outcome == VerificationOutcome.REJECTED
    assert res.reason_code == VerificationReasonCode.COMPONENT_MISMATCH
    seen_codes.add(res.reason_code)

    # 13. PROVENANCE_INVALID
    bad_prov_ev = ev_hdr.model_copy(
        update={
            "provenance": ev_hdr.provenance.model_copy(update={"provenance_id": "prov_tampered"})
        }
    )
    bad_prov_ev = bad_prov_ev.model_copy(
        update={"integrity_hash": bad_prov_ev.expected_integrity_hash()}
    )
    res_prov, _ = verify_claim_deterministically(
        claim=c_missing,
        active_state=state_auth,
        evidence_items=[bad_prov_ev],
        policy_record=policy,
    )
    assert res_prov.outcome == VerificationOutcome.REJECTED
    assert res_prov.reason_code == VerificationReasonCode.PROVENANCE_INVALID
    seen_codes.add(res_prov.reason_code)

    # 14. PROVENANCE_POLICY_MISMATCH
    store.register_policy_version(
        PolicyVersionRecord(
            policy_version="policy-v9.9.9",
            description="Different policy version",
            rules={"allow_public_targets": False},
        )
    )
    other_policy_prov = _make_prov(policy_version="policy-v9.9.9")
    ev_diff_pol = store.record_evidence(
        EvidenceItem(
            evidence_id="ev_diff_pol",
            experiment_id=exp.experiment_id,
            asset_id=asset_auth.asset_id,
            asset_state_version_id=state_auth.state_version_id,
            target_state_version=1,
            source="synthetic-http-probe",
            tool_version="probe-v1.0.0",
            evidence_type="http_header_check",
            component="auth",
            payload={"status_code": 200, "header_name": "CSP", "header_present": False},
            provenance=other_policy_prov,
        )
    )
    res = store.verify_claim(c_missing.claim_id, candidate_evidence_ids=[ev_diff_pol.evidence_id])
    assert res.outcome == VerificationOutcome.REJECTED
    assert res.reason_code == VerificationReasonCode.PROVENANCE_POLICY_MISMATCH
    seen_codes.add(res.reason_code)

    # 15. POLICY_NOT_APPLICABLE
    res_nopol, _ = verify_claim_deterministically(
        claim=c_missing,
        active_state=state_auth,
        evidence_items=[ev_hdr],
        policy_record=None,
    )
    assert res_nopol.outcome == VerificationOutcome.REJECTED
    assert res_nopol.reason_code == VerificationReasonCode.POLICY_NOT_APPLICABLE
    seen_codes.add(res_nopol.reason_code)

    # 16. POLICY_VIOLATION
    unsafe_policy = PolicyVersionRecord(
        policy_version=policy.policy_version,
        description="Unsafe override",
        rules={"treat_missing_evidence_as_absent": True},
    )
    res_polviol, _ = verify_claim_deterministically(
        claim=c_missing,
        active_state=state_auth,
        evidence_items=[ev_hdr],
        policy_record=unsafe_policy,
    )
    assert res_polviol.outcome == VerificationOutcome.REJECTED
    assert res_polviol.reason_code == VerificationReasonCode.POLICY_VIOLATION
    seen_codes.add(res_polviol.reason_code)

    # 17. STATE_VERSION_INACTIVE
    inactive_state = state_auth.model_copy(update={"is_active": False})
    res_inact, _ = verify_claim_deterministically(
        claim=c_missing,
        active_state=inactive_state,
        evidence_items=[ev_hdr],
        policy_record=policy,
    )
    assert res_inact.outcome == VerificationOutcome.REJECTED
    assert res_inact.reason_code == VerificationReasonCode.STATE_VERSION_INACTIVE
    seen_codes.add(res_inact.reason_code)

    # 18. EVIDENCE_EXPIRED (freshness window exceeded)
    future_eval = ev_hdr.collected_at + timedelta(seconds=7200)
    res_exp, _ = verify_claim_deterministically(
        claim=c_missing,
        active_state=state_auth,
        evidence_items=[ev_hdr],
        policy_record=policy,
        evaluation_time=future_eval,
    )
    assert res_exp.outcome == VerificationOutcome.INCONCLUSIVE
    assert res_exp.reason_code == VerificationReasonCode.EVIDENCE_EXPIRED
    seen_codes.add(res_exp.reason_code)

    # 19. STALE_EVIDENCE_ONLY (never verified claim with only stale evidence)
    stale_ev = ev_hdr.model_copy(
        update={"status": EvidenceStatus.STALE, "invalidation_reason": "Superseded"}
    )
    unverified_claim = c_missing.model_copy(update={"verification_status": ClaimStatus.UNVERIFIED})
    res_stale_only, _ = verify_claim_deterministically(
        claim=unverified_claim,
        active_state=state_auth,
        evidence_items=[stale_ev],
        policy_record=policy,
    )
    assert res_stale_only.outcome == VerificationOutcome.INCONCLUSIVE
    assert res_stale_only.reason_code == VerificationReasonCode.STALE_EVIDENCE_ONLY
    seen_codes.add(res_stale_only.reason_code)

    # 20. EVIDENCE_STALE_FOR_STATE (previously verified claim, stale evidence)
    verified_claim = c_missing.model_copy(update={"verification_status": ClaimStatus.VERIFIED})
    res_stale_ver, _ = verify_claim_deterministically(
        claim=verified_claim,
        active_state=state_auth,
        evidence_items=[stale_ev],
        policy_record=policy,
    )
    assert res_stale_ver.outcome == VerificationOutcome.STALE
    assert res_stale_ver.reason_code == VerificationReasonCode.EVIDENCE_STALE_FOR_STATE
    seen_codes.add(res_stale_ver.reason_code)

    # 21. STATE_VERSION_CHANGED (previously verified claim, state advanced, no evidence in pool)
    state_v2, _inv = store.advance_asset_state(
        asset_id=asset_auth.asset_id,
        new_components={"auth": "1.0.1", "cache": "1.0.0"},
        reason="Updated auth component",
    )
    res_state_chg, _ = verify_claim_deterministically(
        claim=verified_claim,
        active_state=state_v2,
        evidence_items=[],
        policy_record=policy,
        states_by_id={state_auth.state_version_id: state_auth, state_v2.state_version_id: state_v2},
    )
    assert res_state_chg.outcome == VerificationOutcome.STALE
    assert res_state_chg.reason_code == VerificationReasonCode.STATE_VERSION_CHANGED
    seen_codes.add(res_state_chg.reason_code)

    assert seen_codes == set(VerificationReasonCode)


def test_all_claim_status_transitions_and_obligations(tmp_path: Path) -> None:
    """Verify every ClaimStatus transition and all 6 vulnerability-class obligations."""
    store, policy, _cfg, exp, _scope, asset, state1, prov = _setup_env(tmp_path)

    def _create_claim(
        cid: str, claim_type: str, cats: tuple[str, ...], comp: str = "auth"
    ) -> Claim:
        hyp = store.record_hypothesis(
            VulnerabilityHypothesis(
                hypothesis_id=f"hyp_{cid}",
                experiment_id=exp.experiment_id,
                asset_id=asset.asset_id,
                asset_state_version_id=state1.state_version_id,
                title=cid,
                rationale="Test",
                model_confidence=0.90,
                provenance=prov,
            )
        )
        return store.promote_hypothesis_to_claim(
            claim_id=f"clm_{cid}",
            hypothesis_id=hyp.hypothesis_id,
            claim_type=claim_type,
            description=cid,
            required_evidence_categories=cats,
            policy_version=policy.policy_version,
            provenance=prov,
            component=comp,
        )

    # --- Transition path 1: UNVERIFIED -> INCONCLUSIVE -> INCONCLUSIVE -> VERIFIED -> VERIFIED -> STALE -> STALE -> VERIFIED ---
    c1 = _create_claim("xss", "reflected_xss", ("http_reflection_check", "content_type_check"))
    assert store.get_claim(c1.claim_id).verification_status == ClaimStatus.UNVERIFIED

    # UNVERIFIED -> INCONCLUSIVE (no evidence)
    assert store.verify_claim(c1.claim_id).outcome == VerificationOutcome.INCONCLUSIVE
    assert store.get_claim(c1.claim_id).verification_status == ClaimStatus.INCONCLUSIVE

    # Add partial evidence (reflection only) -> INCONCLUSIVE -> INCONCLUSIVE
    ev_refl = store.record_evidence(
        EvidenceItem(
            evidence_id="ev_refl_1",
            experiment_id=exp.experiment_id,
            asset_id=asset.asset_id,
            asset_state_version_id=state1.state_version_id,
            target_state_version=1,
            source="synthetic-http-probe",
            tool_version="probe-v1.0.0",
            evidence_type="http_reflection_check",
            component="auth",
            payload={"probe_marker": "VERITAS_XSS", "reflected_unescaped": True},
            provenance=prov,
        )
    )
    assert store.verify_claim(c1.claim_id).outcome == VerificationOutcome.INCONCLUSIVE
    assert store.get_claim(c1.claim_id).verification_status == ClaimStatus.INCONCLUSIVE

    # Add content_type_check (executable text/html) -> INCONCLUSIVE -> VERIFIED
    ev_ct = store.record_evidence(
        EvidenceItem(
            evidence_id="ev_ct_1",
            experiment_id=exp.experiment_id,
            asset_id=asset.asset_id,
            asset_state_version_id=state1.state_version_id,
            target_state_version=1,
            source="synthetic-http-probe",
            tool_version="probe-v1.0.0",
            evidence_type="content_type_check",
            component="auth",
            payload={"content_type": "text/html", "executable_context": True},
            provenance=prov,
        )
    )
    res_xss = store.verify_claim(c1.claim_id)
    assert res_xss.outcome == VerificationOutcome.VERIFIED
    assert res_xss.obligations_checked == ("unescaped_marker_reflection", "executable_content_type")
    assert store.get_claim(c1.claim_id).verification_status == ClaimStatus.VERIFIED

    # State advances on unrelated component 'cache' -> VERIFIED -> VERIFIED
    state2, _ = store.advance_asset_state(
        asset.asset_id,
        {"auth": "1.0.0", "cache": "1.0.1"},
        "Cache bump only",
    )
    assert store.verify_claim(c1.claim_id).outcome == VerificationOutcome.VERIFIED
    assert store.get_claim(c1.claim_id).verification_status == ClaimStatus.VERIFIED

    # State advances on 'auth' -> VERIFIED -> STALE
    state3, _ = store.advance_asset_state(
        asset.asset_id,
        {"auth": "1.0.1", "cache": "1.0.1"},
        "Auth patch applied",
    )
    assert store.get_claim(c1.claim_id).verification_status == ClaimStatus.STALE

    # Re-verify before fresh state3 evidence -> STALE -> STALE
    assert store.verify_claim(c1.claim_id).outcome == VerificationOutcome.STALE
    assert store.get_claim(c1.claim_id).verification_status == ClaimStatus.STALE

    # Collect partial fresh state3 evidence -> STALE -> INCONCLUSIVE
    ev_refl_v3 = store.record_evidence(
        EvidenceItem(
            evidence_id="ev_refl_3",
            experiment_id=exp.experiment_id,
            asset_id=asset.asset_id,
            asset_state_version_id=state3.state_version_id,
            target_state_version=3,
            source="synthetic-http-probe",
            tool_version="probe-v1.0.0",
            evidence_type="http_reflection_check",
            component="auth",
            payload={"probe_marker": "VERITAS_XSS", "reflected_unescaped": True},
            provenance=prov,
        )
    )
    assert store.verify_claim(c1.claim_id).outcome == VerificationOutcome.INCONCLUSIVE

    # Complete state3 evidence -> VERIFIED; then add non-executable content-type -> VERIFIED -> REJECTED
    store.record_evidence(
        EvidenceItem(
            evidence_id="ev_ct_3",
            experiment_id=exp.experiment_id,
            asset_id=asset.asset_id,
            asset_state_version_id=state3.state_version_id,
            target_state_version=3,
            source="synthetic-http-probe",
            tool_version="probe-v1.0.0",
            evidence_type="content_type_check",
            component="auth",
            payload={"content_type": "text/html", "executable_context": True},
            provenance=prov,
        )
    )
    assert store.verify_claim(c1.claim_id).outcome == VerificationOutcome.VERIFIED

    ev_ct_json = store.record_evidence(
        EvidenceItem(
            evidence_id="ev_ct_json",
            experiment_id=exp.experiment_id,
            asset_id=asset.asset_id,
            asset_state_version_id=state3.state_version_id,
            target_state_version=3,
            source="synthetic-http-probe",
            tool_version="probe-v1.0.0",
            evidence_type="content_type_check",
            component="auth",
            payload={"content_type": "application/json", "executable_context": False},
            provenance=prov,
        )
    )
    assert store.verify_claim(c1.claim_id).outcome == VerificationOutcome.REJECTED
    assert store.get_claim(c1.claim_id).verification_status == ClaimStatus.REJECTED

    # --- Transition path 2: UNVERIFIED -> VERIFIED -> STALE -> REJECTED (patch verified) ---
    c2 = _create_claim("cookie", "insecure_cookie", ("cookie_flag_check",), comp="cache")
    store.record_evidence(
        EvidenceItem(
            evidence_id="ev_ck_v3",
            experiment_id=exp.experiment_id,
            asset_id=asset.asset_id,
            asset_state_version_id=state3.state_version_id,
            target_state_version=3,
            source="synthetic-http-probe",
            tool_version="probe-v1.0.0",
            evidence_type="cookie_flag_check",
            component="cache",
            payload={"cookie_name": "sid", "http_only": False, "secure": False},
            provenance=prov,
        )
    )
    assert store.verify_claim(c2.claim_id).outcome == VerificationOutcome.VERIFIED
    state4, _ = store.advance_asset_state(
        asset.asset_id,
        {"auth": "1.0.1", "cache": "1.0.2"},
        "Cookie flags hardened",
    )
    assert store.get_claim(c2.claim_id).verification_status == ClaimStatus.STALE

    store.record_evidence(
        EvidenceItem(
            evidence_id="ev_ck_v4_fixed",
            experiment_id=exp.experiment_id,
            asset_id=asset.asset_id,
            asset_state_version_id=state4.state_version_id,
            target_state_version=4,
            source="synthetic-http-probe",
            tool_version="probe-v1.0.0",
            evidence_type="cookie_flag_check",
            component="cache",
            payload={"cookie_name": "sid", "http_only": True, "secure": True},
            provenance=prov,
        )
    )
    assert store.verify_claim(c2.claim_id).outcome == VerificationOutcome.REJECTED

    # --- Transition path 3: UNVERIFIED -> REJECTED & SQLi / AuthBypass / Debug obligations ---
    c3 = _create_claim("sqli_ok", "sqli_injection", ("sqli_differential_probe",), comp="auth")
    ev_sqli_ok = store.record_evidence(
        EvidenceItem(
            evidence_id="ev_sqli_ok",
            experiment_id=exp.experiment_id,
            asset_id=asset.asset_id,
            asset_state_version_id=state4.state_version_id,
            target_state_version=4,
            source="synthetic-http-probe",
            tool_version="probe-v1.0.0",
            evidence_type="sqli_differential_probe",
            component="auth",
            payload={
                "parameter": "user",
                "baseline_status": 200,
                "probe_status": 500,
                "db_error_or_boolean_diff": True,
                "reproducible_across_trials": True,
            },
            provenance=prov,
        )
    )
    assert store.verify_claim(c3.claim_id).outcome == VerificationOutcome.VERIFIED

    c4 = _create_claim("auth_ok", "auth_bypass", ("endpoint_probe", "token_validation_check"), comp="auth")
    store.record_evidence(
        EvidenceItem(
            evidence_id="ev_ep_bypass",
            experiment_id=exp.experiment_id,
            asset_id=asset.asset_id,
            asset_state_version_id=state4.state_version_id,
            target_state_version=4,
            source="synthetic-http-probe",
            tool_version="probe-v1.0.0",
            evidence_type="endpoint_probe",
            component="auth",
            payload={"path": "/admin", "status_code": 200, "auth_required": False, "sensitive_body_observed": True},
            provenance=prov,
        )
    )
    store.record_evidence(
        EvidenceItem(
            evidence_id="ev_tok_bypass",
            experiment_id=exp.experiment_id,
            asset_id=asset.asset_id,
            asset_state_version_id=state4.state_version_id,
            target_state_version=4,
            source="synthetic-http-probe",
            tool_version="probe-v1.0.0",
            evidence_type="token_validation_check",
            component="auth",
            payload={"token_accepted_without_auth": True},
            provenance=prov,
        )
    )
    assert store.verify_claim(c4.claim_id).outcome == VerificationOutcome.VERIFIED

    # ExposedDebugEndpoint: 500 status without auth_required -> INCONCLUSIVE
    c5 = _create_claim("dbg_500", "exposed_debug_endpoint", ("endpoint_probe",), comp="cache")
    store.record_evidence(
        EvidenceItem(
            evidence_id="ev_dbg_500",
            experiment_id=exp.experiment_id,
            asset_id=asset.asset_id,
            asset_state_version_id=state4.state_version_id,
            target_state_version=4,
            source="synthetic-http-probe",
            tool_version="probe-v1.0.0",
            evidence_type="endpoint_probe",
            component="cache",
            payload={"path": "/debug", "status_code": 500, "auth_required": False, "sensitive_body_observed": True},
            provenance=prov,
        )
    )
    assert store.verify_claim(c5.claim_id).outcome == VerificationOutcome.INCONCLUSIVE

    # Keep unused variables clearly referenced for audit sanity.
    assert ev_refl.evidence_id and ev_ct.evidence_id and ev_refl_v3.evidence_id
    assert ev_ct_json.evidence_id and ev_sqli_ok.evidence_id


def test_v1_to_v2_schema_migration(tmp_path: Path) -> None:
    """Verify forward SQLite migration from schema v1 to v2."""
    db_path = tmp_path / "upgrade.db"
    conn = sqlite3.connect(db_path)
    conn.execute(
        """
        CREATE TABLE schema_migrations (
            version INTEGER PRIMARY KEY,
            name TEXT NOT NULL,
            checksum TEXT NOT NULL,
            applied_at TEXT NOT NULL
        );
        """
    )
    step1 = MIGRATIONS[0]
    conn.executescript(step1.sql)
    conn.execute(
        "INSERT INTO schema_migrations (version, name, checksum, applied_at) VALUES (?, ?, ?, ?)",
        (step1.version, step1.name, step1.checksum, "2026-12-11T00:00:00+00:00"),
    )
    conn.commit()
    conn.close()

    store = VeritasStore(db_path)
    assert store.schema_version() == 3
