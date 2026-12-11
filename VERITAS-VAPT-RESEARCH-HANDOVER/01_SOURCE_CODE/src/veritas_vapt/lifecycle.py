"""Deterministic claim verification engine for VERITAS-VAPT."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from collections.abc import Set as AbstractSet
from datetime import datetime

from veritas_vapt.models import (
    Asset,
    AssetStateVersion,
    Claim,
    ClaimStatus,
    ContradictoryEvidence,
    EvidenceItem,
    EvidenceStatus,
    PolicyVersionRecord,
    VerificationOutcome,
    VerificationReasonCode,
    VerificationResult,
    compute_canonical_sha256,
    deterministic_id,
    utc_now,
)
from veritas_vapt.obligations import ProofObligationRegistry

VERIFIER_NAME = "deterministic-evidence-verifier"
VERIFIER_VERSION = "verifier-v0.4.0"


def outcome_to_claim_status(outcome: VerificationOutcome) -> ClaimStatus:
    """Map a deterministic VerificationOutcome to its corresponding ClaimStatus."""
    mapping = {
        VerificationOutcome.VERIFIED: ClaimStatus.VERIFIED,
        VerificationOutcome.REJECTED: ClaimStatus.REJECTED,
        VerificationOutcome.INCONCLUSIVE: ClaimStatus.INCONCLUSIVE,
        VerificationOutcome.STALE: ClaimStatus.STALE,
    }
    return mapping[outcome]


def _component_unchanged_across_states(
    component: str | None,
    origin_state_version_id: str,
    active_state: AssetStateVersion,
    states_by_id: Mapping[str, AssetStateVersion] | None,
) -> bool:
    """Return True if origin matches active_state or its declared component is unchanged."""
    if origin_state_version_id == active_state.state_version_id:
        return True
    if component is None or states_by_id is None:
        return False
    origin_state = states_by_id.get(origin_state_version_id)
    if origin_state is None or origin_state.asset_id != active_state.asset_id:
        return False
    origin_val = origin_state.components.get(component)
    active_val = active_state.components.get(component)
    return origin_val is not None and origin_val == active_val


def _expected_provenance_id(item: EvidenceItem) -> str:
    prov = item.provenance
    return deterministic_id(
        "prov",
        {
            "model_id": prov.model_id,
            "model_version": prov.model_version,
            "prompt_version": prov.prompt_version,
            "tool_name": prov.tool_name,
            "tool_version": prov.tool_version,
            "policy_version": prov.policy_version,
            "operator_or_agent": prov.operator_or_agent,
            "source_execution_id": prov.source_execution_id,
        },
    )


def _build_result(
    claim: Claim,
    active_state: AssetStateVersion,
    verifier_name: str,
    verifier_version: str,
    outcome: VerificationOutcome,
    reason_code: VerificationReasonCode,
    rationale: str,
    obligations_checked: tuple[str, ...] = (),
    supporting_evidence_ids: tuple[str, ...] = (),
    contradictory_evidence_ids: tuple[str, ...] = (),
    missing_evidence_categories: tuple[str, ...] = (),
) -> VerificationResult:
    return VerificationResult(
        claim_id=claim.claim_id,
        experiment_id=claim.experiment_id,
        asset_id=claim.asset_id,
        asset_state_version_id=active_state.state_version_id,
        policy_version=claim.policy_version,
        verifier_name=verifier_name,
        verifier_version=verifier_version,
        outcome=outcome,
        reason_code=reason_code,
        obligations_checked=obligations_checked,
        supporting_evidence_ids=supporting_evidence_ids,
        contradictory_evidence_ids=contradictory_evidence_ids,
        missing_evidence_categories=missing_evidence_categories,
        rationale=rationale,
    )


def verify_claim_deterministically(
    claim: Claim,
    active_state: AssetStateVersion,
    evidence_items: Sequence[EvidenceItem],
    policy_record: PolicyVersionRecord | None = None,
    verifier_name: str = VERIFIER_NAME,
    verifier_version: str = VERIFIER_VERSION,
    states_by_id: Mapping[str, AssetStateVersion] | None = None,
    assets_by_id: Mapping[str, Asset] | None = None,
    candidate_evidence_ids: Sequence[str] | None = None,
    obligation_registry: ProofObligationRegistry | None = None,
    evaluation_time: datetime | None = None,
    max_evidence_age_seconds: int | None = None,
    unchanged_evidence_ids: AbstractSet[str] | None = None,
) -> tuple[VerificationResult, tuple[ContradictoryEvidence, ...]]:
    """Deterministically verify a Claim across all 9 mandatory epistemic checks.

    Never uses an LLM or model confidence. Returns (VerificationResult, ContradictoryEvidence...).
    """
    registry = obligation_registry or ProofObligationRegistry()
    eval_time = evaluation_time or utc_now()

    # Check 8: Applicable verification policy.
    if policy_record is None or policy_record.policy_version != claim.policy_version:
        return (
            _build_result(
                claim,
                active_state,
                verifier_name,
                verifier_version,
                VerificationOutcome.REJECTED,
                VerificationReasonCode.POLICY_NOT_APPLICABLE,
                f"Applicable verification policy '{claim.policy_version}' is missing or mismatched.",
            ),
            (),
        )
    if policy_record.rules_hash != compute_canonical_sha256(policy_record.rules):
        return (
            _build_result(
                claim,
                active_state,
                verifier_name,
                verifier_version,
                VerificationOutcome.REJECTED,
                VerificationReasonCode.POLICY_NOT_APPLICABLE,
                f"Policy '{policy_record.policy_version}' failed rules_hash integrity check.",
            ),
            (),
        )
    rules = policy_record.rules
    if (
        rules.get("allow_public_targets") is True
        or rules.get("treat_missing_evidence_as_absent") is True
        or rules.get("require_evidence") is False
    ):
        return (
            _build_result(
                claim,
                active_state,
                verifier_name,
                verifier_version,
                VerificationOutcome.REJECTED,
                VerificationReasonCode.POLICY_VIOLATION,
                f"Policy '{policy_record.policy_version}' violates mandatory epistemic safety rules.",
            ),
            (),
        )

    effective_max_age = (
        max_evidence_age_seconds
        if max_evidence_age_seconds is not None
        else rules.get("max_evidence_age_seconds")
    )

    # Check 6a: Claim-specific proof-obligation lookup.
    obligation = registry.get(claim.claim_type)
    if obligation is None:
        return (
            _build_result(
                claim,
                active_state,
                verifier_name,
                verifier_version,
                VerificationOutcome.INCONCLUSIVE,
                VerificationReasonCode.UNSUPPORTED_CLAIM_TYPE,
                f"No deterministic proof obligation registered for claim_type '{claim.claim_type}'.",
                missing_evidence_categories=claim.required_evidence_categories,
            ),
            (),
        )
    missing_from_claim = tuple(
        cat
        for cat in obligation.required_categories
        if cat not in claim.required_evidence_categories
    )
    if missing_from_claim:
        return (
            _build_result(
                claim,
                active_state,
                verifier_name,
                verifier_version,
                VerificationOutcome.INCONCLUSIVE,
                VerificationReasonCode.MISSING_REQUIRED_CATEGORY,
                f"Claim omits required evidence categories for '{claim.claim_type}': {list(missing_from_claim)}.",
                obligations_checked=obligation.obligation_names,
                missing_evidence_categories=missing_from_claim,
            ),
            (),
        )

    # Check 3 & 9 (Pre-check): Target identity & active state version.
    if active_state.asset_id != claim.asset_id:
        return (
            _build_result(
                claim,
                active_state,
                verifier_name,
                verifier_version,
                VerificationOutcome.REJECTED,
                VerificationReasonCode.CROSS_ASSET_EVIDENCE,
                f"Active state belongs to asset '{active_state.asset_id}', expected '{claim.asset_id}'.",
                obligations_checked=obligation.obligation_names,
            ),
            (),
        )
    if not active_state.is_active:
        return (
            _build_result(
                claim,
                active_state,
                verifier_name,
                verifier_version,
                VerificationOutcome.REJECTED,
                VerificationReasonCode.STATE_VERSION_INACTIVE,
                f"State version '{active_state.state_version_id}' is inactive.",
                obligations_checked=obligation.obligation_names,
            ),
            (),
        )

    # Check 1 & 3: Evidence selection & identity enforcement.
    required_set = set(claim.required_evidence_categories)
    excluded_other_assets: list[str] = []
    scoped_items: list[EvidenceItem] = []

    if candidate_evidence_ids is not None:
        requested = set(candidate_evidence_ids)
        selected = [item for item in evidence_items if item.evidence_id in requested]
        if len(selected) != len(requested):
            found = {item.evidence_id for item in selected}
            missing = sorted(requested - found)
            return (
                _build_result(
                    claim,
                    active_state,
                    verifier_name,
                    verifier_version,
                    VerificationOutcome.INCONCLUSIVE,
                    VerificationReasonCode.MISSING_EVIDENCE,
                    f"Referenced evidence ID(s) missing: {', '.join(missing)}.",
                    obligations_checked=obligation.obligation_names,
                    missing_evidence_categories=claim.required_evidence_categories,
                ),
                (),
            )
        for item in selected:
            if assets_by_id is not None:
                ev_asset = assets_by_id.get(item.asset_id)
                if ev_asset is not None and ev_asset.target_id != active_state.target_id:
                    return (
                        _build_result(
                            claim,
                            active_state,
                            verifier_name,
                            verifier_version,
                            VerificationOutcome.REJECTED,
                            VerificationReasonCode.CROSS_TARGET_EVIDENCE,
                            f"Cross-target mismatch: evidence '{item.evidence_id}' belongs to target "
                            f"'{ev_asset.target_id}', expected '{active_state.target_id}'.",
                            obligations_checked=obligation.obligation_names,
                        ),
                        (),
                    )
            if item.asset_id != claim.asset_id:
                return (
                    _build_result(
                        claim,
                        active_state,
                        verifier_name,
                        verifier_version,
                        VerificationOutcome.REJECTED,
                        VerificationReasonCode.CROSS_ASSET_EVIDENCE,
                        f"Cross-asset mismatch: evidence '{item.evidence_id}' belongs to asset "
                        f"'{item.asset_id}', expected '{claim.asset_id}'.",
                        obligations_checked=obligation.obligation_names,
                    ),
                    (),
                )
            if item.experiment_id != claim.experiment_id:
                return (
                    _build_result(
                        claim,
                        active_state,
                        verifier_name,
                        verifier_version,
                        VerificationOutcome.REJECTED,
                        VerificationReasonCode.CROSS_EXPERIMENT_EVIDENCE,
                        f"Cross-experiment mismatch: evidence '{item.evidence_id}' belongs to "
                        f"experiment '{item.experiment_id}', expected '{claim.experiment_id}'.",
                        obligations_checked=obligation.obligation_names,
                    ),
                    (),
                )
            if claim.component is not None and item.component != claim.component:
                return (
                    _build_result(
                        claim,
                        active_state,
                        verifier_name,
                        verifier_version,
                        VerificationOutcome.REJECTED,
                        VerificationReasonCode.COMPONENT_MISMATCH,
                        f"Component mismatch: evidence '{item.evidence_id}' belongs to component "
                        f"'{item.component}', expected '{claim.component}'.",
                        obligations_checked=obligation.obligation_names,
                    ),
                    (),
                )
            if item.evidence_type in required_set:
                scoped_items.append(item)
    else:
        for item in evidence_items:
            if item.experiment_id != claim.experiment_id:
                continue
            if item.evidence_type not in required_set:
                continue
            if item.asset_id != claim.asset_id:
                if item.status == EvidenceStatus.VALID:
                    excluded_other_assets.append(item.asset_id)
                continue
            if claim.component is not None and item.component != claim.component:
                continue
            scoped_items.append(item)

    # Check 2 & 4: Integrity & Provenance checks on all scoped evidence items.
    for item in scoped_items:
        if item.integrity_hash != item.expected_integrity_hash():
            return (
                _build_result(
                    claim,
                    active_state,
                    verifier_name,
                    verifier_version,
                    VerificationOutcome.REJECTED,
                    VerificationReasonCode.INTEGRITY_HASH_MISMATCH,
                    f"Evidence '{item.evidence_id}' failed canonical SHA-256 integrity verification.",
                    obligations_checked=obligation.obligation_names,
                ),
                (),
            )
        if (
            item.source != item.provenance.tool_name
            or item.tool_version != item.provenance.tool_version
            or item.provenance.provenance_id != _expected_provenance_id(item)
        ):
            return (
                _build_result(
                    claim,
                    active_state,
                    verifier_name,
                    verifier_version,
                    VerificationOutcome.REJECTED,
                    VerificationReasonCode.PROVENANCE_INVALID,
                    f"Evidence '{item.evidence_id}' failed provenance consistency check.",
                    obligations_checked=obligation.obligation_names,
                ),
                (),
            )
        if item.provenance.policy_version != claim.policy_version:
            return (
                _build_result(
                    claim,
                    active_state,
                    verifier_name,
                    verifier_version,
                    VerificationOutcome.REJECTED,
                    VerificationReasonCode.PROVENANCE_POLICY_MISMATCH,
                    f"Evidence '{item.evidence_id}' provenance policy '{item.provenance.policy_version}' "
                    f"does not match claim policy '{claim.policy_version}'.",
                    obligations_checked=obligation.obligation_names,
                ),
                (),
            )

    # Check 5 & 9: Freshness & relevant target-state version.
    fresh_valid: list[EvidenceItem] = []
    saw_stale_for_state = False
    saw_expired = False

    for item in scoped_items:
        state_ok = (
            (unchanged_evidence_ids is not None and item.evidence_id in unchanged_evidence_ids)
            or _component_unchanged_across_states(
                item.component, item.asset_state_version_id, active_state, states_by_id
            )
        )
        if (
            item.asset_state_version_id == active_state.state_version_id
            and item.target_state_version != active_state.version_number
        ):
            state_ok = False

        if item.status != EvidenceStatus.VALID or not state_ok:
            saw_stale_for_state = True
            continue

        if effective_max_age is not None:
            age_seconds = (eval_time - item.collected_at).total_seconds()
            if age_seconds > effective_max_age:
                saw_expired = True
                continue

        fresh_valid.append(item)

    was_previously_verified = claim.verification_status in {
        ClaimStatus.VERIFIED,
        ClaimStatus.STALE,
    }
    claim_state_ok = _component_unchanged_across_states(
        claim.component, claim.asset_state_version_id, active_state, states_by_id
    )

    if not fresh_valid:
        if was_previously_verified:
            if saw_expired:
                reason = VerificationReasonCode.EVIDENCE_EXPIRED
                msg = "Previously verified claim evidence exceeded max_evidence_age_seconds."
            elif saw_stale_for_state:
                reason = VerificationReasonCode.EVIDENCE_STALE_FOR_STATE
                msg = "Previously verified claim relies on evidence that is no longer valid for the active target state."
            elif not claim_state_ok:
                reason = VerificationReasonCode.STATE_VERSION_CHANGED
                msg = "Target state changed since claim was verified; no fresh evidence exists in active state."
            else:
                reason = VerificationReasonCode.EVIDENCE_STALE_FOR_STATE
                msg = "Previously verified claim has no remaining valid evidence for active state."
            return (
                _build_result(
                    claim,
                    active_state,
                    verifier_name,
                    verifier_version,
                    VerificationOutcome.STALE,
                    reason,
                    msg,
                    obligations_checked=obligation.obligation_names,
                    missing_evidence_categories=claim.required_evidence_categories,
                ),
                (),
            )

        if saw_expired:
            reason = VerificationReasonCode.EVIDENCE_EXPIRED
            msg = "Collected evidence exceeded max_evidence_age_seconds; missing fresh evidence does not prove security."
        elif saw_stale_for_state:
            reason = VerificationReasonCode.STALE_EVIDENCE_ONLY
            msg = "Only stale or invalidated evidence exists for this claim; missing fresh evidence does not prove security."
        else:
            reason = VerificationReasonCode.MISSING_EVIDENCE
            asset_note = (
                f" Excluded observation(s) from unrelated asset(s): {', '.join(sorted(set(excluded_other_assets)))}."
                if excluded_other_assets
                else ""
            )
            msg = (
                f"No valid fresh evidence matching categories {list(claim.required_evidence_categories)} "
                f"for asset '{claim.asset_id}'; missing evidence does not prove security.{asset_note}"
            )
        return (
            _build_result(
                claim,
                active_state,
                verifier_name,
                verifier_version,
                VerificationOutcome.INCONCLUSIVE,
                reason,
                msg,
                obligations_checked=obligation.obligation_names,
                missing_evidence_categories=claim.required_evidence_categories,
            ),
            (),
        )

    # Check 6 & 7: Claim-specific proof obligations & contradictory evidence.
    evaluation = obligation.evaluate(claim, fresh_valid, active_state.state_version_id)
    return (
        _build_result(
            claim,
            active_state,
            verifier_name,
            verifier_version,
            evaluation.outcome,
            evaluation.reason_code,
            evaluation.detail,
            obligations_checked=evaluation.obligations_checked,
            supporting_evidence_ids=evaluation.supporting_evidence_ids,
            contradictory_evidence_ids=evaluation.contradictory_evidence_ids,
            missing_evidence_categories=evaluation.missing_categories,
        ),
        evaluation.contradictions,
    )
