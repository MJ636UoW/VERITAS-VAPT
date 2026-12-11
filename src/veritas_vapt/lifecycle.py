"""Deterministic claim verification and state-aware evidence lifecycle rules."""

from __future__ import annotations

from collections.abc import Mapping, Sequence

from veritas_vapt.errors import ClaimVerificationError, EvidenceIntegrityError
from veritas_vapt.models import (
    AssetStateVersion,
    Claim,
    ClaimStatus,
    ContradictoryEvidence,
    EvidenceItem,
    EvidenceStatus,
    VerificationOutcome,
    VerificationResult,
)

VERIFIER_NAME = "deterministic-evidence-verifier"
VERIFIER_VERSION = "verifier-v0.3.0"


def outcome_to_claim_status(outcome: VerificationOutcome) -> ClaimStatus:
    """Map a deterministic VerificationOutcome to its corresponding ClaimStatus."""
    mapping = {
        VerificationOutcome.VERIFIED_PRESENT: ClaimStatus.VERIFIED_PRESENT,
        VerificationOutcome.REFUTED: ClaimStatus.REFUTED,
        VerificationOutcome.INDETERMINATE_MISSING_EVIDENCE: (
            ClaimStatus.INDETERMINATE_MISSING_EVIDENCE
        ),
        VerificationOutcome.INDETERMINATE_CONFLICTING_EVIDENCE: (
            ClaimStatus.INDETERMINATE_CONFLICTING_EVIDENCE
        ),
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


def verify_claim_deterministically(
    claim: Claim,
    active_state: AssetStateVersion,
    evidence_items: Sequence[EvidenceItem],
    verifier_name: str = VERIFIER_NAME,
    verifier_version: str = VERIFIER_VERSION,
    states_by_id: Mapping[str, AssetStateVersion] | None = None,
    candidate_evidence_ids: Sequence[str] | None = None,
) -> tuple[VerificationResult, tuple[ContradictoryEvidence, ...]]:
    """Evaluate a Claim deterministically from asset-matched, valid EvidenceItems.

    Model confidence is never considered. Missing evidence yields
    INDETERMINATE_MISSING_EVIDENCE; conflicting evidence produces explicit
    ContradictoryEvidence records and INDETERMINATE_CONFLICTING_EVIDENCE.
    """
    if active_state.asset_id != claim.asset_id:
        raise ClaimVerificationError(
            f"Asset mismatch: claim asset '{claim.asset_id}' != state asset '{active_state.asset_id}'."
        )
    if not active_state.is_active:
        raise ClaimVerificationError(
            f"State version '{active_state.state_version_id}' is not active for asset '{claim.asset_id}'."
        )

    if not _component_unchanged_across_states(
        claim.component, claim.asset_state_version_id, active_state, states_by_id
    ):
        return (
            VerificationResult(
                claim_id=claim.claim_id,
                experiment_id=claim.experiment_id,
                asset_id=claim.asset_id,
                asset_state_version_id=active_state.state_version_id,
                policy_version=claim.policy_version,
                verifier_name=verifier_name,
                verifier_version=verifier_version,
                outcome=VerificationOutcome.INDETERMINATE_MISSING_EVIDENCE,
                missing_evidence_categories=claim.required_evidence_categories,
                rationale=(
                    f"Claim belongs to state '{claim.asset_state_version_id}', which does not match "
                    f"active state '{active_state.state_version_id}' for component '{claim.component}'."
                ),
            ),
            (),
        )

    items_to_check = evidence_items
    if candidate_evidence_ids is not None:
        requested = set(candidate_evidence_ids)
        items_to_check = [item for item in evidence_items if item.evidence_id in requested]
        if len(items_to_check) != len(requested):
            found_ids = {item.evidence_id for item in items_to_check}
            missing = sorted(requested - found_ids)
            raise EvidenceIntegrityError(
                f"Referenced evidence ID(s) not found: {', '.join(missing)}."
            )
        for item in items_to_check:
            if item.asset_id != claim.asset_id:
                raise EvidenceIntegrityError(
                    f"Cross-asset mismatch: evidence '{item.evidence_id}' belongs to "
                    f"asset '{item.asset_id}', expected '{claim.asset_id}'."
                )
            if item.experiment_id != claim.experiment_id:
                raise EvidenceIntegrityError(
                    f"Cross-experiment mismatch: evidence '{item.evidence_id}' belongs to "
                    f"experiment '{item.experiment_id}', expected '{claim.experiment_id}'."
                )
            if claim.component is not None and item.component != claim.component:
                raise EvidenceIntegrityError(
                    f"Component mismatch: evidence '{item.evidence_id}' belongs to "
                    f"component '{item.component}', expected '{claim.component}'."
                )

    required_set = set(claim.required_evidence_categories)
    matching_valid: list[EvidenceItem] = []
    excluded_other_assets: list[str] = []
    for item in items_to_check:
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
        if item.status != EvidenceStatus.VALID:
            continue
        if not _component_unchanged_across_states(
            item.component, item.asset_state_version_id, active_state, states_by_id
        ):
            continue

        if item.integrity_hash != item.expected_integrity_hash():
            raise EvidenceIntegrityError(
                f"Evidence '{item.evidence_id}' failed integrity hash verification."
            )
        matching_valid.append(item)

    observed_categories = {item.evidence_type for item in matching_valid}
    missing_categories = tuple(
        cat for cat in claim.required_evidence_categories if cat not in observed_categories
    )

    if not matching_valid:
        asset_note = ""
        if excluded_other_assets:
            distinct_assets = ", ".join(sorted(set(excluded_other_assets)))
            asset_note = f" Excluded observation(s) from unrelated asset(s): {distinct_assets}."
        return (
            VerificationResult(
                claim_id=claim.claim_id,
                experiment_id=claim.experiment_id,
                asset_id=claim.asset_id,
                asset_state_version_id=active_state.state_version_id,
                policy_version=claim.policy_version,
                verifier_name=verifier_name,
                verifier_version=verifier_version,
                outcome=VerificationOutcome.INDETERMINATE_MISSING_EVIDENCE,
                missing_evidence_categories=missing_categories,
                rationale=(
                    f"No valid evidence matching required categories "
                    f"{list(claim.required_evidence_categories)} for asset '{claim.asset_id}'; "
                    f"missing evidence does not prove absence.{asset_note}"
                ),
            ),
            (),
        )

    positive_ids: list[str] = []
    negative_ids: list[str] = []
    for item in matching_valid:
        flag = item.payload.get("finding_observed")
        if not isinstance(flag, bool):
            return (
                VerificationResult(
                    claim_id=claim.claim_id,
                    experiment_id=claim.experiment_id,
                    asset_id=claim.asset_id,
                    asset_state_version_id=active_state.state_version_id,
                    policy_version=claim.policy_version,
                    verifier_name=verifier_name,
                    verifier_version=verifier_version,
                    outcome=VerificationOutcome.INDETERMINATE_MISSING_EVIDENCE,
                    missing_evidence_categories=missing_categories,
                    rationale=(
                        f"Evidence '{item.evidence_id}' lacks a boolean 'finding_observed' field."
                    ),
                ),
                (),
            )
        if flag:
            positive_ids.append(item.evidence_id)
        else:
            negative_ids.append(item.evidence_id)

    if positive_ids and negative_ids:
        anchor_pos = positive_ids[0]
        contradictions = tuple(
            ContradictoryEvidence(
                claim_id=claim.claim_id,
                evidence_id=neg_id,
                conflicting_with_evidence_id=anchor_pos,
                asset_id=claim.asset_id,
                asset_state_version_id=active_state.state_version_id,
                reason=(
                    f"Negative evidence '{neg_id}' conflicts with positive evidence '{anchor_pos}'."
                ),
            )
            for neg_id in negative_ids
        )
        return (
            VerificationResult(
                claim_id=claim.claim_id,
                experiment_id=claim.experiment_id,
                asset_id=claim.asset_id,
                asset_state_version_id=active_state.state_version_id,
                policy_version=claim.policy_version,
                verifier_name=verifier_name,
                verifier_version=verifier_version,
                outcome=VerificationOutcome.INDETERMINATE_CONFLICTING_EVIDENCE,
                supporting_evidence_ids=tuple(positive_ids),
                contradictory_evidence_ids=tuple(negative_ids),
                missing_evidence_categories=missing_categories,
                rationale="Conflicting positive and negative observations recorded for this asset and state.",
            ),
            contradictions,
        )

    if missing_categories:
        return (
            VerificationResult(
                claim_id=claim.claim_id,
                experiment_id=claim.experiment_id,
                asset_id=claim.asset_id,
                asset_state_version_id=active_state.state_version_id,
                policy_version=claim.policy_version,
                verifier_name=verifier_name,
                verifier_version=verifier_version,
                outcome=VerificationOutcome.INDETERMINATE_MISSING_EVIDENCE,
                supporting_evidence_ids=tuple(positive_ids),
                contradictory_evidence_ids=tuple(negative_ids),
                missing_evidence_categories=missing_categories,
                rationale=(
                    f"Missing required evidence categories {list(missing_categories)} for asset '{claim.asset_id}'."
                ),
            ),
            (),
        )

    if positive_ids:
        return (
            VerificationResult(
                claim_id=claim.claim_id,
                experiment_id=claim.experiment_id,
                asset_id=claim.asset_id,
                asset_state_version_id=active_state.state_version_id,
                policy_version=claim.policy_version,
                verifier_name=verifier_name,
                verifier_version=verifier_version,
                outcome=VerificationOutcome.VERIFIED_PRESENT,
                supporting_evidence_ids=tuple(positive_ids),
                rationale=(
                    f"Verified for asset '{claim.asset_id}' across required categories "
                    f"by {len(positive_ids)} valid evidence item(s)."
                ),
            ),
            (),
        )

    return (
        VerificationResult(
            claim_id=claim.claim_id,
            experiment_id=claim.experiment_id,
            asset_id=claim.asset_id,
            asset_state_version_id=active_state.state_version_id,
            policy_version=claim.policy_version,
            verifier_name=verifier_name,
            verifier_version=verifier_version,
            outcome=VerificationOutcome.REFUTED,
            contradictory_evidence_ids=tuple(negative_ids),
            rationale=(
                f"Refuted for asset '{claim.asset_id}' within tested scope and state "
                f"'{active_state.state_version_id}' by {len(negative_ids)} valid negative observation(s)."
            ),
        ),
        (),
    )
