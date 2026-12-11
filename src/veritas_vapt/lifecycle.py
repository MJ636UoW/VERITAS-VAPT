"""Deterministic claim verification and state-aware evidence lifecycle rules."""

from __future__ import annotations

from collections.abc import Mapping, Sequence

from veritas_vapt.errors import ClaimVerificationError, EvidenceIntegrityError
from veritas_vapt.models import (
    Claim,
    ClaimStatus,
    EvidenceRecord,
    EvidenceStatus,
    TargetStateSnapshot,
    VerificationOutcome,
    VerificationRecord,
    compute_canonical_sha256,
)

VERIFIER_NAME = "deterministic-evidence-verifier"
VERIFIER_VERSION = "verifier-v0.2.0"


def outcome_to_claim_status(outcome: VerificationOutcome) -> ClaimStatus:
    """Map a deterministic VerificationOutcome to its corresponding ClaimStatus."""
    mapping = {
        VerificationOutcome.VERIFIED_PRESENT: ClaimStatus.VERIFIED_PRESENT,
        VerificationOutcome.REFUTED: ClaimStatus.REFUTED,
        VerificationOutcome.INDETERMINATE_MISSING_EVIDENCE: (
            ClaimStatus.INDETERMINATE_MISSING_EVIDENCE
        ),
    }
    return mapping[outcome]


def _component_unchanged_across_epochs(
    component: str | None,
    origin_epoch_id: str,
    active_epoch: TargetStateSnapshot,
    epochs_by_id: Mapping[str, TargetStateSnapshot] | None,
) -> bool:
    """Return True if an epoch matches active_epoch or its declared component is unchanged."""
    if origin_epoch_id == active_epoch.epoch_id:
        return True
    if component is None or epochs_by_id is None:
        return False
    origin_epoch = epochs_by_id.get(origin_epoch_id)
    if origin_epoch is None or origin_epoch.target_id != active_epoch.target_id:
        return False
    origin_val = origin_epoch.components.get(component)
    active_val = active_epoch.components.get(component)
    return origin_val is not None and origin_val == active_val


def verify_claim_deterministically(
    claim: Claim,
    active_epoch: TargetStateSnapshot,
    evidence_records: Sequence[EvidenceRecord],
    verifier_name: str = VERIFIER_NAME,
    verifier_version: str = VERIFIER_VERSION,
    epochs_by_id: Mapping[str, TargetStateSnapshot] | None = None,
    candidate_evidence_ids: Sequence[str] | None = None,
) -> VerificationRecord:
    """Evaluate a claim strictly from valid, asset-matched machine-checkable evidence.

    Model confidence is never considered. Missing or stale evidence produces
    INDETERMINATE_MISSING_EVIDENCE and never implies vulnerability absence.
    Explicit cross-target or cross-asset evidence bindings raise EvidenceIntegrityError.
    """
    if active_epoch.target_id != claim.target_id:
        raise ClaimVerificationError(
            f"Target mismatch: claim target '{claim.target_id}' != epoch target '{active_epoch.target_id}'."
        )
    if not active_epoch.is_active:
        raise ClaimVerificationError(
            f"Epoch '{active_epoch.epoch_id}' is not active for target '{claim.target_id}'."
        )

    if not _component_unchanged_across_epochs(
        claim.component, claim.state_epoch_id, active_epoch, epochs_by_id
    ):
        return VerificationRecord(
            claim_id=claim.claim_id,
            state_epoch_id=active_epoch.epoch_id,
            verifier_name=verifier_name,
            verifier_version=verifier_version,
            outcome=VerificationOutcome.INDETERMINATE_MISSING_EVIDENCE,
            checked_evidence_ids=(),
            rationale=(
                f"Claim belongs to epoch '{claim.state_epoch_id}', which does not match "
                f"active epoch '{active_epoch.epoch_id}' for component '{claim.component}'."
            ),
        )

    records_to_check = evidence_records
    if candidate_evidence_ids is not None:
        requested = set(candidate_evidence_ids)
        records_to_check = [r for r in evidence_records if r.evidence_id in requested]
        if len(records_to_check) != len(requested):
            found_ids = {r.evidence_id for r in records_to_check}
            missing = sorted(requested - found_ids)
            raise EvidenceIntegrityError(
                f"Referenced evidence ID(s) not found: {', '.join(missing)}."
            )
        for record in records_to_check:
            if record.target_id != claim.target_id:
                raise EvidenceIntegrityError(
                    f"Cross-target mismatch: evidence '{record.evidence_id}' belongs to "
                    f"target '{record.target_id}', expected '{claim.target_id}'."
                )
            if record.asset_id != claim.asset_id:
                raise EvidenceIntegrityError(
                    f"Cross-asset mismatch: evidence '{record.evidence_id}' belongs to "
                    f"asset '{record.asset_id}', expected '{claim.asset_id}'."
                )
            if claim.component is not None and record.component != claim.component:
                raise EvidenceIntegrityError(
                    f"Component mismatch: evidence '{record.evidence_id}' belongs to "
                    f"component '{record.component}', expected '{claim.component}'."
                )

    matching_valid: list[EvidenceRecord] = []
    excluded_other_assets: list[str] = []
    for record in records_to_check:
        if record.target_id != claim.target_id:
            continue
        if record.observation_type != claim.expected_observation_type:
            continue
        if record.asset_id != claim.asset_id:
            if record.status == EvidenceStatus.VALID:
                excluded_other_assets.append(record.asset_id)
            continue
        if claim.component is not None and record.component != claim.component:
            continue
        if record.status != EvidenceStatus.VALID:
            continue
        if not _component_unchanged_across_epochs(
            record.component, record.state_epoch_id, active_epoch, epochs_by_id
        ):
            continue

        expected_digest = compute_canonical_sha256(record.payload)
        if record.payload_sha256 != expected_digest:
            raise EvidenceIntegrityError(
                f"Evidence '{record.evidence_id}' failed SHA-256 integrity verification."
            )
        matching_valid.append(record)

    if not matching_valid:
        asset_note = ""
        if excluded_other_assets:
            distinct_assets = ", ".join(sorted(set(excluded_other_assets)))
            asset_note = (
                f" Excluded observation(s) from unrelated asset(s): {distinct_assets}."
            )
        return VerificationRecord(
            claim_id=claim.claim_id,
            state_epoch_id=active_epoch.epoch_id,
            verifier_name=verifier_name,
            verifier_version=verifier_version,
            outcome=VerificationOutcome.INDETERMINATE_MISSING_EVIDENCE,
            checked_evidence_ids=(),
            rationale=(
                "No valid active evidence matching observation type "
                f"'{claim.expected_observation_type}' for asset '{claim.asset_id}'; "
                f"missing evidence does not prove absence.{asset_note}"
            ),
        )

    observed_flags: list[bool] = []
    checked_ids: list[str] = []
    for record in matching_valid:
        checked_ids.append(record.evidence_id)
        flag = record.payload.get("finding_observed")
        if not isinstance(flag, bool):
            return VerificationRecord(
                claim_id=claim.claim_id,
                state_epoch_id=active_epoch.epoch_id,
                verifier_name=verifier_name,
                verifier_version=verifier_version,
                outcome=VerificationOutcome.INDETERMINATE_MISSING_EVIDENCE,
                checked_evidence_ids=tuple(checked_ids),
                rationale=(
                    f"Evidence '{record.evidence_id}' lacks a boolean 'finding_observed' field."
                ),
            )
        observed_flags.append(flag)

    if all(observed_flags):
        return VerificationRecord(
            claim_id=claim.claim_id,
            state_epoch_id=active_epoch.epoch_id,
            verifier_name=verifier_name,
            verifier_version=verifier_version,
            outcome=VerificationOutcome.VERIFIED_PRESENT,
            checked_evidence_ids=tuple(checked_ids),
            rationale=(
                f"Verified for asset '{claim.asset_id}' by {len(checked_ids)} valid "
                "evidence record(s)."
            ),
        )

    if not any(observed_flags):
        return VerificationRecord(
            claim_id=claim.claim_id,
            state_epoch_id=active_epoch.epoch_id,
            verifier_name=verifier_name,
            verifier_version=verifier_version,
            outcome=VerificationOutcome.REFUTED,
            checked_evidence_ids=tuple(checked_ids),
            rationale=(
                f"Refuted for asset '{claim.asset_id}' within tested scope and epoch "
                f"'{active_epoch.epoch_id}' by {len(checked_ids)} valid negative observation(s)."
            ),
        )

    return VerificationRecord(
        claim_id=claim.claim_id,
        state_epoch_id=active_epoch.epoch_id,
        verifier_name=verifier_name,
        verifier_version=verifier_version,
        outcome=VerificationOutcome.INDETERMINATE_MISSING_EVIDENCE,
        checked_evidence_ids=tuple(checked_ids),
        rationale="Conflicting valid observations recorded for this asset and state.",
    )
