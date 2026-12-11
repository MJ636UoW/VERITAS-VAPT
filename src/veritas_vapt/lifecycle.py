"""Deterministic claim verification and state-aware evidence lifecycle rules."""

from __future__ import annotations

from collections.abc import Sequence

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
VERIFIER_VERSION = "verifier-v0.1.0"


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


def verify_claim_deterministically(
    claim: Claim,
    active_epoch: TargetStateSnapshot,
    evidence_records: Sequence[EvidenceRecord],
    verifier_name: str = VERIFIER_NAME,
    verifier_version: str = VERIFIER_VERSION,
) -> VerificationRecord:
    """Evaluate a claim strictly from valid, active-epoch machine-checkable evidence.

    Model confidence is never considered. Missing or stale evidence produces
    INDETERMINATE_MISSING_EVIDENCE and never implies vulnerability absence.
    """
    if active_epoch.target_id != claim.target_id:
        raise ClaimVerificationError(
            f"Target mismatch: claim target '{claim.target_id}' != epoch target '{active_epoch.target_id}'."
        )
    if not active_epoch.is_active:
        raise ClaimVerificationError(
            f"Epoch '{active_epoch.epoch_id}' is not active for target '{claim.target_id}'."
        )

    if claim.state_epoch_id != active_epoch.epoch_id:
        return VerificationRecord(
            claim_id=claim.claim_id,
            state_epoch_id=active_epoch.epoch_id,
            verifier_name=verifier_name,
            verifier_version=verifier_version,
            outcome=VerificationOutcome.INDETERMINATE_MISSING_EVIDENCE,
            checked_evidence_ids=(),
            rationale=(
                f"Claim belongs to epoch '{claim.state_epoch_id}', which does not match "
                f"active epoch '{active_epoch.epoch_id}'."
            ),
        )

    matching_valid: list[EvidenceRecord] = []
    for record in evidence_records:
        if record.target_id != claim.target_id:
            continue
        if record.state_epoch_id != active_epoch.epoch_id:
            continue
        if record.status != EvidenceStatus.VALID:
            continue
        if record.observation_type != claim.expected_observation_type:
            continue

        expected_digest = compute_canonical_sha256(record.payload)
        if record.payload_sha256 != expected_digest:
            raise EvidenceIntegrityError(
                f"Evidence '{record.evidence_id}' failed SHA-256 integrity verification."
            )
        matching_valid.append(record)

    if not matching_valid:
        return VerificationRecord(
            claim_id=claim.claim_id,
            state_epoch_id=active_epoch.epoch_id,
            verifier_name=verifier_name,
            verifier_version=verifier_version,
            outcome=VerificationOutcome.INDETERMINATE_MISSING_EVIDENCE,
            checked_evidence_ids=(),
            rationale=(
                "No valid active-epoch evidence matching observation type "
                f"'{claim.expected_observation_type}'; missing evidence does not prove absence."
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
                f"Verified by {len(checked_ids)} valid active-epoch evidence record(s)."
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
                f"Refuted within tested scope and epoch '{active_epoch.epoch_id}' by "
                f"{len(checked_ids)} valid negative observation(s)."
            ),
        )

    return VerificationRecord(
        claim_id=claim.claim_id,
        state_epoch_id=active_epoch.epoch_id,
        verifier_name=verifier_name,
        verifier_version=verifier_version,
        outcome=VerificationOutcome.INDETERMINATE_MISSING_EVIDENCE,
        checked_evidence_ids=tuple(checked_ids),
        rationale="Conflicting valid observations recorded within the active epoch.",
    )
