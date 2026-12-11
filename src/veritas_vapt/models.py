"""Core Pydantic domain models for VERITAS-VAPT."""

from __future__ import annotations

import hashlib
import ipaddress
import json
from datetime import datetime, timezone
from enum import StrEnum
from typing import Any, Literal
from uuid import uuid4

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator


def new_id(prefix: str) -> str:
    """Generate a prefixed unique identifier."""
    return f"{prefix}_{uuid4().hex}"


def utc_now() -> datetime:
    """Return a timezone-aware UTC timestamp."""
    return datetime.now(timezone.utc)


def compute_canonical_sha256(data: Any) -> str:
    """Compute a deterministic SHA-256 hex digest over JSON-serializable data."""
    serialized = json.dumps(data, sort_keys=True, separators=(",", ":"), default=str)
    return hashlib.sha256(serialized.encode("utf-8")).hexdigest()


def is_isolated_or_synthetic_host(host: str) -> bool:
    """Return True only for loopback, RFC1918 private, or explicit local/lab hosts."""
    normalized = host.strip().lower()
    if not normalized:
        return False
    if normalized in {"localhost", "127.0.0.1", "::1"}:
        return True
    if normalized.endswith((".local", ".internal", ".lab", ".synthetic", ".test")):
        return True

    try:
        ip_obj = ipaddress.ip_address(normalized)
    except ValueError:
        return False

    return bool(ip_obj.is_loopback or ip_obj.is_private)


class EvidenceStatus(StrEnum):
    """Lifecycle states for an EvidenceRecord."""

    VALID = "VALID"
    STALE = "STALE"
    INVALIDATED = "INVALIDATED"


class HypothesisStatus(StrEnum):
    """Lifecycle states for an LLM-generated Hypothesis."""

    PROPOSED = "PROPOSED"
    DISCARDED = "DISCARDED"
    PROMOTED_TO_CLAIM = "PROMOTED_TO_CLAIM"


class ClaimStatus(StrEnum):
    """Epistemic verification states for a Claim."""

    UNVERIFIED = "UNVERIFIED"
    VERIFIED_PRESENT = "VERIFIED_PRESENT"
    REFUTED = "REFUTED"
    INDETERMINATE_MISSING_EVIDENCE = "INDETERMINATE_MISSING_EVIDENCE"
    INVALIDATED_STALE = "INVALIDATED_STALE"


class VerificationOutcome(StrEnum):
    """Deterministic verifier outcomes; missing evidence never proves absence."""

    VERIFIED_PRESENT = "VERIFIED_PRESENT"
    REFUTED = "REFUTED"
    INDETERMINATE_MISSING_EVIDENCE = "INDETERMINATE_MISSING_EVIDENCE"


class ProvenanceManifest(BaseModel):
    """Version metadata recorded across hypotheses, evidence, and claims."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    model_id: str = Field(min_length=1)
    model_version: str = Field(min_length=1)
    prompt_version: str = Field(min_length=1)
    tool_name: str = Field(min_length=1)
    tool_version: str = Field(min_length=1)
    policy_version: str = Field(min_length=1)


class TargetScope(BaseModel):
    """Authorized synthetic or isolated lab target definition."""

    model_config = ConfigDict(extra="forbid")

    target_id: str = Field(default_factory=lambda: new_id("tgt"), min_length=1)
    name: str = Field(min_length=1)
    lab_type: Literal["synthetic", "isolated_authorized_lab"]
    authorized_by: str = Field(min_length=1)
    allowed_hosts: tuple[str, ...] = Field(min_length=1)
    description: str = ""
    created_at: datetime = Field(default_factory=utc_now)

    @field_validator("allowed_hosts")
    @classmethod
    def _validate_isolated_hosts(cls, hosts: tuple[str, ...]) -> tuple[str, ...]:
        for host in hosts:
            if not is_isolated_or_synthetic_host(host):
                raise ValueError(
                    f"Host '{host}' is not an allowed loopback, private, or lab/synthetic host."
                )
        return hosts


class TargetStateSnapshot(BaseModel):
    """Versioned state epoch for a registered target."""

    model_config = ConfigDict(extra="forbid")

    epoch_id: str = Field(default_factory=lambda: new_id("epoch"), min_length=1)
    target_id: str = Field(min_length=1)
    state_version: int = Field(ge=1)
    components: dict[str, str] = Field(default_factory=dict)
    state_hash: str = ""
    is_active: bool = True
    created_at: datetime = Field(default_factory=utc_now)

    @model_validator(mode="after")
    def _populate_or_verify_state_hash(self) -> TargetStateSnapshot:
        expected = compute_canonical_sha256(self.components)
        if not self.state_hash:
            self.state_hash = expected
        elif self.state_hash != expected:
            raise ValueError("state_hash does not match canonical components digest.")
        return self


class EvidenceRecord(BaseModel):
    """Machine-checkable observation bound to a target and state epoch."""

    model_config = ConfigDict(extra="forbid")

    evidence_id: str = Field(default_factory=lambda: new_id("ev"), min_length=1)
    target_id: str = Field(min_length=1)
    state_epoch_id: str = Field(min_length=1)
    source_tool: str = Field(min_length=1)
    observation_type: str = Field(min_length=1)
    payload: dict[str, Any]
    payload_sha256: str = ""
    status: EvidenceStatus = EvidenceStatus.VALID
    invalidation_reason: str | None = None
    provenance: ProvenanceManifest
    observed_at: datetime = Field(default_factory=utc_now)

    @model_validator(mode="after")
    def _populate_or_verify_payload_sha256(self) -> EvidenceRecord:
        expected = compute_canonical_sha256(self.payload)
        if not self.payload_sha256:
            self.payload_sha256 = expected
        elif self.payload_sha256 != expected:
            raise ValueError("payload_sha256 does not match canonical payload digest.")
        return self


class Hypothesis(BaseModel):
    """Unverified LLM-generated hypothesis; confidence is non-evidential metadata."""

    model_config = ConfigDict(extra="forbid")

    hypothesis_id: str = Field(default_factory=lambda: new_id("hyp"), min_length=1)
    target_id: str = Field(min_length=1)
    title: str = Field(min_length=1)
    cwe_id: str | None = None
    rationale: str = Field(min_length=1)
    model_confidence: float | None = Field(default=None, ge=0.0, le=1.0)
    status: HypothesisStatus = HypothesisStatus.PROPOSED
    provenance: ProvenanceManifest
    created_at: datetime = Field(default_factory=utc_now)


class Claim(BaseModel):
    """Testable security claim derived from a hypothesis and bound to an epoch."""

    model_config = ConfigDict(extra="forbid")

    claim_id: str = Field(default_factory=lambda: new_id("clm"), min_length=1)
    hypothesis_id: str = Field(min_length=1)
    target_id: str = Field(min_length=1)
    state_epoch_id: str = Field(min_length=1)
    predicate: str = Field(min_length=1)
    expected_observation_type: str = Field(min_length=1)
    status: ClaimStatus = ClaimStatus.UNVERIFIED
    supporting_evidence_ids: list[str] = Field(default_factory=list)
    provenance: ProvenanceManifest
    created_at: datetime = Field(default_factory=utc_now)
    updated_at: datetime = Field(default_factory=utc_now)


class VerificationRecord(BaseModel):
    """Audit record of a deterministic claim verification run."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    verification_id: str = Field(default_factory=lambda: new_id("ver"), min_length=1)
    claim_id: str = Field(min_length=1)
    state_epoch_id: str = Field(min_length=1)
    verifier_name: str = Field(min_length=1)
    verifier_version: str = Field(min_length=1)
    outcome: VerificationOutcome
    checked_evidence_ids: tuple[str, ...] = ()
    rationale: str = Field(min_length=1)
    verified_at: datetime = Field(default_factory=utc_now)


class InvalidationEvent(BaseModel):
    """Audit event recorded when state changes invalidate prior evidence and claims."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    event_id: str = Field(default_factory=lambda: new_id("inv"), min_length=1)
    target_id: str = Field(min_length=1)
    previous_epoch_id: str = Field(min_length=1)
    new_epoch_id: str = Field(min_length=1)
    reason: str = Field(min_length=1)
    invalidated_evidence_ids: tuple[str, ...] = ()
    downgraded_claim_ids: tuple[str, ...] = ()
    occurred_at: datetime = Field(default_factory=utc_now)
