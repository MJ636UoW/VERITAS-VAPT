"""Core Pydantic domain models for VERITAS-VAPT."""

from __future__ import annotations

import hashlib
import ipaddress
import json
import re
from datetime import datetime, timezone
from enum import StrEnum
from typing import Any, Literal
from uuid import uuid4

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

_HOSTNAME_RE = re.compile(
    r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*$"
)
_PRIVATE_V4_NETS = (
    ipaddress.IPv4Network("10.0.0.0/8"),
    ipaddress.IPv4Network("172.16.0.0/12"),
    ipaddress.IPv4Network("192.168.0.0/16"),
)
_ULA_V6_NET = ipaddress.IPv6Network("fc00::/7")


def new_id(prefix: str) -> str:
    """Generate a prefixed unique identifier."""
    return f"{prefix}_{uuid4().hex}"


def utc_now() -> datetime:
    """Return a timezone-aware UTC timestamp."""
    return datetime.now(timezone.utc)


def compute_canonical_sha256(data: Any) -> str:
    """Compute a deterministic SHA-256 hex digest over strict JSON-serializable data."""
    serialized = json.dumps(
        data,
        sort_keys=True,
        separators=(",", ":"),
        allow_nan=False,
    )
    return hashlib.sha256(serialized.encode("utf-8")).hexdigest()


def _require_non_blank(value: str, field_name: str) -> str:
    stripped = value.strip()
    if not stripped:
        raise ValueError(f"{field_name} must not be empty or whitespace-only.")
    return stripped


def is_isolated_or_synthetic_host(host: str) -> bool:
    """Return True only for loopback, RFC1918/ULA private IPs, or strict local/lab hostnames."""
    normalized = host.strip().lower()
    if not normalized or len(normalized) > 253:
        return False

    try:
        ip_obj = ipaddress.ip_address(normalized)
    except ValueError:
        if not _HOSTNAME_RE.match(normalized):
            return False
        if normalized == "localhost":
            return True
        return normalized.endswith((".local", ".internal", ".lab", ".synthetic", ".test"))

    if ip_obj.is_unspecified or ip_obj.is_multicast or ip_obj.is_link_local:
        return False
    if ip_obj.is_loopback:
        return True
    if isinstance(ip_obj, ipaddress.IPv4Address):
        return any(ip_obj in net for net in _PRIVATE_V4_NETS)
    return ip_obj in _ULA_V6_NET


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

    @field_validator(
        "model_id",
        "model_version",
        "prompt_version",
        "tool_name",
        "tool_version",
        "policy_version",
    )
    @classmethod
    def _strip_fields(cls, value: str, info: Any) -> str:
        return _require_non_blank(value, str(info.field_name))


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

    @field_validator("target_id", "name", "authorized_by")
    @classmethod
    def _strip_required_strings(cls, value: str, info: Any) -> str:
        return _require_non_blank(value, str(info.field_name))

    @field_validator("allowed_hosts")
    @classmethod
    def _validate_isolated_hosts(cls, hosts: tuple[str, ...]) -> tuple[str, ...]:
        normalized_hosts: list[str] = []
        seen: set[str] = set()
        for host in hosts:
            if not is_isolated_or_synthetic_host(host):
                raise ValueError(
                    f"Host '{host}' is not an allowed loopback, private, or lab/synthetic host."
                )
            norm = host.strip().lower()
            if norm not in seen:
                seen.add(norm)
                normalized_hosts.append(norm)
        return tuple(normalized_hosts)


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
    """Machine-checkable observation bound to a target, asset, and state epoch."""

    model_config = ConfigDict(extra="forbid")

    evidence_id: str = Field(default_factory=lambda: new_id("ev"), min_length=1)
    target_id: str = Field(min_length=1)
    asset_id: str = Field(default="default-asset", min_length=1)
    component: str | None = None
    state_epoch_id: str = Field(min_length=1)
    source_tool: str = Field(min_length=1)
    observation_type: str = Field(min_length=1)
    payload: dict[str, Any]
    payload_sha256: str = ""
    status: EvidenceStatus = EvidenceStatus.VALID
    invalidation_reason: str | None = None
    provenance: ProvenanceManifest
    observed_at: datetime = Field(default_factory=utc_now)

    @field_validator("target_id", "asset_id", "state_epoch_id", "source_tool", "observation_type")
    @classmethod
    def _strip_required_fields(cls, value: str, info: Any) -> str:
        return _require_non_blank(value, str(info.field_name))

    @field_validator("component")
    @classmethod
    def _strip_optional_component(cls, value: str | None) -> str | None:
        if value is None:
            return None
        return _require_non_blank(value, "component")

    @model_validator(mode="after")
    def _validate_integrity_and_provenance(self) -> EvidenceRecord:
        if self.source_tool != self.provenance.tool_name:
            raise ValueError(
                f"source_tool '{self.source_tool}' must match provenance.tool_name '{self.provenance.tool_name}'."
            )
        try:
            expected = compute_canonical_sha256(self.payload)
        except (TypeError, ValueError) as exc:
            raise ValueError(f"Evidence payload must be strict JSON-serializable: {exc}") from exc

        if not self.payload_sha256:
            self.payload_sha256 = expected
        elif self.payload_sha256 != expected:
            raise ValueError("payload_sha256 does not match canonical payload digest.")

        if self.status == EvidenceStatus.VALID and self.invalidation_reason is not None:
            raise ValueError("VALID evidence must not carry an invalidation_reason.")
        if self.status != EvidenceStatus.VALID and not (
            self.invalidation_reason and self.invalidation_reason.strip()
        ):
            raise ValueError("STALE or INVALIDATED evidence requires a non-empty invalidation_reason.")
        return self


class Hypothesis(BaseModel):
    """Unverified LLM-generated hypothesis; confidence is non-evidential metadata."""

    model_config = ConfigDict(extra="forbid")

    hypothesis_id: str = Field(default_factory=lambda: new_id("hyp"), min_length=1)
    target_id: str = Field(min_length=1)
    asset_id: str = Field(default="default-asset", min_length=1)
    title: str = Field(min_length=1)
    cwe_id: str | None = None
    rationale: str = Field(min_length=1)
    model_confidence: float | None = Field(default=None, ge=0.0, le=1.0)
    status: HypothesisStatus = HypothesisStatus.PROPOSED
    provenance: ProvenanceManifest
    created_at: datetime = Field(default_factory=utc_now)

    @field_validator("target_id", "asset_id", "title", "rationale")
    @classmethod
    def _strip_required_fields(cls, value: str, info: Any) -> str:
        return _require_non_blank(value, str(info.field_name))


class Claim(BaseModel):
    """Testable security claim derived from a hypothesis and bound to an asset and epoch."""

    model_config = ConfigDict(extra="forbid")

    claim_id: str = Field(default_factory=lambda: new_id("clm"), min_length=1)
    hypothesis_id: str = Field(min_length=1)
    target_id: str = Field(min_length=1)
    asset_id: str = Field(default="default-asset", min_length=1)
    component: str | None = None
    state_epoch_id: str = Field(min_length=1)
    predicate: str = Field(min_length=1)
    expected_observation_type: str = Field(min_length=1)
    status: ClaimStatus = ClaimStatus.UNVERIFIED
    supporting_evidence_ids: list[str] = Field(default_factory=list)
    provenance: ProvenanceManifest
    created_at: datetime = Field(default_factory=utc_now)
    updated_at: datetime = Field(default_factory=utc_now)

    @field_validator(
        "hypothesis_id",
        "target_id",
        "asset_id",
        "state_epoch_id",
        "predicate",
        "expected_observation_type",
    )
    @classmethod
    def _strip_required_fields(cls, value: str, info: Any) -> str:
        return _require_non_blank(value, str(info.field_name))

    @field_validator("component")
    @classmethod
    def _strip_optional_component(cls, value: str | None) -> str | None:
        if value is None:
            return None
        return _require_non_blank(value, "component")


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
    """Audit event recorded when state changes or explicit invalidation occurs."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    event_id: str = Field(default_factory=lambda: new_id("inv"), min_length=1)
    target_id: str = Field(min_length=1)
    previous_epoch_id: str = Field(min_length=1)
    new_epoch_id: str = Field(min_length=1)
    reason: str = Field(min_length=1)
    changed_components: tuple[str, ...] = ()
    invalidated_evidence_ids: tuple[str, ...] = ()
    downgraded_claim_ids: tuple[str, ...] = ()
    occurred_at: datetime = Field(default_factory=utc_now)
