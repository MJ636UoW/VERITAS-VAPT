"""Formal Pydantic evidence data model for VERITAS-VAPT."""

from __future__ import annotations

import hashlib
import ipaddress
import json
import re
from datetime import datetime, timezone
from enum import StrEnum
from typing import Any, Literal
from urllib.parse import urlparse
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
    """Generate a prefixed random unique identifier."""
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


def deterministic_id(prefix: str, payload: Any) -> str:
    """Derive a deterministic, content-addressed identifier with prefix."""
    digest = compute_canonical_sha256(payload)[:24]
    return f"{prefix}_{digest}"


def _require_non_blank(value: str, field_name: str) -> str:
    stripped = value.strip()
    if not stripped:
        raise ValueError(f"{field_name} must not be empty or whitespace-only.")
    return stripped


def _ensure_utc(value: datetime, field_name: str) -> datetime:
    if value.tzinfo is None or value.utcoffset() is None:
        raise ValueError(f"{field_name} must be a timezone-aware UTC datetime.")
    return value.astimezone(timezone.utc)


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


class ExperimentStatus(StrEnum):
    """Lifecycle states for an Experiment."""

    CREATED = "CREATED"
    RUNNING = "RUNNING"
    COMPLETED = "COMPLETED"
    FAILED = "FAILED"


class ExecutionStatus(StrEnum):
    """Lifecycle states for an ExecutionRecord."""

    STARTED = "STARTED"
    SUCCEEDED = "SUCCEEDED"
    FAILED = "FAILED"
    REJECTED_BY_POLICY = "REJECTED_BY_POLICY"


class EvidenceStatus(StrEnum):
    """Lifecycle states for an EvidenceItem."""

    VALID = "VALID"
    STALE = "STALE"
    INVALIDATED = "INVALIDATED"


class HypothesisStatus(StrEnum):
    """Lifecycle states for an LLM-generated VulnerabilityHypothesis."""

    PROPOSED = "PROPOSED"
    DISCARDED = "DISCARDED"
    PROMOTED_TO_CLAIM = "PROMOTED_TO_CLAIM"


class ClaimStatus(StrEnum):
    """Epistemic verification states for a Claim."""

    UNVERIFIED = "UNVERIFIED"
    VERIFIED = "VERIFIED"
    REJECTED = "REJECTED"
    INCONCLUSIVE = "INCONCLUSIVE"
    STALE = "STALE"


class VerificationOutcome(StrEnum):
    """Deterministic verifier outcomes; missing evidence never proves security."""

    VERIFIED = "VERIFIED"
    REJECTED = "REJECTED"
    INCONCLUSIVE = "INCONCLUSIVE"
    STALE = "STALE"


class VerificationReasonCode(StrEnum):
    """Machine-checkable reason codes emitted by the deterministic verifier."""

    ALL_OBLIGATIONS_SATISFIED = "ALL_OBLIGATIONS_SATISFIED"
    MISSING_EVIDENCE = "MISSING_EVIDENCE"
    MISSING_REQUIRED_CATEGORY = "MISSING_REQUIRED_CATEGORY"
    UNSUPPORTED_CLAIM_TYPE = "UNSUPPORTED_CLAIM_TYPE"
    MALFORMED_EVIDENCE_PAYLOAD = "MALFORMED_EVIDENCE_PAYLOAD"
    INCOMPLETE_PROOF_OBLIGATION = "INCOMPLETE_PROOF_OBLIGATION"
    INTEGRITY_HASH_MISMATCH = "INTEGRITY_HASH_MISMATCH"
    CROSS_TARGET_EVIDENCE = "CROSS_TARGET_EVIDENCE"
    CROSS_ASSET_EVIDENCE = "CROSS_ASSET_EVIDENCE"
    CROSS_EXPERIMENT_EVIDENCE = "CROSS_EXPERIMENT_EVIDENCE"
    COMPONENT_MISMATCH = "COMPONENT_MISMATCH"
    PROVENANCE_INVALID = "PROVENANCE_INVALID"
    PROVENANCE_POLICY_MISMATCH = "PROVENANCE_POLICY_MISMATCH"
    POLICY_NOT_APPLICABLE = "POLICY_NOT_APPLICABLE"
    POLICY_VIOLATION = "POLICY_VIOLATION"
    STATE_VERSION_INACTIVE = "STATE_VERSION_INACTIVE"
    STATE_VERSION_CHANGED = "STATE_VERSION_CHANGED"
    EVIDENCE_STALE_FOR_STATE = "EVIDENCE_STALE_FOR_STATE"
    STALE_EVIDENCE_ONLY = "STALE_EVIDENCE_ONLY"
    EVIDENCE_EXPIRED = "EVIDENCE_EXPIRED"
    DIRECT_CONTRADICTION = "DIRECT_CONTRADICTION"


class PolicyVersionRecord(BaseModel):
    """Versioned safety and epistemic verification policy snapshot."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    policy_version: str = Field(min_length=1)
    description: str = ""
    rules: dict[str, Any] = Field(default_factory=dict)
    rules_hash: str = ""
    created_at: datetime = Field(default_factory=utc_now)

    @field_validator("policy_version")
    @classmethod
    def _strip_policy_version(cls, value: str) -> str:
        return _require_non_blank(value, "policy_version")

    @field_validator("created_at")
    @classmethod
    def _validate_utc(cls, value: datetime) -> datetime:
        return _ensure_utc(value, "created_at")

    @model_validator(mode="after")
    def _populate_or_verify_rules_hash(self) -> PolicyVersionRecord:
        try:
            expected = compute_canonical_sha256(self.rules)
        except (TypeError, ValueError) as exc:
            raise ValueError(f"Policy rules must be strict JSON-serializable: {exc}") from exc
        if not self.rules_hash:
            object.__setattr__(self, "rules_hash", expected)
        elif self.rules_hash != expected:
            raise ValueError("rules_hash does not match canonical rules digest.")
        return self


class ModelConfiguration(BaseModel):
    """Local LLM model configuration with deterministic identity."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    model_config_id: str = ""
    provider: Literal["ollama"] = "ollama"
    model_id: str = Field(min_length=1)
    model_version: str = Field(min_length=1)
    prompt_version: str = Field(min_length=1)
    base_url: str = Field(min_length=1)
    parameters: dict[str, Any] = Field(default_factory=dict)
    created_at: datetime = Field(default_factory=utc_now)

    @field_validator("model_id", "model_version", "prompt_version")
    @classmethod
    def _strip_fields(cls, value: str, info: Any) -> str:
        return _require_non_blank(value, str(info.field_name))

    @field_validator("base_url")
    @classmethod
    def _validate_local_base_url(cls, value: str) -> str:
        cleaned = _require_non_blank(value, "base_url")
        parsed = urlparse(cleaned)
        if parsed.scheme not in {"http", "https"} or not parsed.hostname:
            raise ValueError("base_url must be a valid http(s) URL with a hostname.")
        if not is_isolated_or_synthetic_host(parsed.hostname):
            raise ValueError(
                f"Model base_url host '{parsed.hostname}' must be local or isolated."
            )
        return cleaned

    @field_validator("created_at")
    @classmethod
    def _validate_utc(cls, value: datetime) -> datetime:
        return _ensure_utc(value, "created_at")

    @model_validator(mode="after")
    def _populate_or_verify_id(self) -> ModelConfiguration:
        try:
            identity_payload = {
                "provider": self.provider,
                "model_id": self.model_id,
                "model_version": self.model_version,
                "prompt_version": self.prompt_version,
                "base_url": self.base_url,
                "parameters": self.parameters,
            }
            expected_id = deterministic_id("mcfg", identity_payload)
        except (TypeError, ValueError) as exc:
            raise ValueError(
                f"Model parameters must be strict JSON-serializable: {exc}"
            ) from exc

        if not self.model_config_id:
            object.__setattr__(self, "model_config_id", expected_id)
        else:
            _require_non_blank(self.model_config_id, "model_config_id")
        return self


class Experiment(BaseModel):
    """Controlled research experiment run binding policy and model configuration."""

    model_config = ConfigDict(extra="forbid")

    experiment_id: str = Field(default_factory=lambda: new_id("exp"), min_length=1)
    name: str = Field(min_length=1)
    description: str = ""
    policy_version: str = Field(min_length=1)
    model_config_id: str = Field(min_length=1)
    ablation_flags: dict[str, bool] = Field(default_factory=dict)
    seed: int | None = None
    status: ExperimentStatus = ExperimentStatus.CREATED
    created_at: datetime = Field(default_factory=utc_now)

    @field_validator("experiment_id", "name", "policy_version", "model_config_id")
    @classmethod
    def _strip_required(cls, value: str, info: Any) -> str:
        return _require_non_blank(value, str(info.field_name))

    @field_validator("created_at")
    @classmethod
    def _validate_utc(cls, value: datetime) -> datetime:
        return _ensure_utc(value, "created_at")


class TargetScope(BaseModel):
    """Authorized synthetic or isolated lab target perimeter."""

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

    @field_validator("created_at")
    @classmethod
    def _validate_utc(cls, value: datetime) -> datetime:
        return _ensure_utc(value, "created_at")


class Asset(BaseModel):
    """Distinct target asset inside an authorized TargetScope."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    asset_id: str = ""
    target_id: str = Field(min_length=1)
    name: str = Field(min_length=1)
    host: str = Field(min_length=1)
    port: int | None = Field(default=None, ge=1, le=65535)
    service_name: str = ""
    asset_type: str = Field(default="web_service", min_length=1)
    created_at: datetime = Field(default_factory=utc_now)

    @field_validator("target_id", "name", "host", "asset_type")
    @classmethod
    def _strip_required(cls, value: str, info: Any) -> str:
        return _require_non_blank(value, str(info.field_name))

    @field_validator("host")
    @classmethod
    def _validate_host(cls, value: str) -> str:
        norm = value.strip().lower()
        if not is_isolated_or_synthetic_host(norm):
            raise ValueError(f"Asset host '{value}' is not an allowed isolated/synthetic host.")
        return norm

    @field_validator("created_at")
    @classmethod
    def _validate_utc(cls, value: datetime) -> datetime:
        return _ensure_utc(value, "created_at")

    @model_validator(mode="after")
    def _populate_deterministic_asset_id(self) -> Asset:
        if not self.asset_id:
            identity = {
                "target_id": self.target_id,
                "host": self.host,
                "port": self.port,
                "service_name": self.service_name.strip().lower(),
                "asset_type": self.asset_type,
            }
            object.__setattr__(self, "asset_id", deterministic_id("ast", identity))
        else:
            _require_non_blank(self.asset_id, "asset_id")
        return self


class AssetStateVersion(BaseModel):
    """Monotonically versioned state snapshot for a specific Asset."""

    model_config = ConfigDict(extra="forbid")

    state_version_id: str = ""
    asset_id: str = Field(min_length=1)
    target_id: str = Field(min_length=1)
    version_number: int = Field(ge=1)
    components: dict[str, str] = Field(default_factory=dict)
    state_hash: str = ""
    is_active: bool = True
    change_reason: str = Field(default="initial state", min_length=1)
    created_at: datetime = Field(default_factory=utc_now)

    @field_validator("asset_id", "target_id", "change_reason")
    @classmethod
    def _strip_required(cls, value: str, info: Any) -> str:
        return _require_non_blank(value, str(info.field_name))

    @field_validator("created_at")
    @classmethod
    def _validate_utc(cls, value: datetime) -> datetime:
        return _ensure_utc(value, "created_at")

    @model_validator(mode="after")
    def _populate_hash_and_id(self) -> AssetStateVersion:
        expected_hash = compute_canonical_sha256(self.components)
        if not self.state_hash:
            self.state_hash = expected_hash
        elif self.state_hash != expected_hash:
            raise ValueError("state_hash does not match canonical components digest.")

        if not self.state_version_id:
            self.state_version_id = deterministic_id(
                "stver",
                {
                    "asset_id": self.asset_id,
                    "version_number": self.version_number,
                    "state_hash": self.state_hash,
                },
            )
        else:
            _require_non_blank(self.state_version_id, "state_version_id")
        return self


class ProvenanceRecord(BaseModel):
    """Deterministic provenance metadata shared across observations, evidence, and claims."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    provenance_id: str = ""
    model_id: str = Field(min_length=1)
    model_version: str = Field(min_length=1)
    prompt_version: str = Field(min_length=1)
    tool_name: str = Field(min_length=1)
    tool_version: str = Field(min_length=1)
    policy_version: str = Field(min_length=1)
    operator_or_agent: str = Field(default="veritas-vapt", min_length=1)
    source_execution_id: str | None = None

    @field_validator(
        "model_id",
        "model_version",
        "prompt_version",
        "tool_name",
        "tool_version",
        "policy_version",
        "operator_or_agent",
    )
    @classmethod
    def _strip_fields(cls, value: str, info: Any) -> str:
        return _require_non_blank(value, str(info.field_name))

    @model_validator(mode="after")
    def _populate_or_verify_provenance_id(self) -> ProvenanceRecord:
        expected_id = deterministic_id(
            "prov",
            {
                "model_id": self.model_id,
                "model_version": self.model_version,
                "prompt_version": self.prompt_version,
                "tool_name": self.tool_name,
                "tool_version": self.tool_version,
                "policy_version": self.policy_version,
                "operator_or_agent": self.operator_or_agent,
                "source_execution_id": self.source_execution_id,
            },
        )
        if not self.provenance_id:
            object.__setattr__(self, "provenance_id", expected_id)
        else:
            _require_non_blank(self.provenance_id, "provenance_id")
        return self


class ExecutionRecord(BaseModel):
    """Auditable record of a bounded tool or verifier execution (never arbitrary shell)."""

    model_config = ConfigDict(extra="forbid")

    execution_id: str = Field(default_factory=lambda: new_id("exec"), min_length=1)
    experiment_id: str = Field(min_length=1)
    asset_id: str = Field(min_length=1)
    asset_state_version_id: str = Field(min_length=1)
    tool_name: str = Field(min_length=1)
    tool_version: str = Field(min_length=1)
    action_type: Literal[
        "llm_hypothesis_generation",
        "deterministic_probe",
        "claim_verification",
        "state_reconciliation",
    ]
    status: ExecutionStatus = ExecutionStatus.STARTED
    policy_version: str = Field(min_length=1)
    model_config_id: str | None = None
    error_message: str | None = None
    started_at: datetime = Field(default_factory=utc_now)
    completed_at: datetime | None = None

    @field_validator(
        "execution_id",
        "experiment_id",
        "asset_id",
        "asset_state_version_id",
        "tool_name",
        "tool_version",
        "policy_version",
    )
    @classmethod
    def _strip_required(cls, value: str, info: Any) -> str:
        return _require_non_blank(value, str(info.field_name))

    @field_validator("started_at")
    @classmethod
    def _validate_started_utc(cls, value: datetime) -> datetime:
        return _ensure_utc(value, "started_at")

    @field_validator("completed_at")
    @classmethod
    def _validate_completed_utc(cls, value: datetime | None) -> datetime | None:
        if value is None:
            return None
        return _ensure_utc(value, "completed_at")


class Observation(BaseModel):
    """Raw tool observation captured prior to evidence normalization."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    observation_id: str = Field(default_factory=lambda: new_id("obs"), min_length=1)
    experiment_id: str = Field(min_length=1)
    execution_id: str = Field(min_length=1)
    asset_id: str = Field(min_length=1)
    asset_state_version_id: str = Field(min_length=1)
    source: str = Field(min_length=1)
    tool_version: str = Field(min_length=1)
    observation_type: str = Field(min_length=1)
    raw_payload: dict[str, Any]
    payload_sha256: str = ""
    observed_at: datetime = Field(default_factory=utc_now)

    @field_validator(
        "observation_id",
        "experiment_id",
        "execution_id",
        "asset_id",
        "asset_state_version_id",
        "source",
        "tool_version",
        "observation_type",
    )
    @classmethod
    def _strip_required(cls, value: str, info: Any) -> str:
        return _require_non_blank(value, str(info.field_name))

    @field_validator("observed_at")
    @classmethod
    def _validate_utc(cls, value: datetime) -> datetime:
        return _ensure_utc(value, "observed_at")

    @model_validator(mode="after")
    def _populate_or_verify_digest(self) -> Observation:
        try:
            expected = compute_canonical_sha256(self.raw_payload)
        except (TypeError, ValueError) as exc:
            raise ValueError(f"raw_payload must be strict JSON-serializable: {exc}") from exc
        if not self.payload_sha256:
            object.__setattr__(self, "payload_sha256", expected)
        elif self.payload_sha256 != expected:
            raise ValueError("payload_sha256 does not match canonical raw_payload digest.")
        return self


class EvidenceItem(BaseModel):
    """Immutable, integrity-hashed evidence item bound to asset, state version, and experiment."""

    model_config = ConfigDict(extra="forbid")

    evidence_id: str = Field(default_factory=lambda: new_id("ev"), min_length=1)
    experiment_id: str = Field(min_length=1)
    asset_id: str = Field(min_length=1)
    asset_state_version_id: str = Field(min_length=1)
    target_state_version: int = Field(ge=1)
    observation_id: str | None = None
    source: str = Field(min_length=1)
    tool_version: str = Field(min_length=1)
    collected_at: datetime = Field(default_factory=utc_now)
    evidence_type: str = Field(min_length=1)
    component: str | None = None
    payload: dict[str, Any]
    integrity_hash: str = ""
    provenance: ProvenanceRecord
    status: EvidenceStatus = EvidenceStatus.VALID
    invalidation_reason: str | None = None

    @field_validator(
        "evidence_id",
        "experiment_id",
        "asset_id",
        "asset_state_version_id",
        "source",
        "tool_version",
        "evidence_type",
    )
    @classmethod
    def _strip_required(cls, value: str, info: Any) -> str:
        return _require_non_blank(value, str(info.field_name))

    @field_validator("component")
    @classmethod
    def _strip_component(cls, value: str | None) -> str | None:
        if value is None:
            return None
        return _require_non_blank(value, "component")

    @field_validator("collected_at")
    @classmethod
    def _validate_utc(cls, value: datetime) -> datetime:
        return _ensure_utc(value, "collected_at")

    def expected_integrity_hash(self) -> str:
        """Compute canonical SHA-256 over the full immutable evidence envelope."""
        envelope = {
            "experiment_id": self.experiment_id,
            "asset_id": self.asset_id,
            "asset_state_version_id": self.asset_state_version_id,
            "target_state_version": self.target_state_version,
            "observation_id": self.observation_id,
            "source": self.source,
            "tool_version": self.tool_version,
            "collected_at": self.collected_at.isoformat(),
            "evidence_type": self.evidence_type,
            "component": self.component,
            "payload": self.payload,
            "provenance_id": self.provenance.provenance_id,
        }
        return compute_canonical_sha256(envelope)

    @model_validator(mode="after")
    def _validate_integrity_and_provenance(self) -> EvidenceItem:
        if self.source != self.provenance.tool_name:
            raise ValueError(
                f"source '{self.source}' must match provenance.tool_name '{self.provenance.tool_name}'."
            )
        if self.tool_version != self.provenance.tool_version:
            raise ValueError(
                f"tool_version '{self.tool_version}' must match provenance.tool_version '{self.provenance.tool_version}'."
            )
        try:
            expected = self.expected_integrity_hash()
        except (TypeError, ValueError) as exc:
            raise ValueError(f"Evidence payload must be strict JSON-serializable: {exc}") from exc

        if not self.integrity_hash:
            self.integrity_hash = expected
        elif self.integrity_hash != expected:
            raise ValueError("integrity_hash does not match canonical evidence envelope digest.")

        if self.status == EvidenceStatus.VALID and self.invalidation_reason is not None:
            raise ValueError("VALID evidence must not carry an invalidation_reason.")
        if self.status != EvidenceStatus.VALID and not (
            self.invalidation_reason and self.invalidation_reason.strip()
        ):
            raise ValueError(
                "STALE or INVALIDATED evidence requires a non-empty invalidation_reason."
            )
        return self


class VulnerabilityHypothesis(BaseModel):
    """Unverified LLM-generated hypothesis; model_confidence is never treated as evidence."""

    model_config = ConfigDict(extra="forbid")

    hypothesis_id: str = Field(default_factory=lambda: new_id("hyp"), min_length=1)
    experiment_id: str = Field(min_length=1)
    asset_id: str = Field(min_length=1)
    asset_state_version_id: str = Field(min_length=1)
    execution_id: str | None = None
    title: str = Field(min_length=1)
    cwe_id: str | None = None
    rationale: str = Field(min_length=1)
    model_confidence: float | None = Field(default=None, ge=0.0, le=1.0)
    status: HypothesisStatus = HypothesisStatus.PROPOSED
    provenance: ProvenanceRecord
    created_at: datetime = Field(default_factory=utc_now)

    @field_validator(
        "hypothesis_id",
        "experiment_id",
        "asset_id",
        "asset_state_version_id",
        "title",
        "rationale",
    )
    @classmethod
    def _strip_required(cls, value: str, info: Any) -> str:
        return _require_non_blank(value, str(info.field_name))

    @field_validator("created_at")
    @classmethod
    def _validate_utc(cls, value: datetime) -> datetime:
        return _ensure_utc(value, "created_at")


class Claim(BaseModel):
    """Testable security claim strictly separated from model confidence."""

    model_config = ConfigDict(extra="forbid")

    claim_id: str = Field(default_factory=lambda: new_id("clm"), min_length=1)
    experiment_id: str = Field(min_length=1)
    hypothesis_id: str = Field(min_length=1)
    asset_id: str = Field(min_length=1)
    asset_state_version_id: str = Field(min_length=1)
    component: str | None = None
    claim_type: str = Field(min_length=1)
    description: str = Field(min_length=1)
    required_evidence_categories: tuple[str, ...] = Field(min_length=1)
    supporting_evidence_ids: tuple[str, ...] = ()
    contradictory_evidence_ids: tuple[str, ...] = ()
    verification_status: ClaimStatus = ClaimStatus.UNVERIFIED
    policy_version: str = Field(min_length=1)
    provenance: ProvenanceRecord
    created_at: datetime = Field(default_factory=utc_now)
    updated_at: datetime = Field(default_factory=utc_now)

    @field_validator(
        "claim_id",
        "experiment_id",
        "hypothesis_id",
        "asset_id",
        "asset_state_version_id",
        "claim_type",
        "description",
        "policy_version",
    )
    @classmethod
    def _strip_required(cls, value: str, info: Any) -> str:
        return _require_non_blank(value, str(info.field_name))

    @field_validator("component")
    @classmethod
    def _strip_component(cls, value: str | None) -> str | None:
        if value is None:
            return None
        return _require_non_blank(value, "component")

    @field_validator("required_evidence_categories")
    @classmethod
    def _validate_categories(cls, categories: tuple[str, ...]) -> tuple[str, ...]:
        cleaned: list[str] = []
        seen: set[str] = set()
        for item in categories:
            norm = _require_non_blank(item, "required_evidence_categories")
            if norm not in seen:
                seen.add(norm)
                cleaned.append(norm)
        return tuple(cleaned)

    @field_validator("created_at", "updated_at")
    @classmethod
    def _validate_utc(cls, value: datetime, info: Any) -> datetime:
        return _ensure_utc(value, str(info.field_name))


class ContradictoryEvidence(BaseModel):
    """Explicit contradiction record linking conflicting evidence to a Claim."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    contradiction_id: str = ""
    claim_id: str = Field(min_length=1)
    evidence_id: str = Field(min_length=1)
    conflicting_with_evidence_id: str | None = None
    asset_id: str = Field(min_length=1)
    asset_state_version_id: str = Field(min_length=1)
    reason: str = Field(min_length=1)
    detected_at: datetime = Field(default_factory=utc_now)

    @field_validator("claim_id", "evidence_id", "asset_id", "asset_state_version_id", "reason")
    @classmethod
    def _strip_required(cls, value: str, info: Any) -> str:
        return _require_non_blank(value, str(info.field_name))

    @field_validator("detected_at")
    @classmethod
    def _validate_utc(cls, value: datetime) -> datetime:
        return _ensure_utc(value, "detected_at")

    @model_validator(mode="after")
    def _populate_deterministic_id(self) -> ContradictoryEvidence:
        if not self.contradiction_id:
            object.__setattr__(
                self,
                "contradiction_id",
                deterministic_id(
                    "cnt",
                    {
                        "claim_id": self.claim_id,
                        "evidence_id": self.evidence_id,
                        "conflicting_with_evidence_id": self.conflicting_with_evidence_id,
                        "asset_state_version_id": self.asset_state_version_id,
                    },
                ),
            )
        else:
            _require_non_blank(self.contradiction_id, "contradiction_id")
        return self


class VerificationResult(BaseModel):
    """Immutable audit record of a deterministic claim verification evaluation."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    verification_id: str = Field(default_factory=lambda: new_id("ver"), min_length=1)
    claim_id: str = Field(min_length=1)
    experiment_id: str = Field(min_length=1)
    asset_id: str = Field(min_length=1)
    asset_state_version_id: str = Field(min_length=1)
    policy_version: str = Field(min_length=1)
    verifier_name: str = Field(min_length=1)
    verifier_version: str = Field(min_length=1)
    outcome: VerificationOutcome
    reason_code: VerificationReasonCode
    obligations_checked: tuple[str, ...] = ()
    supporting_evidence_ids: tuple[str, ...] = ()
    contradictory_evidence_ids: tuple[str, ...] = ()
    missing_evidence_categories: tuple[str, ...] = ()
    rationale: str = Field(min_length=1)
    verified_at: datetime = Field(default_factory=utc_now)

    @field_validator("verified_at")
    @classmethod
    def _validate_utc(cls, value: datetime) -> datetime:
        return _ensure_utc(value, "verified_at")


class AuditEvent(BaseModel):
    """Append-only audit trail entry for lifecycle and state transitions."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    event_id: str = Field(default_factory=lambda: new_id("aud"), min_length=1)
    experiment_id: str | None = None
    asset_id: str | None = None
    entity_type: str = Field(min_length=1)
    entity_id: str = Field(min_length=1)
    event_type: str = Field(min_length=1)
    policy_version: str | None = None
    details: dict[str, Any] = Field(default_factory=dict)
    occurred_at: datetime = Field(default_factory=utc_now)

    @field_validator("entity_type", "entity_id", "event_type")
    @classmethod
    def _strip_required(cls, value: str, info: Any) -> str:
        return _require_non_blank(value, str(info.field_name))

    @field_validator("occurred_at")
    @classmethod
    def _validate_utc(cls, value: datetime) -> datetime:
        return _ensure_utc(value, "occurred_at")


class InvalidationEvent(BaseModel):
    """Audit event recorded when state changes or explicit invalidation occurs."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    event_id: str = Field(default_factory=lambda: new_id("inv"), min_length=1)
    asset_id: str = Field(min_length=1)
    previous_state_version_id: str = Field(min_length=1)
    new_state_version_id: str = Field(min_length=1)
    reason: str = Field(min_length=1)
    changed_components: tuple[str, ...] = ()
    invalidated_evidence_ids: tuple[str, ...] = ()
    downgraded_claim_ids: tuple[str, ...] = ()
    occurred_at: datetime = Field(default_factory=utc_now)

    @field_validator("occurred_at")
    @classmethod
    def _validate_utc(cls, value: datetime) -> datetime:
        return _ensure_utc(value, "occurred_at")
