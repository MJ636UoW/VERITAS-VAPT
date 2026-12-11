"""Pydantic schemas for local Ollama inference, structured outputs, and telemetry."""

from __future__ import annotations

from datetime import datetime
from enum import StrEnum
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator

from veritas_vapt.models import VulnerabilityHypothesis, utc_now


def _strip_non_blank(value: str, field_name: str) -> str:
    stripped = value.strip()
    if not stripped:
        raise ValueError(f"{field_name} must not be empty or whitespace-only.")
    return stripped


class LlmOutcomeStatus(StrEnum):
    """Execution status of a bounded local Ollama inference request."""

    SUCCEEDED = "SUCCEEDED"
    UNAVAILABLE = "UNAVAILABLE"
    TIMEOUT = "TIMEOUT"
    MALFORMED_OUTPUT = "MALFORMED_OUTPUT"
    VALIDATION_ERROR = "VALIDATION_ERROR"
    HALLUCINATED_REFERENCE = "HALLUCINATED_REFERENCE"
    POLICY_REJECTED = "POLICY_REJECTED"


class HardwareTelemetry(BaseModel):
    """Measured local CPU, GPU, and latency telemetry for one inference call."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    wall_latency_ms: float = Field(ge=0.0)
    process_cpu_time_ms: float = Field(ge=0.0)
    cpu_count: int = Field(ge=1)
    process_cpu_utilization_pct: float = Field(ge=0.0)
    gpu_name: str | None = None
    gpu_vram_total_mib: int | None = None
    gpu_vram_used_before_mib: int | None = None
    gpu_vram_used_after_mib: int | None = None
    gpu_utilization_pct: int | None = None
    ollama_total_duration_ms: float | None = None
    ollama_eval_duration_ms: float | None = None
    ollama_prompt_eval_count: int | None = None
    ollama_eval_count: int | None = None
    measured_at: datetime = Field(default_factory=utc_now)


class OllamaModelMetadata(BaseModel):
    """Recorded runtime, model, quantization, and host hardware configuration."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    runtime: Literal["ollama"] = "ollama"
    base_url: str = Field(min_length=1)
    model_name: str = Field(min_length=1)
    quantization_level: str = "unknown"
    parameter_size: str = "unknown"
    model_digest: str = "unknown"
    prompt_version: str = Field(min_length=1)
    prompt_sha256: str = Field(min_length=1)
    os_platform: str = Field(min_length=1)
    cpu_info: str = Field(min_length=1)
    gpu_name: str | None = None


class ObservationSummaryOutput(BaseModel):
    """Structured LLM output summarizing grounded observations."""

    model_config = ConfigDict(extra="forbid")

    summary: str = Field(min_length=1)
    cited_observation_ids: tuple[str, ...] = ()
    key_signals: tuple[str, ...] = ()

    @field_validator("summary")
    @classmethod
    def _strip_summary(cls, value: str) -> str:
        return _strip_non_blank(value, "summary")


class GeneratedHypothesisDraft(BaseModel):
    """One unverified vulnerability hypothesis proposed by the local LLM."""

    model_config = ConfigDict(extra="forbid")

    title: str = Field(min_length=1)
    cwe_id: str | None = None
    rationale: str = Field(min_length=1)
    model_confidence: float = Field(ge=0.0, le=1.0)
    cited_observation_ids: tuple[str, ...] = ()

    @field_validator("title", "rationale")
    @classmethod
    def _strip_fields(cls, value: str, info: Any) -> str:
        return _strip_non_blank(value, str(info.field_name))


class HypothesisBatchOutput(BaseModel):
    """Structured LLM output containing unverified hypothesis drafts."""

    model_config = ConfigDict(extra="forbid")

    hypotheses: tuple[GeneratedHypothesisDraft, ...] = Field(min_length=1)


class MissingEvidenceSuggestionOutput(BaseModel):
    """Structured LLM output recommending missing evidence types for a claim."""

    model_config = ConfigDict(extra="forbid")

    claim_id: str = Field(min_length=1)
    suggested_evidence_types: tuple[str, ...] = Field(min_length=1)
    rationale: str = Field(min_length=1)

    @field_validator("claim_id", "rationale")
    @classmethod
    def _strip_fields(cls, value: str, info: Any) -> str:
        return _strip_non_blank(value, str(info.field_name))


class ConflictExplanationOutput(BaseModel):
    """Structured LLM output explaining contradictory observations."""

    model_config = ConfigDict(extra="forbid")

    claim_id: str = Field(min_length=1)
    explanation: str = Field(min_length=1)
    cited_evidence_ids: tuple[str, ...] = Field(min_length=1)
    recommended_disambiguation_probe: str = Field(min_length=1)

    @field_validator("claim_id", "explanation", "recommended_disambiguation_probe")
    @classmethod
    def _strip_fields(cls, value: str, info: Any) -> str:
        return _strip_non_blank(value, str(info.field_name))


class SuggestedAssessmentStep(BaseModel):
    """One permitted next assessment step proposed by the local LLM."""

    model_config = ConfigDict(extra="forbid")

    action_type: str = Field(min_length=1)
    target_host: str = Field(min_length=1)
    evidence_type: str = Field(min_length=1)
    rationale: str = Field(min_length=1)

    @field_validator("action_type", "target_host", "evidence_type", "rationale")
    @classmethod
    def _strip_fields(cls, value: str, info: Any) -> str:
        return _strip_non_blank(value, str(info.field_name))


class NextStepSuggestionOutput(BaseModel):
    """Structured LLM output proposing bounded next assessment steps."""

    model_config = ConfigDict(extra="forbid")

    steps: tuple[SuggestedAssessmentStep, ...] = Field(min_length=1)


class LlmExecutionResult(BaseModel):
    """Unified envelope returned for every local Ollama assistant operation."""

    model_config = ConfigDict(extra="forbid")

    status: LlmOutcomeStatus
    task_kind: str = Field(min_length=1)
    execution_id: str | None = None
    model_metadata: OllamaModelMetadata
    telemetry: HardwareTelemetry
    parsed_output: Any = None
    persisted_hypotheses: tuple[VulnerabilityHypothesis, ...] = ()
    error_detail: str | None = None
