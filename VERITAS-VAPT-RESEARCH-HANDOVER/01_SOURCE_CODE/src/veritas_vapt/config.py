"""External configuration loader with Pydantic schema and policy validation."""

from __future__ import annotations

from pathlib import Path
from typing import Literal
from urllib.parse import urlparse

import yaml
from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator

from veritas_vapt.errors import ConfigError
from veritas_vapt.models import is_isolated_or_synthetic_host


class AppSettings(BaseModel):
    """Application metadata and logging preferences."""

    model_config = ConfigDict(extra="forbid")

    name: str = Field(min_length=1)
    environment: str = Field(min_length=1)
    log_level: Literal["DEBUG", "INFO", "WARNING", "ERROR"] = "INFO"
    log_format: Literal["json", "text"] = "json"


class StorageSettings(BaseModel):
    """Persistence configuration."""

    model_config = ConfigDict(extra="forbid")

    sqlite_path: str = Field(min_length=1)


class PolicySettings(BaseModel):
    """Safety and epistemic policy invariants."""

    model_config = ConfigDict(extra="forbid")

    policy_version: str = Field(min_length=1)
    allowed_lab_types: tuple[Literal["synthetic", "isolated_authorized_lab"], ...]
    allow_public_targets: Literal[False] = False
    allow_llm_shell_execution: Literal[False] = False
    require_evidence_for_verification: Literal[True] = True
    treat_missing_evidence_as_absent: Literal[False] = False

    @field_validator("allowed_lab_types")
    @classmethod
    def _ensure_non_empty_lab_types(
        cls, value: tuple[Literal["synthetic", "isolated_authorized_lab"], ...]
    ) -> tuple[Literal["synthetic", "isolated_authorized_lab"], ...]:
        if not value:
            raise ValueError("allowed_lab_types must include at least one permitted lab type.")
        return value


class LlmSettings(BaseModel):
    """Local Ollama model configuration (no external paid APIs)."""

    model_config = ConfigDict(extra="forbid")

    provider: Literal["ollama"] = "ollama"
    base_url: str = Field(min_length=1)
    default_model: str = Field(min_length=1)
    prompt_version: str = Field(min_length=1)
    timeout_seconds: int = Field(gt=0, le=600)

    @field_validator("base_url")
    @classmethod
    def _validate_local_ollama_url(cls, value: str) -> str:
        cleaned = value.strip()
        parsed = urlparse(cleaned)
        if parsed.scheme not in {"http", "https"} or not parsed.hostname:
            raise ValueError("llm.base_url must be a valid http(s) URL with a hostname.")
        if not is_isolated_or_synthetic_host(parsed.hostname):
            raise ValueError(
                f"llm.base_url host '{parsed.hostname}' must be local or isolated (no external APIs)."
            )
        return cleaned

    @field_validator("default_model", "prompt_version")
    @classmethod
    def _strip_non_blank(cls, value: str) -> str:
        stripped = value.strip()
        if not stripped:
            raise ValueError("LLM configuration string fields must not be blank.")
        return stripped


class VeritasConfig(BaseModel):
    """Top-level configuration schema."""

    model_config = ConfigDict(extra="forbid")

    app: AppSettings
    storage: StorageSettings
    policy: PolicySettings
    llm: LlmSettings


def load_config(config_path: str | Path) -> VeritasConfig:
    """Load and validate YAML configuration from disk."""
    path = Path(config_path)
    if not path.is_file():
        raise ConfigError(f"Configuration file not found: {path}")
    try:
        raw_text = path.read_text(encoding="utf-8")
        data = yaml.safe_load(raw_text)
    except (OSError, yaml.YAMLError) as exc:
        raise ConfigError(f"Failed to read configuration from {path}: {exc}") from exc

    if not isinstance(data, dict):
        raise ConfigError(f"Configuration root must be a mapping in {path}")

    try:
        return VeritasConfig.model_validate(data)
    except ValidationError as exc:
        raise ConfigError(f"Configuration validation failed for {path}: {exc}") from exc
