"""Pydantic models for research dataset release packaging, disclosure, and audit gates."""

from __future__ import annotations

from datetime import datetime
from enum import StrEnum

from pydantic import BaseModel, ConfigDict, Field

from veritas_vapt.models import utc_now


class AuditCategory(StrEnum):
    """Security, privacy, leakage, license, and disclosure audit categories."""

    SECRET_OR_CREDENTIAL = "SECRET_OR_CREDENTIAL"
    PERSONAL_INFORMATION = "PERSONAL_INFORMATION"
    SENSITIVE_NETWORK_OR_HOST = "SENSITIVE_NETWORK_OR_HOST"
    PROPRIETARY_OR_UNAUTHORIZED_TARGET = "PROPRIETARY_OR_UNAUTHORIZED_TARGET"
    DATA_LEAKAGE = "DATA_LEAKAGE"
    LICENSE_AND_DISCLOSURE = "LICENSE_AND_DISCLOSURE"


class AuditFinding(BaseModel):
    """Single disclosure, privacy, secret, leakage, or license finding."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    category: AuditCategory
    severity: str = Field(min_length=1)
    file_path: str = Field(min_length=1)
    detail: str = Field(min_length=1)


class ReleaseFileChecksum(BaseModel):
    """SHA-256 integrity entry for one artifact in a release package."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    relative_path: str = Field(min_length=1)
    size_bytes: int = Field(ge=0)
    sha256: str = Field(min_length=64, max_length=64)


class DatasetReleaseConfig(BaseModel):
    """Configuration controlling versioned dataset & Zenodo-ready staging."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    dataset_version: str = Field(default="0.1.0", min_length=1)
    tag_name: str = Field(default="v0.1.0", min_length=1)
    code_license: str = Field(default="MIT", min_length=1)
    data_license: str = Field(default="CC-BY-4.0", min_length=1)
    creator_name: str = Field(default="MJ636UoW", min_length=1)
    ablation_config_path: str = "experiments/configs/ablation_a_to_e.yaml"
    release_root_dir: str = "releases"


class DisclosureAuditReport(BaseModel):
    """Machine-verifiable gate result determining whether release artifacts are clean."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    dataset_version: str
    passed: bool
    ready_to_publish: bool
    published: bool = False
    publish_blocked_reason: str | None = None
    files_scanned: int = Field(ge=0)
    records_scanned: int = Field(ge=0)
    secret_findings: int = Field(ge=0)
    pii_findings: int = Field(ge=0)
    network_findings: int = Field(ge=0)
    leakage_findings: int = Field(ge=0)
    license_disclosure_findings: int = Field(ge=0)
    findings: tuple[AuditFinding, ...] = ()
    audited_at: datetime = Field(default_factory=utc_now)


class ReleasePackageSummary(BaseModel):
    """Complete summary of generated dataset package, eval package, and audit outcome."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    dataset_version: str
    tag_name: str
    public_package_dir: str
    public_archive_path: str
    eval_package_dir: str
    eval_archive_path: str
    audit_report_path: str
    audit_report: DisclosureAuditReport
    public_file_count: int = Field(ge=1)
    eval_file_count: int = Field(ge=1)
    built_at: datetime = Field(default_factory=utc_now)
