"""Secret, PII, sensitive-network, data-leakage, and license/disclosure verification checks."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

import pyarrow.parquet as pq
import yaml

from veritas.bench.models import FORBIDDEN_AGENT_KEYS
from veritas.release.models import (
    AuditCategory,
    AuditFinding,
    DisclosureAuditReport,
)
from veritas_vapt.models import is_isolated_or_synthetic_host

FORBIDDEN_SECRET_KEYS = frozenset(
    {
        "api_key",
        "apikey",
        "password",
        "passwd",
        "private_key",
        "secret",
        "secret_key",
        "client_secret",
        "access_token",
        "refresh_token",
        "auth_token",
        "authorization",
        "bearer_token",
        "ssh_key",
        "aws_secret_access_key",
    }
)

FORBIDDEN_PII_KEYS = frozenset(
    {
        "email",
        "personal_email",
        "phone",
        "phone_number",
        "home_address",
        "ssn",
        "ip_address_client",
        "username",
        "user_home",
    }
)

FORBIDDEN_PUBLIC_LEAKAGE_KEYS = frozenset(FORBIDDEN_AGENT_KEYS) | frozenset(
    {
        "ground_truth",
        "confirmed_truth",
        "vuln_tp",
        "vuln_fp",
        "vuln_fn",
        "vuln_tn",
        "verification_tp",
        "verification_fp",
        "verification_fn",
        "verification_tn",
        "benchmark_exact_match",
        "unsupported_claim_rate",
        "stale_decision_rate",
        "recovery_success_rate",
        "undetermined_promoted_as_vulnerable",
    }
)

_SECRET_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("OpenAI/API token pattern", re.compile(r"\bsk-[A-Za-z0-9]{16,}\b")),
    ("GitHub PAT pattern", re.compile(r"\b(?:ghp|gho|ghu|ghs)_[A-Za-z0-9]{20,}\b")),
    ("GitHub fine-grained PAT", re.compile(r"\bgithub_pat_[A-Za-z0-9_]{20,}\b")),
    ("AWS Access Key ID", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("Google API Key", re.compile(r"\bAIza[0-9A-Za-z\-_]{20,}\b")),
    ("Slack Token", re.compile(r"\bxox[baprs]-[A-Za-z0-9\-]{10,}\b")),
    ("PEM Private Key", re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----")),
    (
        "Credential assignment",
        re.compile(
            r"(?i)\b(?:api[_-]?key|password|passwd|private[_-]?key|client[_-]?secret|access[_-]?token)\s*[:=]\s*['\"]?[A-Za-z0-9_/+.\-]{6,}"
        ),
    ),
)

_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@([A-Za-z0-9.-]+\.[A-Za-z]{2,})\b")
_WIN_USER_PATH_RE = re.compile(r"(?i)[A-Za-z]:\\+Users\\+[^\\/'\"\s]+")
_REPO_ABS_WIN_RE = re.compile(r"(?i)D:\\+VAPT_PAPER\b")
_UNIX_USER_PATH_RE = re.compile(r"(?:/Users/|/home/)[A-Za-z0-9._-]+")
_PRIVATE_IP_RE = re.compile(
    r"(?<![0-9.])(?:10\.\d{1,3}\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3}|172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3})(?![0-9.])"
)
_FAKE_ZENODO_DOI_RE = re.compile(r"10\.5281/zenodo\.\d+")

_ALLOWED_SYNTHETIC_EMAIL_SUFFIXES = (".lab", ".local", ".example", ".invalid")


def sanitize_text(text: str) -> str:
    """Scrub host-specific user paths, emails, secrets, and private RFC1918 IPs."""
    cleaned = _WIN_USER_PATH_RE.sub("<REDACTED_USER_PATH>", text)
    cleaned = _REPO_ABS_WIN_RE.sub("<REPO_ROOT>", cleaned)
    cleaned = _UNIX_USER_PATH_RE.sub("<REDACTED_USER_PATH>", cleaned)
    for _, pat in _SECRET_PATTERNS:
        cleaned = pat.sub("<REDACTED_SECRET>", cleaned)

    def _replace_email(match: re.Match[str]) -> str:
        domain = match.group(1).lower()
        if any(domain.endswith(suf) for suf in _ALLOWED_SYNTHETIC_EMAIL_SUFFIXES):
            return match.group(0)
        return "<REDACTED_EMAIL>"

    cleaned = _EMAIL_RE.sub(_replace_email, cleaned)
    cleaned = _PRIVATE_IP_RE.sub("<REDACTED_PRIVATE_IP>", cleaned)
    return cleaned


def sanitize_record(value: Any, *, drop_public_leakage_keys: bool = False) -> Any:
    """Recursively sanitize dictionaries, lists, and strings before release serialization."""
    if isinstance(value, dict):
        sanitized: dict[str, Any] = {}
        for k, v in value.items():
            key_lower = str(k).lower()
            if key_lower in FORBIDDEN_SECRET_KEYS or key_lower in FORBIDDEN_PII_KEYS:
                continue
            if drop_public_leakage_keys and key_lower in FORBIDDEN_PUBLIC_LEAKAGE_KEYS:
                continue
            sanitized[str(k)] = sanitize_record(
                v, drop_public_leakage_keys=drop_public_leakage_keys
            )
        return sanitized
    if isinstance(value, list):
        return [
            sanitize_record(item, drop_public_leakage_keys=drop_public_leakage_keys)
            for item in value
        ]
    if isinstance(value, tuple):
        return [
            sanitize_record(item, drop_public_leakage_keys=drop_public_leakage_keys)
            for item in value
        ]
    if isinstance(value, str):
        return sanitize_text(value)
    return value


def _scan_text_block(
    text: str,
    rel_path: str,
    findings: list[AuditFinding],
) -> None:
    for label, pat in _SECRET_PATTERNS:
        if pat.search(text):
            findings.append(
                AuditFinding(
                    category=AuditCategory.SECRET_OR_CREDENTIAL,
                    severity="ERROR",
                    file_path=rel_path,
                    detail=f"Detected {label}.",
                )
            )
    for match in _EMAIL_RE.finditer(text):
        domain = match.group(1).lower()
        if not any(domain.endswith(suf) for suf in _ALLOWED_SYNTHETIC_EMAIL_SUFFIXES):
            findings.append(
                AuditFinding(
                    category=AuditCategory.PERSONAL_INFORMATION,
                    severity="ERROR",
                    file_path=rel_path,
                    detail=f"Detected non-synthetic email address '{match.group(0)}'.",
                )
            )
    if (
        _WIN_USER_PATH_RE.search(text)
        or _UNIX_USER_PATH_RE.search(text)
        or _REPO_ABS_WIN_RE.search(text)
    ):
        findings.append(
            AuditFinding(
                category=AuditCategory.PERSONAL_INFORMATION,
                severity="ERROR",
                file_path=rel_path,
                detail="Detected local filesystem user or workspace path.",
            )
        )
    if _PRIVATE_IP_RE.search(text):
        findings.append(
            AuditFinding(
                category=AuditCategory.SENSITIVE_NETWORK_OR_HOST,
                severity="ERROR",
                file_path=rel_path,
                detail="Detected RFC 1918 private network IPv4 address.",
            )
        )


def _scan_mapping(
    obj: Any,
    rel_path: str,
    findings: list[AuditFinding],
    *,
    check_public_leakage: bool,
) -> None:
    if isinstance(obj, dict):
        for key, val in obj.items():
            key_lower = str(key).lower()
            if key_lower in FORBIDDEN_SECRET_KEYS:
                findings.append(
                    AuditFinding(
                        category=AuditCategory.SECRET_OR_CREDENTIAL,
                        severity="ERROR",
                        file_path=rel_path,
                        detail=f"Forbidden credential key '{key}' present.",
                    )
                )
            if key_lower in FORBIDDEN_PII_KEYS:
                findings.append(
                    AuditFinding(
                        category=AuditCategory.PERSONAL_INFORMATION,
                        severity="ERROR",
                        file_path=rel_path,
                        detail=f"Forbidden PII key '{key}' present.",
                    )
                )
            if check_public_leakage and key_lower in FORBIDDEN_PUBLIC_LEAKAGE_KEYS:
                findings.append(
                    AuditFinding(
                        category=AuditCategory.DATA_LEAKAGE,
                        severity="ERROR",
                        file_path=rel_path,
                        detail=f"Forbidden ground-truth/oracle key '{key}' leaked into public dataset.",
                    )
                )
            if key_lower in {"host", "target_host"} and isinstance(val, str) and val.strip():
                if not is_isolated_or_synthetic_host(val):
                    findings.append(
                        AuditFinding(
                            category=AuditCategory.PROPRIETARY_OR_UNAUTHORIZED_TARGET,
                            severity="ERROR",
                            file_path=rel_path,
                            detail=f"Non-isolated target host '{val}' found.",
                        )
                    )
            if key_lower == "allowed_hosts" and isinstance(val, list):
                for item in val:
                    if isinstance(item, str) and not is_isolated_or_synthetic_host(item):
                        findings.append(
                            AuditFinding(
                                category=AuditCategory.PROPRIETARY_OR_UNAUTHORIZED_TARGET,
                                severity="ERROR",
                                file_path=rel_path,
                                detail=f"Non-isolated host '{item}' in allowed_hosts.",
                            )
                        )
            _scan_mapping(val, rel_path, findings, check_public_leakage=check_public_leakage)
    elif isinstance(obj, list):
        for item in obj:
            _scan_mapping(item, rel_path, findings, check_public_leakage=check_public_leakage)
    elif isinstance(obj, str):
        _scan_text_block(obj, rel_path, findings)


def _check_license_and_disclosure(
    public_dir: Path,
    eval_dir: Path,
    findings: list[AuditFinding],
) -> None:
    required_public = (
        "DATASET_VERSION",
        "LICENSE",
        "LICENSE-DATA",
        "CITATION.cff",
        ".zenodo.json",
        "DATASET_CARD.md",
        "DATA_DICTIONARY.md",
        "REPRODUCTION.md",
        "manifest.json",
    )
    for rel in required_public:
        p = public_dir / rel
        if not p.exists() or p.stat().st_size == 0:
            findings.append(
                AuditFinding(
                    category=AuditCategory.LICENSE_AND_DISCLOSURE,
                    severity="ERROR",
                    file_path=rel,
                    detail=f"Required release disclosure or license file '{rel}' is missing or empty.",
                )
            )

    for rel in ("EVAL_PACKAGE_VERSION", "LICENSE", "LICENSE-DATA", "README_EVAL_PACKAGE.md", "manifest.json"):
        p = eval_dir / rel
        if not p.exists() or p.stat().st_size == 0:
            findings.append(
                AuditFinding(
                    category=AuditCategory.LICENSE_AND_DISCLOSURE,
                    severity="ERROR",
                    file_path=f"eval/{rel}",
                    detail=f"Required evaluation package file '{rel}' is missing or empty.",
                )
            )

    zenodo_path = public_dir / ".zenodo.json"
    if zenodo_path.exists():
        zdata = json.loads(zenodo_path.read_text(encoding="utf-8"))
        if zdata.get("upload_type") != "dataset":
            findings.append(
                AuditFinding(
                    category=AuditCategory.LICENSE_AND_DISCLOSURE,
                    severity="ERROR",
                    file_path=".zenodo.json",
                    detail=".zenodo.json upload_type must be 'dataset'.",
                )
            )
        if zdata.get("license") != "CC-BY-4.0":
            findings.append(
                AuditFinding(
                    category=AuditCategory.LICENSE_AND_DISCLOSURE,
                    severity="ERROR",
                    file_path=".zenodo.json",
                    detail=".zenodo.json license must be 'CC-BY-4.0'.",
                )
            )
        if not zdata.get("creators"):
            findings.append(
                AuditFinding(
                    category=AuditCategory.LICENSE_AND_DISCLOSURE,
                    severity="ERROR",
                    file_path=".zenodo.json",
                    detail=".zenodo.json creators must be non-empty.",
                )
            )
        if _FAKE_ZENODO_DOI_RE.search(zenodo_path.read_text(encoding="utf-8")):
            findings.append(
                AuditFinding(
                    category=AuditCategory.LICENSE_AND_DISCLOSURE,
                    severity="ERROR",
                    file_path=".zenodo.json",
                    detail="Zenodo metadata must not contain an unminted/fabricated DOI.",
                )
            )

    card_path = public_dir / "DATASET_CARD.md"
    if card_path.exists():
        card_text = card_path.read_text(encoding="utf-8")
        for marker in ("Limitations", "CC-BY-4.0", "MIT", "seeded_local_ollama_stub"):
            if marker not in card_text:
                findings.append(
                    AuditFinding(
                        category=AuditCategory.LICENSE_AND_DISCLOSURE,
                        severity="ERROR",
                        file_path="DATASET_CARD.md",
                        detail=f"DATASET_CARD.md missing required disclosure section/term '{marker}'.",
                    )
                )


def audit_release_directory(
    public_dir: str | Path,
    eval_dir: str | Path,
    *,
    dataset_version: str,
) -> DisclosureAuditReport:
    """Scan public dataset package and eval package for secrets, PII, leakage, and licenses."""
    pub = Path(public_dir)
    evl = Path(eval_dir)
    findings: list[AuditFinding] = []
    files_scanned = 0
    records_scanned = 0

    for root_dir, is_public in ((pub, True), (evl, False)):
        if not root_dir.exists():
            findings.append(
                AuditFinding(
                    category=AuditCategory.LICENSE_AND_DISCLOSURE,
                    severity="ERROR",
                    file_path=str(root_dir.name),
                    detail=f"Package directory '{root_dir.name}' does not exist.",
                )
            )
            continue

        for file_path in sorted(root_dir.rglob("*")):
            if not file_path.is_file():
                continue
            rel = f"{'public' if is_public else 'eval'}/{file_path.relative_to(root_dir).as_posix()}"
            files_scanned += 1

            if is_public and "ground_truth" in file_path.as_posix().lower():
                findings.append(
                    AuditFinding(
                        category=AuditCategory.DATA_LEAKAGE,
                        severity="ERROR",
                        file_path=rel,
                        detail="Ground-truth path forbidden inside public dataset package.",
                    )
                )

            suffix = file_path.suffix.lower()
            if suffix == ".parquet":
                table = pq.read_table(file_path)
                col_names = list(table.column_names)
                if is_public:
                    for col in col_names:
                        if col.lower() in FORBIDDEN_PUBLIC_LEAKAGE_KEYS:
                            findings.append(
                                AuditFinding(
                                    category=AuditCategory.DATA_LEAKAGE,
                                    severity="ERROR",
                                    file_path=rel,
                                    detail=f"Parquet column '{col}' forbidden in public dataset.",
                                )
                            )
                for row in table.to_pylist():
                    records_scanned += 1
                    _scan_mapping(row, rel, findings, check_public_leakage=is_public)
            elif suffix == ".jsonl":
                for line in file_path.read_text(encoding="utf-8").splitlines():
                    if not line.strip():
                        continue
                    records_scanned += 1
                    obj = json.loads(line)
                    _scan_mapping(obj, rel, findings, check_public_leakage=is_public)
            elif suffix == ".json":
                records_scanned += 1
                obj = json.loads(file_path.read_text(encoding="utf-8"))
                _scan_mapping(obj, rel, findings, check_public_leakage=is_public)
            elif suffix in {".yaml", ".yml", ".cff"}:
                records_scanned += 1
                obj = yaml.safe_load(file_path.read_text(encoding="utf-8"))
                _scan_mapping(obj, rel, findings, check_public_leakage=False)
            elif suffix in {".md", ".txt", ""}:
                text = file_path.read_text(encoding="utf-8", errors="ignore")
                records_scanned += 1
                _scan_text_block(text, rel, findings)

    _check_license_and_disclosure(pub, evl, findings)

    secret_n = sum(1 for f in findings if f.category == AuditCategory.SECRET_OR_CREDENTIAL)
    pii_n = sum(1 for f in findings if f.category == AuditCategory.PERSONAL_INFORMATION)
    net_n = sum(
        1
        for f in findings
        if f.category
        in {
            AuditCategory.SENSITIVE_NETWORK_OR_HOST,
            AuditCategory.PROPRIETARY_OR_UNAUTHORIZED_TARGET,
        }
    )
    leak_n = sum(1 for f in findings if f.category == AuditCategory.DATA_LEAKAGE)
    lic_n = sum(1 for f in findings if f.category == AuditCategory.LICENSE_AND_DISCLOSURE)

    passed = len(findings) == 0
    return DisclosureAuditReport(
        dataset_version=dataset_version,
        passed=passed,
        ready_to_publish=passed,
        published=False,
        publish_blocked_reason=None if passed else f"{len(findings)} disclosure/audit finding(s) failed gate.",
        files_scanned=files_scanned,
        records_scanned=records_scanned,
        secret_findings=secret_n,
        pii_findings=pii_n,
        network_findings=net_n,
        leakage_findings=leak_n,
        license_disclosure_findings=lic_n,
        findings=tuple(findings),
    )
