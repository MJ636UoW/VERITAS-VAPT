"""Tests for sanitized JSONL/Parquet dataset export, secret/leakage checks, and Zenodo packaging."""

from __future__ import annotations

import json
import shutil
import zipfile
from pathlib import Path

import pyarrow.parquet as pq

from veritas.eval.runner import load_ablation_config
from veritas.release.models import AuditCategory, DatasetReleaseConfig
from veritas.release.packager import build_dataset_release
from veritas.release.scrubber import audit_release_directory, sanitize_record


def test_sanitize_record_scrubs_secrets_pii_paths_and_private_ips() -> None:
    dirty = {
        "api_key": "sk-supersecretkey1234567890",
        "personal_email": "someone@example.com",
        "safe_field": "Contact user@vendor.com at C:\\Users\\alice\\repo or 192.168.10.25",
        "token_validation_check": False,
        "expected_claim_status": "VERIFIED",
    }
    cleaned = sanitize_record(dirty, drop_public_leakage_keys=True)
    assert "api_key" not in cleaned
    assert "personal_email" not in cleaned
    assert "expected_claim_status" not in cleaned
    assert cleaned["token_validation_check"] is False
    assert "someone@example.com" not in json.dumps(cleaned)
    assert "C:\\Users\\alice" not in json.dumps(cleaned)
    assert "192.168.10.25" not in json.dumps(cleaned)


def test_build_dataset_release_and_gate_audits_without_publishing(tmp_path: Path) -> None:
    repo_root = Path(__file__).resolve().parents[1]
    # Prepare isolated workspace copy of configs + docs + bench + legal metadata
    for sub in ("benchmarks", "docs", "experiments"):
        shutil.copytree(repo_root / sub, tmp_path / sub)
    for fname in ("LICENSE", "LICENSE-DATA", "CITATION.cff", ".zenodo.json"):
        shutil.copy2(repo_root / fname, tmp_path / fname)

    base_ablation = load_ablation_config(
        repo_root / "experiments" / "configs" / "ablation_a_to_e.yaml"
    )
    fast_cfg_yaml = (tmp_path / "experiments" / "configs" / "ablation_a_to_e.yaml").read_text(
        encoding="utf-8"
    )
    # Keep test fast by running 2 seeds
    fast_cfg_yaml = fast_cfg_yaml.replace(
        "  seeds:\n    - 101\n    - 202\n    - 303\n    - 404\n    - 505",
        "  seeds:\n    - 101\n    - 202",
    )
    (tmp_path / "experiments" / "configs" / "ablation_a_to_e.yaml").write_text(
        fast_cfg_yaml, encoding="utf-8"
    )
    assert len(base_ablation.configurations) == 5

    rel_cfg = DatasetReleaseConfig(dataset_version="0.1.0", tag_name="v0.1.0")
    summary = build_dataset_release(rel_cfg, root_dir=tmp_path)

    assert summary.audit_report.passed is True
    assert summary.audit_report.ready_to_publish is True
    assert summary.audit_report.published is False

    pub_dir = tmp_path / summary.public_package_dir
    evl_dir = tmp_path / summary.eval_package_dir

    # Required JSONL event streams + Parquet tables exist and parse cleanly
    for rel in (
        "scenarios/scenario_manifests.jsonl",
        "events/observations.jsonl",
        "events/claims.jsonl",
        "events/verification_outcomes.jsonl",
        "events/state_changes.jsonl",
        "events/recovery_events.jsonl",
    ):
        p = pub_dir / rel
        assert p.exists()
        assert len([ln for ln in p.read_text(encoding="utf-8").splitlines() if ln.strip()]) > 0

    for rel in (
        "tables/observations.parquet",
        "tables/claims.parquet",
        "tables/verification_outcomes.parquet",
        "tables/run_executions.parquet",
    ):
        table = pq.read_table(pub_dir / rel)
        assert table.num_rows > 0

    assert (evl_dir / "ground_truth" / "ground_truth_labels.jsonl").exists()
    assert pq.read_table(evl_dir / "results" / "run_metrics.parquet").num_rows == 100
    assert pq.read_table(evl_dir / "results" / "scenario_summaries.parquet").num_rows == 50

    # Both ZIP archives exist and public archive contains zero ground_truth files
    with zipfile.ZipFile(tmp_path / summary.public_archive_path) as zpub:
        names = zpub.namelist()
        assert not any("ground_truth" in n.lower() for n in names)
        assert any(n.endswith(".zenodo.json") for n in names)
        assert any(n.endswith("LICENSE-DATA") for n in names)


def test_audit_detects_accidental_secret_pii_leakage_and_missing_license(tmp_path: Path) -> None:
    repo_root = Path(__file__).resolve().parents[1]
    pub = tmp_path / "public"
    evl = tmp_path / "eval"
    pub.mkdir()
    evl.mkdir()

    # Copy valid minimal docs/licenses except intentionally corrupt them to verify gates trigger
    (pub / "DATASET_VERSION").write_text("0.1.0\n", encoding="utf-8")
    (pub / "LICENSE").write_text("MIT", encoding="utf-8")
    (pub / "LICENSE-DATA").write_text("CC-BY-4.0", encoding="utf-8")
    (pub / "CITATION.cff").write_text("title: test\n", encoding="utf-8")
    (pub / ".zenodo.json").write_text(
        json.dumps(
            {
                "upload_type": "dataset",
                "license": "CC-BY-4.0",
                "creators": [{"name": "MJ636UoW"}],
                "doi": "10.5281/zenodo.999999",
            }
        ),
        encoding="utf-8",
    )
    (pub / "DATASET_CARD.md").write_text("Draft missing disclosures", encoding="utf-8")
    (pub / "DATA_DICTIONARY.md").write_text("dict", encoding="utf-8")
    (pub / "REPRODUCTION.md").write_text("repro", encoding="utf-8")
    (pub / "manifest.json").write_text("{}", encoding="utf-8")
    (pub / "leaked_events.jsonl").write_text(
        json.dumps(
            {
                "host": "corp.prod.secret-bank.com",
                "expected_claim_status": "VERIFIED",
                "note": "leaked ghp_1234567890abcdefghij1234567890abcd",
                "contact": "private@gmail.com",
                "ip": "10.24.1.55",
            }
        )
        + "\n",
        encoding="utf-8",
    )

    report = audit_release_directory(pub, evl, dataset_version="0.1.0")
    assert report.passed is False
    assert report.ready_to_publish is False
    assert report.published is False
    cats = {f.category for f in report.findings}
    assert AuditCategory.SECRET_OR_CREDENTIAL in cats
    assert AuditCategory.PERSONAL_INFORMATION in cats
    assert AuditCategory.SENSITIVE_NETWORK_OR_HOST in cats
    assert AuditCategory.PROPRIETARY_OR_UNAUTHORIZED_TARGET in cats
    assert AuditCategory.DATA_LEAKAGE in cats
    assert AuditCategory.LICENSE_AND_DISCLOSURE in cats
    _ = repo_root
