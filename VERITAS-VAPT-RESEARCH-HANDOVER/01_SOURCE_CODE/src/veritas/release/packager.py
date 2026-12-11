"""Build scrubbed JSONL/Parquet dataset release and isolated ground-truth evaluation package."""

from __future__ import annotations

import hashlib
import json
import platform
import shutil
import subprocess
import zipfile
from pathlib import Path
from typing import Any

import pyarrow as pa
import pyarrow.parquet as pq

from veritas.bench.loader import load_agent_manifest, load_ground_truth_label
from veritas.eval.metrics import PRIMARY_VULN_TRUTH, evaluate_raw_runs_from_disk
from veritas.eval.runner import load_ablation_config, run_ablation_with_events
from veritas.eval.stats import analyze_experiment_statistics
from veritas.llm.telemetry import query_nvidia_gpu
from veritas.release.models import (
    DatasetReleaseConfig,
    ReleaseFileChecksum,
    ReleasePackageSummary,
)
from veritas.release.scrubber import audit_release_directory, sanitize_record, sanitize_text


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def _write_jsonl(path: Path, rows: list[dict[str, Any]], *, drop_leakage: bool) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    lines = [
        json.dumps(sanitize_record(r, drop_public_leakage_keys=drop_leakage), sort_keys=True)
        for r in rows
    ]
    path.write_text("\n".join(lines) + ("\n" if lines else ""), encoding="utf-8")


def _write_parquet_rows(path: Path, rows: list[dict[str, Any]]) -> None:
    """Write normalized columnar rows as Snappy-compressed Parquet via PyArrow."""
    path.parent.mkdir(parents=True, exist_ok=True)
    if not rows:
        empty = pa.table({"empty": pa.array([], type=pa.string())})
        pq.write_table(empty, path, compression="snappy")
        return
    table = pa.Table.from_pylist(rows)
    pq.write_table(table, path, compression="snappy")


def _build_checksums(package_dir: Path) -> list[ReleaseFileChecksum]:
    entries: list[ReleaseFileChecksum] = []
    for p in sorted(package_dir.rglob("*")):
        if not p.is_file() or p.name == "manifest.json":
            continue
        rel = p.relative_to(package_dir).as_posix()
        entries.append(
            ReleaseFileChecksum(
                relative_path=rel,
                size_bytes=p.stat().st_size,
                sha256=_sha256_file(p),
            )
        )
    return entries


def _write_zip_from_dir(source_dir: Path, zip_path: Path) -> None:
    zip_path.parent.mkdir(parents=True, exist_ok=True)
    fixed_dt = (2026, 12, 11, 0, 0, 0)
    with zipfile.ZipFile(zip_path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for p in sorted(source_dir.rglob("*")):
            if not p.is_file():
                continue
            arcname = f"{source_dir.name}/{p.relative_to(source_dir).as_posix()}"
            zinfo = zipfile.ZipInfo(arcname, date_time=fixed_dt)
            zinfo.compress_type = zipfile.ZIP_DEFLATED
            zf.writestr(zinfo, p.read_bytes())


def _safe_git_revision(root: Path) -> str:
    try:
        proc = subprocess.run(
            ["git", "rev-parse", "--short", "HEAD"],
            cwd=str(root),
            capture_output=True,
            text=True,
            timeout=3,
            check=False,
        )
        if proc.returncode == 0 and proc.stdout.strip():
            return proc.stdout.strip()
    except (OSError, subprocess.SubprocessError):
        pass
    return "untracked"


def _flatten_observations_parquet(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for r in rows:
        out.append(
            {
                "observation_id": str(r["observation_id"]),
                "run_id": str(r["run_id"]),
                "config_id": str(r["config_id"]),
                "scenario_id": str(r["scenario_id"]),
                "seed": int(r["seed"]),
                "experiment_id": str(r["experiment_id"]),
                "execution_id": str(r["execution_id"]),
                "asset_id": str(r["asset_id"]),
                "asset_state_version_id": str(r["asset_state_version_id"]),
                "source": str(r["source"]),
                "tool_version": str(r["tool_version"]),
                "observation_type": str(r["observation_type"]),
                "raw_payload_json": json.dumps(r.get("raw_payload", {}), sort_keys=True),
                "payload_sha256": str(r["payload_sha256"]),
                "observed_at": str(r["observed_at"]),
            }
        )
    return out


def _flatten_claims_parquet(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for r in rows:
        out.append(
            {
                "claim_id": str(r["claim_id"]),
                "run_id": str(r["run_id"]),
                "config_id": str(r["config_id"]),
                "scenario_id": str(r["scenario_id"]),
                "seed": int(r["seed"]),
                "experiment_id": str(r["experiment_id"]),
                "hypothesis_id": str(r["hypothesis_id"]),
                "asset_id": str(r["asset_id"]),
                "claim_type": str(r["claim_type"]),
                "component": str(r.get("component") or ""),
                "required_evidence_categories": ",".join(
                    r.get("required_evidence_categories", [])
                ),
                "supporting_evidence_count": len(r.get("supporting_evidence_ids", [])),
                "contradictory_evidence_count": len(r.get("contradictory_evidence_ids", [])),
                "store_verification_status": str(r["verification_status"]),
                "reported_status": str(r["reported_status"]),
                "policy_version": str(r["policy_version"]),
                "created_at": str(r["created_at"]),
                "updated_at": str(r["updated_at"]),
            }
        )
    return out


def _flatten_verifications_parquet(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for r in rows:
        out.append(
            {
                "verification_id": str(r["verification_id"]),
                "run_id": str(r["run_id"]),
                "config_id": str(r["config_id"]),
                "scenario_id": str(r["scenario_id"]),
                "seed": int(r["seed"]),
                "claim_id": str(r["claim_id"]),
                "verifier_executed": bool(r.get("verifier_executed", True)),
                "outcome": str(r["outcome"]),
                "reason_code": str(r["reason_code"]),
                "rationale": str(r.get("rationale") or ""),
                "missing_categories": ",".join(r.get("missing_evidence_categories", [])),
                "policy_version": str(r["policy_version"]),
                "verifier_version": str(r.get("verifier_version") or ""),
                "verified_at": str(r["verified_at"]),
            }
        )
    return out


def _flatten_run_executions_parquet(raw_runs: list[Any]) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for r in raw_runs:
        art = r.artifact
        out.append(
            {
                "run_id": r.run_id,
                "config_id": r.config_id.value,
                "scenario_id": r.scenario_id,
                "seed": int(r.seed),
                "inference_mode": r.inference_mode.value,
                "final_claim_status": art.final_claim_status.value,
                "final_verifier_outcome": art.final_verifier_outcome.value,
                "final_reason_code": art.final_reason_code.value,
                "final_secondary_claim_status": (
                    art.final_secondary_claim_status.value
                    if art.final_secondary_claim_status is not None
                    else ""
                ),
                "observed_state_change_kind": (
                    art.observed_state_change_kind.value
                    if art.observed_state_change_kind is not None
                    else ""
                ),
                "observed_reassessment_task_count": int(art.observed_reassessment_task_count),
                "observed_recovery_outcome": (
                    art.observed_recovery_outcome.value
                    if art.observed_recovery_outcome is not None
                    else ""
                ),
                "collected_required_categories": int(r.collected_required_categories),
                "total_required_categories": int(r.total_required_categories),
                "workflow_completed": bool(r.workflow_completed),
                "llm_calls": int(r.llm_calls),
                "inference_latency_ms": float(r.inference_latency_ms),
                "total_runtime_ms": float(r.total_runtime_ms),
                "process_cpu_time_ms": float(r.process_cpu_time_ms),
                "process_cpu_utilization_pct": float(r.process_cpu_utilization_pct),
                "gpu_name": str(r.gpu_name or ""),
                "gpu_vram_used_mib": (
                    int(r.gpu_vram_used_mib) if r.gpu_vram_used_mib is not None else -1
                ),
                "human_approval_count": int(r.human_approval_count),
                "manual_triage_required_count": int(r.manual_triage_required_count),
                "model_name": r.model_name,
                "prompt_version": r.prompt_version,
                "policy_version": r.policy_version,
                "tool_version": r.tool_version,
                "executed_at": r.executed_at.isoformat(),
            }
        )
    return out


def _flatten_eval_metrics_parquet(run_metrics: list[Any]) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for m in run_metrics:
        ev = m.evidence_metrics
        dt = m.detection_metrics
        op = m.operational_metrics
        out.append(
            {
                "run_id": m.run_id,
                "config_id": m.config_id.value,
                "scenario_id": m.scenario_id,
                "seed": int(m.seed),
                "inference_mode": m.inference_mode.value,
                "benchmark_exact_match": bool(ev.benchmark_exact_match),
                "predicted_verified_count": int(ev.predicted_verified_count),
                "unsupported_claim_count": int(ev.unsupported_claim_count),
                "unsupported_claim_rate": float(ev.unsupported_claim_rate),
                "evidence_coverage": float(ev.evidence_coverage),
                "verification_tp": int(ev.verification_tp),
                "verification_fp": int(ev.verification_fp),
                "verification_fn": int(ev.verification_fn),
                "verification_tn": int(ev.verification_tn),
                "stale_decision_rate": (
                    float(ev.stale_decision_rate)
                    if ev.stale_decision_rate is not None
                    else -1.0
                ),
                "recovery_success_rate": (
                    float(ev.recovery_success_rate)
                    if ev.recovery_success_rate is not None
                    else -1.0
                ),
                "confirmed_vuln_truth": dt.confirmed_truth,
                "predicted_vulnerable": bool(dt.predicted_vulnerable),
                "vuln_tp": int(dt.vuln_tp),
                "vuln_fp": int(dt.vuln_fp),
                "vuln_fn": int(dt.vuln_fn),
                "vuln_tn": int(dt.vuln_tn),
                "undetermined_promoted_as_vulnerable": int(
                    dt.undetermined_promoted_as_vulnerable
                ),
                "total_runtime_ms": float(op.total_runtime_ms),
                "inference_latency_ms": float(op.inference_latency_ms),
                "manual_intervention_count": int(op.manual_intervention_count),
            }
        )
    return out


def build_dataset_release(
    release_cfg: DatasetReleaseConfig,
    root_dir: str | Path = ".",
) -> ReleasePackageSummary:
    """Export scrubbed JSONL/Parquet dataset + separate eval package, and run audit gates."""
    root = Path(root_dir).resolve()
    ablation_cfg = load_ablation_config(root / release_cfg.ablation_config_path)

    version_tag = release_cfg.tag_name
    release_dir = root / release_cfg.release_root_dir / version_tag
    if release_dir.exists():
        shutil.rmtree(release_dir)

    public_dir = release_dir / f"veritas-vapt-dataset-{version_tag}"
    eval_dir = release_dir / f"veritas-vapt-eval-{version_tag}"
    public_dir.mkdir(parents=True, exist_ok=True)
    eval_dir.mkdir(parents=True, exist_ok=True)

    # 1. Execute A-E ablation with full sanitized event capture (zero ground truth access)
    raw_runs, event_sink = run_ablation_with_events(
        ablation_cfg, root_dir=root, write_results=False
    )

    # 2. Load agent-visible manifests cleanly
    manifests_dir = root / ablation_cfg.benchmark.manifests_dir
    manifest_rows: list[dict[str, Any]] = []
    (public_dir / "scenarios" / "manifests").mkdir(parents=True, exist_ok=True)
    for sid in ablation_cfg.benchmark.scenario_ids:
        m = load_agent_manifest(manifests_dir, sid)
        m_dict = sanitize_record(m.model_dump(mode="json"), drop_public_leakage_keys=True)
        manifest_rows.append(m_dict)
        (public_dir / "scenarios" / "manifests" / f"{sid}.json").write_text(
            json.dumps(m_dict, indent=2), encoding="utf-8"
        )
    _write_jsonl(public_dir / "scenarios" / "scenario_manifests.jsonl", manifest_rows, drop_leakage=True)

    # 3. Write Public JSONL Event Streams
    events_dir = public_dir / "events"
    _write_jsonl(events_dir / "observations.jsonl", event_sink["observations"], drop_leakage=True)
    _write_jsonl(events_dir / "claims.jsonl", event_sink["claims"], drop_leakage=True)
    _write_jsonl(
        events_dir / "verification_outcomes.jsonl",
        event_sink["verification_outcomes"],
        drop_leakage=True,
    )
    _write_jsonl(events_dir / "state_changes.jsonl", event_sink["state_changes"], drop_leakage=True)
    _write_jsonl(events_dir / "recovery_events.jsonl", event_sink["recovery_events"], drop_leakage=True)

    # 4. Write Public Tabular Parquet Datasets
    tables_dir = public_dir / "tables"
    _write_parquet_rows(
        tables_dir / "observations.parquet",
        sanitize_record(
            _flatten_observations_parquet(event_sink["observations"]),
            drop_public_leakage_keys=True,
        ),
    )
    _write_parquet_rows(
        tables_dir / "claims.parquet",
        sanitize_record(
            _flatten_claims_parquet(event_sink["claims"]),
            drop_public_leakage_keys=True,
        ),
    )
    _write_parquet_rows(
        tables_dir / "verification_outcomes.parquet",
        sanitize_record(
            _flatten_verifications_parquet(event_sink["verification_outcomes"]),
            drop_public_leakage_keys=True,
        ),
    )
    _write_parquet_rows(
        tables_dir / "run_executions.parquet",
        sanitize_record(
            _flatten_run_executions_parquet(raw_runs),
            drop_public_leakage_keys=True,
        ),
    )

    # 5. Experiment Metadata + Model & Tool Versions (sanitized, no local machine paths)
    gpu_snap = query_nvidia_gpu()
    git_rev = _safe_git_revision(root)
    exp_meta = sanitize_record(
        {
            "dataset_version": release_cfg.dataset_version,
            "experiment_id": ablation_cfg.experiment_id,
            "title": ablation_cfg.title,
            "git_commit_short": git_rev,
            "scenario_count": len(ablation_cfg.benchmark.scenario_ids),
            "scenario_ids": list(ablation_cfg.benchmark.scenario_ids),
            "seeds": list(ablation_cfg.reproducibility.seeds),
            "configurations": [c.model_dump(mode="json") for c in ablation_cfg.configurations],
            "total_raw_runs": len(raw_runs),
            "inference_modes_observed": sorted({r.inference_mode.value for r in raw_runs}),
            "hardware_profile": {
                "os_platform": platform.platform(),
                "cpu_machine": platform.machine(),
                "gpu_name": gpu_snap.name,
                "gpu_vram_total_mib": gpu_snap.vram_total_mib,
            },
            "event_counts": {k: len(v) for k, v in event_sink.items()},
        },
        drop_public_leakage_keys=True,
    )
    versions_meta = sanitize_record(
        {
            "dataset_version": release_cfg.dataset_version,
            "policy_version": ablation_cfg.runtime.policy_version,
            "tool_name": ablation_cfg.runtime.tool_name,
            "tool_version": ablation_cfg.runtime.tool_version,
            "llm_provider": ablation_cfg.runtime.llm.provider,
            "llm_model_name": ablation_cfg.runtime.llm.model_name,
            "prompt_version": ablation_cfg.runtime.llm.prompt_version,
            "python_version": platform.python_version(),
        },
        drop_public_leakage_keys=True,
    )
    (public_dir / "metadata").mkdir(parents=True, exist_ok=True)
    (public_dir / "metadata" / "experiment_metadata.json").write_text(
        json.dumps(exp_meta, indent=2), encoding="utf-8"
    )
    (public_dir / "metadata" / "model_and_tool_versions.json").write_text(
        json.dumps(versions_meta, indent=2), encoding="utf-8"
    )

    # Copy sanitized ablation config into public/config/
    (public_dir / "config").mkdir(parents=True, exist_ok=True)
    cfg_raw = (root / release_cfg.ablation_config_path).read_text(encoding="utf-8")
    (public_dir / "config" / "ablation_a_to_e.yaml").write_text(
        sanitize_text(cfg_raw), encoding="utf-8"
    )

    # 6. Copy licenses, citation, Zenodo metadata, dataset card, data dictionary, reproduction
    (public_dir / "DATASET_VERSION").write_text(
        f"{release_cfg.dataset_version}\n", encoding="utf-8"
    )
    for src_name, dst_name in (
        ("LICENSE", "LICENSE"),
        ("LICENSE-DATA", "LICENSE-DATA"),
        ("CITATION.cff", "CITATION.cff"),
        (".zenodo.json", ".zenodo.json"),
        ("docs/DATASET_CARD.md", "DATASET_CARD.md"),
        ("docs/RELEASE_DATA_DICTIONARY.md", "DATA_DICTIONARY.md"),
        ("docs/REPRODUCTION.md", "REPRODUCTION.md"),
    ):
        txt = (root / src_name).read_text(encoding="utf-8")
        (public_dir / dst_name).write_text(sanitize_text(txt), encoding="utf-8")

    # 7. Build Separate Ground-Truth Evaluation Package (STRICTLY ISOLATED FROM PUBLIC PACKAGE)
    gt_dir = root / ablation_cfg.benchmark.ground_truth_dir
    (eval_dir / "ground_truth").mkdir(parents=True, exist_ok=True)
    gt_rows: list[dict[str, Any]] = []
    gt_parquet_rows: list[dict[str, Any]] = []
    for sid in ablation_cfg.benchmark.scenario_ids:
        gt = load_ground_truth_label(gt_dir, sid)
        gt_d = sanitize_record(gt.model_dump(mode="json"), drop_public_leakage_keys=False)
        gt_d["confirmed_vuln_truth"] = PRIMARY_VULN_TRUTH.get(sid, "UNDETERMINED")
        gt_rows.append(gt_d)
        (eval_dir / "ground_truth" / f"{sid}.json").write_text(
            json.dumps(sanitize_record(gt.model_dump(mode="json")), indent=2),
            encoding="utf-8",
        )
        gt_parquet_rows.append(
            {
                "scenario_id": sid,
                "expected_claim_status": gt.expected_claim_status.value,
                "expected_verifier_outcome": gt.expected_verifier_outcome.value,
                "expected_reason_code": gt.expected_reason_code.value,
                "expected_secondary_claim_status": (
                    gt.expected_secondary_claim_status.value
                    if gt.expected_secondary_claim_status is not None
                    else ""
                ),
                "expected_state_change_kind": (
                    gt.expected_state_change_kind.value
                    if gt.expected_state_change_kind is not None
                    else ""
                ),
                "expected_reassessment_task_count": int(gt.expected_reassessment_task_count),
                "expected_recovery_outcome": (
                    gt.expected_recovery_outcome.value
                    if gt.expected_recovery_outcome is not None
                    else ""
                ),
                "confirmed_vuln_truth": PRIMARY_VULN_TRUTH.get(sid, "UNDETERMINED"),
                "ground_truth_notes": gt.ground_truth_notes,
            }
        )
    _write_jsonl(
        eval_dir / "ground_truth" / "ground_truth_labels.jsonl", gt_rows, drop_leakage=False
    )
    _write_parquet_rows(eval_dir / "ground_truth" / "ground_truth_labels.parquet", gt_parquet_rows)

    # Evaluate runs offline against isolated ground truth into a temp scratch dir, then move sanitized outputs
    eval_work = release_dir / "_eval_scratch"
    eval_cfg = ablation_cfg.model_copy(
        update={
            "outputs": ablation_cfg.outputs.model_copy(
                update={
                    "results_dir": str((eval_work / "results").relative_to(root).as_posix()),
                    "figures_dir": str((eval_work / "figures").relative_to(root).as_posix()),
                }
            )
        }
    )
    run_metrics, summaries, aggregates = evaluate_raw_runs_from_disk(
        eval_cfg, raw_runs, root_dir=root
    )
    stat_report = analyze_experiment_statistics(summaries, eval_cfg, root_dir=root)

    (eval_dir / "results").mkdir(parents=True, exist_ok=True)
    _write_parquet_rows(
        eval_dir / "results" / "run_metrics.parquet",
        _flatten_eval_metrics_parquet(run_metrics),
    )
    _write_parquet_rows(
        eval_dir / "results" / "scenario_summaries.parquet",
        [
            {
                k: (v if v is not None else -1.0)
                for k, v in s.model_dump(mode="json").items()
            }
            for s in summaries
        ],
    )
    (eval_dir / "results" / "config_summary.json").write_text(
        json.dumps([a.model_dump(mode="json") for a in aggregates], indent=2),
        encoding="utf-8",
    )
    (eval_dir / "results" / "statistical_analysis.json").write_text(
        stat_report.model_dump_json(indent=2), encoding="utf-8"
    )
    if eval_work.exists():
        shutil.rmtree(eval_work)

    # Copy existing generated plots into eval_dir/figures if present
    src_figs = root / ablation_cfg.outputs.figures_dir
    if src_figs.exists():
        (eval_dir / "figures").mkdir(parents=True, exist_ok=True)
        for png in sorted(src_figs.glob("*.png")):
            shutil.copy2(png, eval_dir / "figures" / png.name)

    (eval_dir / "EVAL_PACKAGE_VERSION").write_text(
        f"{release_cfg.dataset_version}\n", encoding="utf-8"
    )
    for src_name, dst_name in (
        ("LICENSE", "LICENSE"),
        ("LICENSE-DATA", "LICENSE-DATA"),
        ("docs/EVAL_PACKAGE_README.md", "README_EVAL_PACKAGE.md"),
    ):
        txt = (root / src_name).read_text(encoding="utf-8")
        (eval_dir / dst_name).write_text(sanitize_text(txt), encoding="utf-8")

    # 8. Build package manifests (checksums)
    pub_checksums = _build_checksums(public_dir)
    evl_checksums = _build_checksums(eval_dir)
    (public_dir / "manifest.json").write_text(
        json.dumps(
            {
                "package_name": f"veritas-vapt-dataset-{version_tag}",
                "dataset_version": release_cfg.dataset_version,
                "code_license": release_cfg.code_license,
                "data_license": release_cfg.data_license,
                "files": [c.model_dump(mode="json") for c in pub_checksums],
            },
            indent=2,
        ),
        encoding="utf-8",
    )
    (eval_dir / "manifest.json").write_text(
        json.dumps(
            {
                "package_name": f"veritas-vapt-eval-{version_tag}",
                "dataset_version": release_cfg.dataset_version,
                "code_license": release_cfg.code_license,
                "data_license": release_cfg.data_license,
                "files": [c.model_dump(mode="json") for c in evl_checksums],
            },
            indent=2,
        ),
        encoding="utf-8",
    )

    # 9. Audit BOTH packages BEFORE creating final distribution metadata & staging ZIPs
    audit_report = audit_release_directory(
        public_dir, eval_dir, dataset_version=release_cfg.dataset_version
    )
    audit_path = release_dir / "DISCLOSURE_AND_LICENSE_AUDIT.json"
    audit_path.write_text(audit_report.model_dump_json(indent=2), encoding="utf-8")

    pub_zip = release_dir / f"veritas-vapt-dataset-{version_tag}.zip"
    eval_zip = release_dir / f"veritas-vapt-eval-{version_tag}.zip"
    _write_zip_from_dir(public_dir, pub_zip)
    _write_zip_from_dir(eval_dir, eval_zip)

    # Copy top-level Zenodo metadata & checksums for one-click staging (published = False)
    (release_dir / ".zenodo.json").write_text(
        sanitize_text((root / ".zenodo.json").read_text(encoding="utf-8")), encoding="utf-8"
    )
    (release_dir / "CITATION.cff").write_text(
        sanitize_text((root / "CITATION.cff").read_text(encoding="utf-8")), encoding="utf-8"
    )
    sums_lines = [
        f"{_sha256_file(pub_zip)}  {pub_zip.name}",
        f"{_sha256_file(eval_zip)}  {eval_zip.name}",
    ]
    (release_dir / "SHA256SUMS.txt").write_text("\n".join(sums_lines) + "\n", encoding="utf-8")
    (release_dir / "GITHUB_RELEASE_NOTES.md").write_text(
        sanitize_text((root / "docs" / "DATASET_RELEASE_GUIDE.md").read_text(encoding="utf-8")),
        encoding="utf-8",
    )

    return ReleasePackageSummary(
        dataset_version=release_cfg.dataset_version,
        tag_name=version_tag,
        public_package_dir=public_dir.relative_to(root).as_posix(),
        public_archive_path=pub_zip.relative_to(root).as_posix(),
        eval_package_dir=eval_dir.relative_to(root).as_posix(),
        eval_archive_path=eval_zip.relative_to(root).as_posix(),
        audit_report_path=audit_path.relative_to(root).as_posix(),
        audit_report=audit_report,
        public_file_count=len(pub_checksums) + 1,
        eval_file_count=len(evl_checksums) + 1,
    )
