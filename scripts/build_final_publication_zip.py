"""Build Master Research Publication Archive VERITAS-VAPT-FINAL-PUBLICATION-EVIDENCE.zip (Phase 17)."""

from __future__ import annotations

import hashlib
import json
import re
import shutil
import zipfile
from pathlib import Path
from typing import Iterable


EXCLUDE_PARTS = {".venv", ".git", "__pycache__", ".pytest_cache", ".mypy_cache", "node_modules"}
SECRET_PATTERNS = [
    re.compile(r"sk-[A-Za-z0-9]{16,}"),
    re.compile(r"ghp_[A-Za-z0-9]{20,}"),
    re.compile(r"AKIA[0-9A-Z]{16}"),
    re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----"),
]
ALLOWLIST_SECRET_FILES = {"test_dataset_release.py"}


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def copy_tree(src: Path, dst: Path) -> int:
    count = 0
    if not src.exists():
        return 0
    if src.is_file():
        dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(src, dst)
        return 1
    for p in sorted(src.rglob("*")):
        if not p.is_file():
            continue
        if any(part in EXCLUDE_PARTS for part in p.parts):
            continue
        if p.name == ".env" or p.suffix in {".pyc", ".pyo", ".zip"}:
            continue
        rel = p.relative_to(src)
        target = dst / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(p, target)
        count += 1
    return count


def scan_for_secrets(pkg_dir: Path) -> list[str]:
    findings: list[str] = []
    for p in sorted(pkg_dir.rglob("*")):
        if not p.is_file() or p.name in ALLOWLIST_SECRET_FILES:
            continue
        if p.suffix.lower() in {".png", ".pdf", ".db", ".parquet", ".zip"}:
            continue
        try:
            txt = p.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        for pat in SECRET_PATTERNS:
            if pat.search(txt):
                findings.append(f"{p.relative_to(pkg_dir).as_posix()}: matched {pat.pattern}")
    return findings


def main() -> None:
    root = Path(".").resolve()
    pkg = root / "VERITAS-VAPT-FINAL-PUBLICATION-EVIDENCE"
    zip_path = root / "VERITAS-VAPT-FINAL-PUBLICATION-EVIDENCE.zip"
    if pkg.exists():
        shutil.rmtree(pkg)
    if zip_path.exists():
        zip_path.unlink()

    dirs = [
        "00_READ_FIRST",
        "01_SOURCE_CODE",
        "02_TESTS",
        "03_ARCHITECTURE",
        "04_BENCHMARK",
        "05_GROUND_TRUTH",
        "06_RAW_RESULTS/v0.1",
        "06_RAW_RESULTS/v0.2",
        "06_RAW_RESULTS/v0.3",
        "06_RAW_RESULTS/v0.4",
        "07_PROCESSED_RESULTS",
        "08_STATISTICS",
        "09_TABLES/CSV",
        "09_TABLES/LATEX",
        "10_FIGURES/PDF",
        "10_FIGURES/PNG",
        "10_FIGURES/SCRIPTS",
        "11_LLM_TELEMETRY",
        "12_LAB_VALIDATION",
        "13_LITERATURE",
        "14_RESEARCH_AUDIT",
        "15_MANUSCRIPT_EVIDENCE",
        "16_REPRODUCIBILITY",
    ]
    for d in dirs:
        (pkg / d).mkdir(parents=True, exist_ok=True)

    # 01 Source & 02 Tests
    copy_tree(root / "src", pkg / "01_SOURCE_CODE/src")
    copy_tree(root / "pyproject.toml", pkg / "01_SOURCE_CODE/pyproject.toml")
    copy_tree(root / "README.md", pkg / "01_SOURCE_CODE/README.md")
    copy_tree(root / "tests", pkg / "02_TESTS/tests")
    copy_tree(root / "docs/v4/FINAL_TEST_LOG.txt", pkg / "02_TESTS/FINAL_TEST_LOG.txt")

    # 03 Architecture
    for name in [
        "ARCHITECTURE.md", "DATA_FLOW.md", "THREAT_MODEL.md", "VERIFICATION_POLICY.md",
        "ARCHITECTURE_DECISIONS.md", "VERIFICATION_ENGINE.md", "STATE_RECONCILIATION.md",
        "RECOVERY_ENGINE.md", "OLLAMA_INTEGRATION.md",
    ]:
        copy_tree(root / "docs" / name, pkg / "03_ARCHITECTURE" / name)
    for name in ["SYSTEM_ARCHITECTURE.md", "TECHNICAL_METHOD_SPECIFICATION.md", "ALGORITHM_PSEUDOCODE.md", "DATA_SCHEMA_REFERENCE.md"]:
        copy_tree(root / "docs/v4" / name, pkg / "03_ARCHITECTURE" / name)

    # 04 Benchmark & 05 Ground Truth
    copy_tree(root / "benchmarks/veritas_bench/manifests", pkg / "04_BENCHMARK/veritas_bench_v1/manifests")
    copy_tree(root / "benchmarks/veritas_bench_v2/manifests", pkg / "04_BENCHMARK/veritas_bench_v2/manifests")
    copy_tree(root / "benchmarks/external_validation_v3/manifests", pkg / "04_BENCHMARK/external_validation_v3/manifests")
    copy_tree(root / "experiments/v4/heldout_mutillidae/heldout_protocol.json", pkg / "04_BENCHMARK/heldout_mutillidae_v4/heldout_protocol.json")

    copy_tree(root / "benchmarks/veritas_bench/ground_truth", pkg / "05_GROUND_TRUTH/veritas_bench_v1/ground_truth")
    copy_tree(root / "benchmarks/veritas_bench_v2/ground_truth", pkg / "05_GROUND_TRUTH/veritas_bench_v2/ground_truth")
    copy_tree(root / "benchmarks/external_validation_v3/ground_truth", pkg / "05_GROUND_TRUTH/external_validation_v3/ground_truth")

    # 06 Raw Results across v0.1..v0.4
    copy_tree(root / "experiments/results", pkg / "06_RAW_RESULTS/v0.1/results")
    copy_tree(root / "experiments/v2/results", pkg / "06_RAW_RESULTS/v0.2/results")
    copy_tree(root / "experiments/v3/replication/results", pkg / "06_RAW_RESULTS/v0.3/replication_qwen25_3b")
    copy_tree(root / "experiments/v3/model_llama32_1b/results", pkg / "06_RAW_RESULTS/v0.3/model_llama32_1b")
    copy_tree(root / "experiments/v4/config_f/results", pkg / "06_RAW_RESULTS/v0.4/config_f")

    # 07 Processed & 08 Statistics
    copy_tree(root / "experiments/v4/analysis/table_v4_1_fair_baseline_comparison.csv", pkg / "07_PROCESSED_RESULTS/table_v4_1_fair_baseline_comparison.csv")
    copy_tree(root / "experiments/v4/analysis/table_v4_2_claim_status_correctness.csv", pkg / "07_PROCESSED_RESULTS/table_v4_2_claim_status_correctness.csv")
    copy_tree(root / "experiments/v4/analysis/table_v4_3_workflow_completion.csv", pkg / "07_PROCESSED_RESULTS/table_v4_3_workflow_completion.csv")
    copy_tree(root / "experiments/v4/analysis/table_v4_4_e_vs_f_comparison.csv", pkg / "07_PROCESSED_RESULTS/table_v4_4_e_vs_f_comparison.csv")
    copy_tree(root / "experiments/v4/analysis/STATE_RECONCILIATION_RESULTS.csv", pkg / "07_PROCESSED_RESULTS/STATE_RECONCILIATION_RESULTS.csv")
    copy_tree(root / "experiments/v4/analysis/RECOVERY_VALIDATION_RESULTS.csv", pkg / "07_PROCESSED_RESULTS/RECOVERY_VALIDATION_RESULTS.csv")

    copy_tree(root / "experiments/v4/analysis/scenario_level_results.csv", pkg / "08_STATISTICS/scenario_level_results.csv")
    copy_tree(root / "experiments/v4/analysis/confidence_intervals.csv", pkg / "08_STATISTICS/confidence_intervals.csv")
    copy_tree(root / "experiments/v4/analysis/paired_comparisons.csv", pkg / "08_STATISTICS/paired_comparisons.csv")
    copy_tree(root / "experiments/v2/results/statistical_analysis.json", pkg / "08_STATISTICS/v0.2_statistical_analysis.json")
    copy_tree(root / "experiments/v3/model_llama32_1b/results/statistical_analysis.json", pkg / "08_STATISTICS/v0.3_llama32_1b_statistical_analysis.json")

    # 09 Tables & 10 Figures
    copy_tree(root / "experiments/v4/publication/tables/csv", pkg / "09_TABLES/CSV")
    copy_tree(root / "experiments/v4/publication/tables/latex", pkg / "09_TABLES/LATEX")
    copy_tree(root / "experiments/v4/publication/tables/table_catalog_metadata.json", pkg / "09_TABLES/table_catalog_metadata.json")
    copy_tree(root / "experiments/v4/publication/figures/pdf", pkg / "10_FIGURES/PDF")
    copy_tree(root / "experiments/v4/publication/figures/png", pkg / "10_FIGURES/PNG")
    copy_tree(root / "experiments/v4/publication/figures/figure_catalog_metadata.json", pkg / "10_FIGURES/figure_catalog_metadata.json")
    copy_tree(root / "scripts/generate_v4_figures.py", pkg / "10_FIGURES/SCRIPTS/generate_v4_figures.py")
    copy_tree(root / "scripts/generate_v4_analysis_and_artifacts.py", pkg / "10_FIGURES/SCRIPTS/generate_v4_analysis_and_artifacts.py")

    # 11 LLM Telemetry & 12 Lab Validation
    copy_tree(root / "experiments/v2/live_ollama_check.json", pkg / "11_LLM_TELEMETRY/v0.2_live_ollama_check.json")
    copy_tree(root / "experiments/v2/results/live_llm_telemetry_summary.json", pkg / "11_LLM_TELEMETRY/v0.2_qwen25_3b_telemetry.json")
    copy_tree(root / "experiments/v3/replication/results/live_llm_telemetry_summary.json", pkg / "11_LLM_TELEMETRY/v0.3_qwen25_3b_rep_telemetry.json")
    copy_tree(root / "experiments/v3/model_llama32_1b/results/live_llm_telemetry_summary.json", pkg / "11_LLM_TELEMETRY/v0.3_llama32_1b_telemetry.json")

    copy_tree(root / "experiments/v2/live_lab", pkg / "12_LAB_VALIDATION/v0.2_http_lab")
    copy_tree(root / "experiments/v3/docker_lab", pkg / "12_LAB_VALIDATION/v0.3_docker_synthetic_lab")
    copy_tree(root / "experiments/v3/external_validation", pkg / "12_LAB_VALIDATION/v0.3_external_portal_lab")
    copy_tree(root / "experiments/v4/heldout_mutillidae", pkg / "12_LAB_VALIDATION/v0.4_heldout_mutillidae")
    copy_tree(root / "labs/synthetic_vuln_app", pkg / "12_LAB_VALIDATION/synthetic_vuln_app_source")

    # 13 Literature
    copy_tree(root / "docs/v3/REFERENCES_AUDIT.md", pkg / "13_LITERATURE/v0.3_REFERENCES_AUDIT.md")
    copy_tree(root / "docs/v3/RESEARCH_GAP_VALIDATION.md", pkg / "13_LITERATURE/v0.3_RESEARCH_GAP_VALIDATION.md")
    copy_tree(root / "docs/v4/LITERATURE_COMPARISON_V4.md", pkg / "13_LITERATURE/LITERATURE_COMPARISON_V4.md")
    copy_tree(root / "docs/v4/references_v4.bib", pkg / "13_LITERATURE/references_v4.bib")
    copy_tree(root / "VERITAS-VAPT-RESEARCH-HANDOVER/06_LITERATURE_REVIEW/literature_matrix/literature_matrix.csv", pkg / "13_LITERATURE/literature_matrix.csv")

    # 14 Research Audit & 15 Manuscript Evidence
    for fname in [
        "AI_CONTRIBUTION_AUDIT.md", "BENCHMARK_INDEPENDENCE_AUDIT.md",
        "STATE_RECONCILIATION_ANALYSIS.md", "RECOVERY_AND_LLM_AUDIT.md",
        "HELDOUT_MUTILLIDAE_VALIDATION.md", "FINAL_STATISTICAL_ANALYSIS.md",
        "KNOWN_LIMITATIONS.md" if (root / "docs/v4/KNOWN_LIMITATIONS.md").exists() else "REMAINING_PUBLICATION_BLOCKERS.md",
        "REMAINING_PUBLICATION_BLOCKERS.md",
    ]:
        if (root / "docs/v4" / fname).exists():
            copy_tree(root / "docs/v4" / fname, pkg / "14_RESEARCH_AUDIT" / fname)
    copy_tree(root / "docs/v4/FINAL_METRIC_DICTIONARY.md", pkg / "15_MANUSCRIPT_EVIDENCE/FINAL_METRIC_DICTIONARY.md")
    copy_tree(root / "docs/v4/FINAL_CLAIM_TO_EVIDENCE.csv", pkg / "15_MANUSCRIPT_EVIDENCE/FINAL_CLAIM_TO_EVIDENCE.csv")
    copy_tree(root / "docs/v4/FINAL_RESEARCH_REPORT.md", pkg / "00_READ_FIRST/FINAL_RESEARCH_REPORT.md")
    copy_tree(root / "docs/v4/MASTER_EVIDENCE_INDEX.md", pkg / "00_READ_FIRST/MASTER_EVIDENCE_INDEX.md")

    # Required top-level named documents duplicated or linked cleanly
    for root_file_src, rel_dst in [
        ("docs/v4/ENVIRONMENT_MANIFEST.json", "16_REPRODUCIBILITY/ENVIRONMENT_MANIFEST.json"),
        ("docs/v4/ENVIRONMENT_MANIFEST.json", "ENVIRONMENT_MANIFEST.json"),
        ("docs/v4/FINAL_CLAIM_TO_EVIDENCE.csv", "FINAL_CLAIM_TO_EVIDENCE.csv"),
        ("docs/v4/FINAL_METRIC_DICTIONARY.md", "FINAL_METRIC_DICTIONARY.md"),
        ("docs/v4/AI_CONTRIBUTION_AUDIT.md", "AI_CONTRIBUTION_AUDIT.md"),
        ("docs/v4/BENCHMARK_INDEPENDENCE_AUDIT.md", "BENCHMARK_INDEPENDENCE_AUDIT.md"),
        ("docs/v4/REMAINING_PUBLICATION_BLOCKERS.md", "REMAINING_PUBLICATION_BLOCKERS.md"),
        ("docs/v4/FINAL_RESEARCH_REPORT.md", "FINAL_RESEARCH_REPORT.md"),
        ("docs/v4/MASTER_EVIDENCE_INDEX.md", "MASTER_EVIDENCE_INDEX.md"),
        ("docs/v4/FINAL_EXPERIMENT_REGISTER.md", "00_READ_FIRST/FINAL_EXPERIMENT_REGISTER.md"),
        ("docs/v4/FINAL_EXPERIMENT_REGISTER.md", "FINAL_EXPERIMENT_REGISTER.md"),
        ("docs/v4/FIGURE_TABLE_INDEX.md", "00_READ_FIRST/FIGURE_TABLE_INDEX.md"),
        ("docs/v4/FIGURE_TABLE_INDEX.md", "FIGURE_TABLE_INDEX.md"),
    ]:
        if (root / root_file_src).exists():
            copy_tree(root / root_file_src, pkg / rel_dst)

    # 16 Reproducibility
    copy_tree(root / "experiments/configs", pkg / "16_REPRODUCIBILITY/configs")
    copy_tree(root / "scripts", pkg / "16_REPRODUCIBILITY/scripts")

    # Secret check
    sec_hits = scan_for_secrets(pkg)
    if sec_hits:
        raise RuntimeError(f"Secret scan failed: {sec_hits}")

    # Generate SHA256SUMS.txt across every file currently inside pkg
    manifest_lines: list[str] = []
    all_files = sorted(p for p in pkg.rglob("*") if p.is_file())
    for p in all_files:
        digest = sha256_file(p)
        manifest_lines.append(f"{digest}  {p.relative_to(pkg).as_posix()}")
    sums_path = pkg / "SHA256SUMS.txt"
    sums_path.write_text("\n".join(manifest_lines) + "\n", encoding="utf-8")

    # Package ZIP
    with zipfile.ZipFile(zip_path, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=6) as zf:
        for p in sorted(pkg.rglob("*")):
            if p.is_file():
                zf.write(p, arcname=p.relative_to(pkg))

    # Self-verify ZIP SHA-256 against SHA256SUMS.txt
    with zipfile.ZipFile(zip_path, "r") as zf:
        expected = {
            line.split("  ", 1)[1]: line.split("  ", 1)[0]
            for line in zf.read("SHA256SUMS.txt").decode("utf-8").splitlines()
            if line.strip()
        }
        for rel, exp_hash in expected.items():
            actual = hashlib.sha256(zf.read(rel)).hexdigest()
            if actual != exp_hash:
                raise RuntimeError(f"Checksum mismatch in ZIP for {rel}")
        total_zip_files = len(zf.namelist())

    print(
        json.dumps(
            {
                "zip_path": zip_path.as_posix(),
                "archive_size_bytes": zip_path.stat().st_size,
                "checksum_verified_files": len(expected),
                "total_files_in_zip": total_zip_files,
                "secret_scan_hits": len(sec_hits),
            },
            indent=2,
        )
    )


if __name__ == "__main__":
    main()
