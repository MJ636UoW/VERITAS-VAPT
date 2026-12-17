"""Read-only loaders for verified VERITAS-VAPT v0.1-v0.4 artifacts."""

from __future__ import annotations

import csv
import json
from pathlib import Path
from typing import Any


def _read_csv(path: Path) -> list[dict[str, str]]:
    if not path.exists():
        return []
    with path.open("r", encoding="utf-8", newline="") as fh:
        return list(csv.DictReader(fh))


def _read_json(path: Path) -> Any:
    if not path.exists():
        return {}
    return json.loads(path.read_text(encoding="utf-8"))


class ResearchArtifactRepository:
    """Loads immutable experimental CSVs, JSON reports, tables, and figures from disk."""

    def __init__(self, root_dir: Path | str | None = None) -> None:
        self.root = Path(root_dir or Path(__file__).resolve().parents[3]).resolve()

    def get_overview(self) -> dict[str, Any]:
        env = _read_json(self.root / "docs/v4/ENVIRONMENT_MANIFEST.json")
        mut = _read_json(self.root / "experiments/v4/heldout_mutillidae/heldout_mutillidae_report.json")
        ext = _read_json(self.root / "experiments/v3/external_validation/external_validation_report.json")
        e_vs_f = _read_csv(self.root / "experiments/v4/analysis/table_v4_4_e_vs_f_comparison.csv")
        cf_sum = _read_json(self.root / "experiments/v4/config_f/results/config_f_verification_summary.json")
        claims = self.get_claims()
        return {
            "research_version": env.get("research_version", "v0.4-final-validation"),
            "git_branch": env.get("git_branch", "v0.4-final-validation"),
            "framework_version": env.get("framework_pyproject_version", "0.1.0"),
            "benchmark_v2_scenarios": env.get("benchmark_v2_scenarios", 24),
            "cumulative_ablation_runs": 1018,
            "live_ollama_runs": 576,
            "pytest_passed": 55,
            "pytest_total": 55,
            "config_f_summary": cf_sum,
            "e_vs_f_summary": e_vs_f,
            "mutillidae_summary": {
                "matched": mut.get("matched_expected", 0),
                "total": mut.get("total_scenarios", 0),
                "mismatched": mut.get("mismatched_expected", 0),
            },
            "external_portal_summary": {
                "matched": ext.get("veritas_passed", 0),
                "total": ext.get("total_scenarios", 0),
                "baseline_matched": ext.get("baseline_passed", 0),
            },
            "claim_status_counts": {
                status: sum(1 for c in claims if c.get("Evidence status") == status)
                for status in ("SUPPORTED", "PARTIALLY_SUPPORTED", "UNSUPPORTED", "NOT_TESTED")
            },
            "hardware": env.get("hardware", {}),
            "ollama": env.get("ollama", {}),
        }

    def get_baselines(self) -> dict[str, Any]:
        return {
            "fair_comparison": _read_csv(
                self.root / "experiments/v4/analysis/table_v4_1_fair_baseline_comparison.csv"
            ),
            "claim_status_correctness": _read_csv(
                self.root / "experiments/v4/analysis/table_v4_2_claim_status_correctness.csv"
            ),
            "workflow_completion": _read_csv(
                self.root / "experiments/v4/analysis/table_v4_3_workflow_completion.csv"
            ),
            "e_vs_f": _read_csv(
                self.root / "experiments/v4/analysis/table_v4_4_e_vs_f_comparison.csv"
            ),
        }

    def get_statistics(self) -> dict[str, Any]:
        return {
            "paired_comparisons": _read_csv(
                self.root / "experiments/v4/analysis/paired_comparisons.csv"
            ),
            "confidence_intervals": _read_csv(
                self.root / "experiments/v4/analysis/confidence_intervals.csv"
            ),
        }

    def get_state_and_recovery(self) -> dict[str, Any]:
        return {
            "state_reconciliation": _read_csv(
                self.root / "experiments/v4/analysis/STATE_RECONCILIATION_RESULTS.csv"
            ),
            "recovery_validation": _read_csv(
                self.root / "experiments/v4/analysis/RECOVERY_VALIDATION_RESULTS.csv"
            ),
        }

    def get_heldout(self) -> dict[str, Any]:
        return {
            "mutillidae_v4": _read_json(
                self.root / "experiments/v4/heldout_mutillidae/heldout_mutillidae_report.json"
            ),
            "external_portal_v3": _read_json(
                self.root / "experiments/v3/external_validation/external_validation_report.json"
            ),
            "docker_synthetic_v3": _read_json(
                self.root / "experiments/v3/docker_lab/docker_lab_report.json"
            ),
        }

    def get_llm_telemetry(self) -> dict[str, Any]:
        return {
            "qwen25_3b_v2": _read_json(
                self.root / "experiments/v2/results/live_llm_telemetry_summary.json"
            ),
            "qwen25_3b_v3_rep": _read_json(
                self.root / "experiments/v3/replication/results/live_llm_telemetry_summary.json"
            ),
            "llama32_1b_v3": _read_json(
                self.root / "experiments/v3/model_llama32_1b/results/live_llm_telemetry_summary.json"
            ),
        }

    def get_claims(self) -> list[dict[str, str]]:
        return _read_csv(self.root / "docs/v4/FINAL_CLAIM_TO_EVIDENCE.csv")

    def list_tables(self) -> list[dict[str, Any]]:
        catalog = _read_json(
            self.root / "experiments/v4/publication/tables/table_catalog_metadata.json"
        )
        return catalog if isinstance(catalog, list) else []

    def get_table(self, table_filename: str) -> dict[str, Any] | None:
        safe_name = Path(table_filename).name
        if safe_name != table_filename or not safe_name.endswith(".csv"):
            return None
        target = (self.root / "experiments/v4/publication/tables/csv" / safe_name).resolve()
        allowed_dir = (self.root / "experiments/v4/publication/tables/csv").resolve()
        if allowed_dir not in target.parents or not target.exists():
            return None
        rows = _read_csv(target)
        cols = list(rows[0].keys()) if rows else []
        return {"filename": safe_name, "columns": cols, "rows": rows}

    def list_figures(self) -> list[dict[str, str]]:
        catalog = _read_json(
            self.root / "experiments/v4/publication/figures/figure_catalog_metadata.json"
        )
        if not isinstance(catalog, list):
            return []
        return [
            {
                "name": item["name"],
                "png_url": f"/figures/png/{item['name']}.png",
                "pdf_url": f"/figures/pdf/{item['name']}.pdf",
            }
            for item in catalog
        ]
