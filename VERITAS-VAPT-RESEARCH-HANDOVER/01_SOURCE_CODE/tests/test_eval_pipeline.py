"""Tests for the VERITAS-VAPT A-E reproducible experimental evaluation pipeline."""

from __future__ import annotations

import shutil
from pathlib import Path

from veritas.eval.metrics import PRIMARY_VULN_TRUTH, evaluate_raw_runs_from_disk
from veritas.eval.models import ConfigVariant, InferenceMode
from veritas.eval.plots import generate_ablation_plots
from veritas.eval.runner import load_ablation_config, run_ablation_experiment
from veritas.eval.stats import analyze_experiment_statistics


def _copy_bench_without_ground_truth(tmp_path: Path) -> tuple[Path, Path]:
    repo_root = Path(__file__).resolve().parents[1]
    manifests_dst = tmp_path / "manifests"
    shutil.copytree(repo_root / "benchmarks" / "veritas_bench" / "manifests", manifests_dst)
    gt_dst = tmp_path / "ground_truth"
    return manifests_dst, gt_dst


def test_ablation_runner_is_leakage_free_without_ground_truth_on_disk(tmp_path: Path) -> None:
    """run_ablation_experiment must execute A-E without any ground_truth folder present."""
    repo_root = Path(__file__).resolve().parents[1]
    base_cfg = load_ablation_config(repo_root / "experiments" / "configs" / "ablation_a_to_e.yaml")
    manifests_dst, _ = _copy_bench_without_ground_truth(tmp_path)

    test_cfg = base_cfg.model_copy(
        update={
            "benchmark": base_cfg.benchmark.model_copy(
                update={
                    "manifests_dir": str(manifests_dst),
                    "ground_truth_dir": str(tmp_path / "missing_ground_truth"),
                }
            ),
            "reproducibility": base_cfg.reproducibility.model_copy(
                update={"seeds": (101, 202), "bootstrap_resamples": 300}
            ),
            "outputs": base_cfg.outputs.model_copy(
                update={
                    "results_dir": str(tmp_path / "results"),
                    "figures_dir": str(tmp_path / "figures"),
                }
            ),
        }
    )

    raw_runs = run_ablation_experiment(test_cfg, root_dir=tmp_path)
    assert len(raw_runs) == 5 * 2 * 10
    assert (tmp_path / "results" / "raw_runs.jsonl").exists()
    assert {r.inference_mode for r in raw_runs if r.config_id == ConfigVariant.A} == {
        InferenceMode.NONE
    }


def test_full_ablation_pipeline_metrics_separation_and_scenario_level_stats(
    tmp_path: Path,
) -> None:
    """Verify A-E mechanistic progression, metric separation, N=10 clustering, and plots."""
    repo_root = Path(__file__).resolve().parents[1]
    base_cfg = load_ablation_config(repo_root / "experiments" / "configs" / "ablation_a_to_e.yaml")

    test_cfg = base_cfg.model_copy(
        update={
            "benchmark": base_cfg.benchmark.model_copy(
                update={
                    "manifests_dir": str(repo_root / "benchmarks" / "veritas_bench" / "manifests"),
                    "ground_truth_dir": str(
                        repo_root / "benchmarks" / "veritas_bench" / "ground_truth"
                    ),
                }
            ),
            "reproducibility": base_cfg.reproducibility.model_copy(
                update={"seeds": (101, 202, 303), "bootstrap_resamples": 400}
            ),
            "outputs": base_cfg.outputs.model_copy(
                update={
                    "results_dir": str(tmp_path / "results"),
                    "figures_dir": str(tmp_path / "figures"),
                }
            ),
        }
    )

    raw_runs = run_ablation_experiment(test_cfg, root_dir=tmp_path)
    run_metrics, summaries, aggregates = evaluate_raw_runs_from_disk(
        test_cfg, raw_runs, root_dir=tmp_path
    )
    stats_report = analyze_experiment_statistics(summaries, test_cfg, root_dir=tmp_path)
    figs = generate_ablation_plots(aggregates, test_cfg, root_dir=tmp_path)

    assert len(run_metrics) == 5 * 3 * 10
    assert len(summaries) == 50

    by_cfg = {a.config_id: a for a in aggregates}
    # Expected mechanistic improvements across A -> C -> D -> E
    assert by_cfg[ConfigVariant.A].benchmark_exact_match_rate.point_estimate == 0.1
    assert by_cfg[ConfigVariant.C].benchmark_exact_match_rate.point_estimate == 0.6
    assert by_cfg[ConfigVariant.D].benchmark_exact_match_rate.point_estimate == 0.9
    assert by_cfg[ConfigVariant.E].benchmark_exact_match_rate.point_estimate == 1.0

    assert by_cfg[ConfigVariant.C].stale_decision_rate.point_estimate == 1.0
    assert by_cfg[ConfigVariant.D].stale_decision_rate.point_estimate == 0.0
    assert by_cfg[ConfigVariant.E].stale_decision_rate.point_estimate == 0.0

    assert by_cfg[ConfigVariant.D].recovery_success_rate.point_estimate == 0.0
    assert by_cfg[ConfigVariant.E].recovery_success_rate.point_estimate == 1.0
    assert by_cfg[ConfigVariant.E].unsupported_claim_rate_over_predicted.point_estimate == 0.0

    # Strict separation: undetermined scenarios are never folded into SAFE detection TN
    vb02_e = [
        m for m in run_metrics if m.config_id == ConfigVariant.E and m.scenario_id == "VB-02"
    ][0]
    assert PRIMARY_VULN_TRUTH["VB-02"] == "UNDETERMINED"
    assert vb02_e.detection_metrics.vuln_tn == 0
    assert vb02_e.detection_metrics.vuln_fp == 0
    assert vb02_e.detection_metrics.undetermined_promoted_as_vulnerable == 0

    # Statistical integrity: N=10 scenarios (NEVER 30 repeated runs treated as independent)
    assert all(d.n_scenarios == 10 for d in stats_report.distribution_inspections)
    assert all(d.repeated_runs_per_scenario == 3 for d in stats_report.distribution_inspections)
    for t in stats_report.pairwise_tests:
        assert t.n_scenarios == 10
        assert t.holm_adjusted_permutation_p >= t.exact_permutation_p_value - 1e-9
        assert t.cluster_bootstrap_ci_low <= t.cluster_bootstrap_ci_high

    assert (tmp_path / "results" / "run_metrics.jsonl").exists()
    assert (tmp_path / "results" / "scenario_summaries.csv").exists()
    assert (tmp_path / "results" / "config_summary.json").exists()
    assert (tmp_path / "results" / "statistical_analysis.json").exists()
    assert len(figs) == 3
    assert all(p.exists() and p.stat().st_size > 0 for p in figs)
