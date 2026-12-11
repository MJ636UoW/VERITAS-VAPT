"""Single-command reproducible entry point for the VERITAS-VAPT A-E ablation pipeline."""

from __future__ import annotations

import argparse
from pathlib import Path

from veritas.eval.metrics import evaluate_raw_runs_from_disk
from veritas.eval.plots import generate_ablation_plots
from veritas.eval.runner import load_ablation_config, run_ablation_experiment
from veritas.eval.stats import analyze_experiment_statistics


def main() -> None:
    parser = argparse.ArgumentParser(description="Run VERITAS-VAPT A-E ablation pipeline.")
    parser.add_argument(
        "--config",
        default="experiments/configs/ablation_a_to_e.yaml",
        help="Path to ablation YAML config.",
    )
    parser.add_argument(
        "--root",
        default=".",
        help="Repository root directory.",
    )
    args = parser.parse_args()

    root = Path(args.root).resolve()
    cfg = load_ablation_config(root / args.config)

    raw_runs = run_ablation_experiment(cfg, root_dir=root)
    run_metrics, summaries, aggregates = evaluate_raw_runs_from_disk(
        cfg, raw_runs, root_dir=root
    )
    stat_report = analyze_experiment_statistics(summaries, cfg, root_dir=root)
    figs = generate_ablation_plots(aggregates, cfg, root_dir=root)

    print(f"Experiment ID: {cfg.experiment_id}")
    print(f"Total raw runs executed: {len(raw_runs)} (run_metrics={len(run_metrics)})")
    print(f"Scenarios: {len(cfg.benchmark.scenario_ids)}, Seeds: {cfg.reproducibility.seeds}")
    print("\n--- Configuration Summary (Configs A-E) ---")
    for agg in aggregates:
        em = agg.benchmark_exact_match_rate.point_estimate
        unsup = agg.unsupported_claim_rate_over_predicted.point_estimate
        cov = agg.evidence_coverage.point_estimate
        stale = agg.stale_decision_rate.point_estimate
        rec = agg.recovery_success_rate.point_estimate
        dp = agg.vuln_detection_precision.point_estimate
        dr = agg.vuln_detection_recall.point_estimate
        print(
            f"Config {agg.config_id.value} | modes={agg.inference_modes_observed} | "
            f"exact_match={em} | unsup_claim={unsup} | cov={cov} | stale_err={stale} | "
            f"recovery={rec} | vuln_prec={dp} | vuln_rec={dr} | "
            f"lat_ms={agg.inference_latency_ms_mean:.2f} | total_ms={agg.total_runtime_ms_mean:.2f} | "
            f"manual={agg.manual_intervention_total_per_sweep_mean:.2f}"
        )
    print("\n--- Selected Paired Tests (Unit of Independence = N=10 Scenarios) ---")
    for t in stat_report.pairwise_tests:
        if t.metric_name in {"benchmark_pass_rate", "unsupported_claim_rate"} and t.config_b.value == "E":
            print(
                f"{t.metric_name} [{t.config_b.value} vs {t.config_a.value}]: "
                f"mean_diff={t.mean_difference_b_minus_a:+.4f}, "
                f"CI95=[{t.cluster_bootstrap_ci_low:+.4f}, {t.cluster_bootstrap_ci_high:+.4f}], "
                f"perm_p={t.exact_permutation_p_value:.6f}, holm_p={t.holm_adjusted_permutation_p:.6f}, "
                f"wilcoxon_p={t.wilcoxon_p_value}, mcnemar_p={t.mcnemar_exact_p_value}"
            )
    print(f"\nGenerated {len(figs)} plots: {[p.name for p in figs]}")


if __name__ == "__main__":
    main()
