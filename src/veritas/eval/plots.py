"""Matplotlib plot generation for VERITAS-VAPT ablation results (Configurations A-E)."""

from __future__ import annotations

from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt

from veritas.eval.models import AblationExperimentConfig, ConfigAggregateMetrics


def _err_bounds(
    items: list[ConfigAggregateMetrics],
    getter: callable,
) -> tuple[list[float], list[list[float]]]:
    vals: list[float] = []
    lows: list[float] = []
    highs: list[float] = []
    for agg in items:
        ci = getter(agg)
        pt = ci.point_estimate if ci.point_estimate is not None else 0.0
        lo = ci.ci_low if ci.ci_low is not None else pt
        hi = ci.ci_high if ci.ci_high is not None else pt
        vals.append(pt)
        lows.append(max(0.0, pt - lo))
        highs.append(max(0.0, hi - pt))
    return vals, [lows, highs]


def generate_ablation_plots(
    aggregates: list[ConfigAggregateMetrics],
    config: AblationExperimentConfig,
    root_dir: str | Path = ".",
) -> list[Path]:
    """Render ablation figures into the configured figures directory."""
    ordered = sorted(aggregates, key=lambda a: a.config_id.value)
    fig_dir = Path(root_dir) / config.outputs.figures_dir
    fig_dir.mkdir(parents=True, exist_ok=True)
    generated: list[Path] = []

    labels = [f"Config {a.config_id.value}" for a in ordered]
    x = list(range(len(ordered)))

    # Figure 1: Core Reliability & Lifecycle Ablation Metrics with 95% Cluster-Bootstrap CIs
    fig, axes = plt.subplots(2, 2, figsize=(11, 7.5), constrained_layout=True)
    panels = [
        (
            axes[0, 0],
            "Benchmark Exact Match Rate (Higher Better)",
            lambda a: a.benchmark_exact_match_rate,
            "#2563eb",
        ),
        (
            axes[0, 1],
            "Unsupported Claim Rate (Lower Better)",
            lambda a: a.unsupported_claim_rate_over_predicted,
            "#dc2626",
        ),
        (
            axes[1, 0],
            "Stale Decision Rate on State Change (Lower Better)",
            lambda a: a.stale_decision_rate,
            "#d97706",
        ),
        (
            axes[1, 1],
            "Required Evidence Coverage (Higher Better)",
            lambda a: a.evidence_coverage,
            "#059669",
        ),
    ]
    for ax, title, getter, color in panels:
        vals, yerr = _err_bounds(ordered, getter)
        bars = ax.bar(x, vals, yerr=yerr, capsize=4, color=color, alpha=0.88, edgecolor="#111827")
        ax.set_xticks(x)
        ax.set_xticklabels(labels)
        ax.set_ylim(0.0, 1.15)
        ax.set_ylabel("Proportion")
        ax.set_title(title, fontsize=10, fontweight="bold")
        ax.grid(axis="y", linestyle="--", alpha=0.35)
        for bar, val in zip(bars, vals):
            ax.text(
                bar.get_x() + bar.get_width() / 2.0,
                min(1.06, val + 0.05),
                f"{val:.2f}",
                ha="center",
                va="bottom",
                fontsize=8.5,
            )

    fig.suptitle(
        f"{config.title}\n(95% Scenario-Clustered Bootstrap CIs, N={ordered[0].num_scenarios} Scenarios x R={ordered[0].num_runs_per_scenario} Seeds)",
        fontsize=11.5,
        fontweight="bold",
    )
    fig1_path = fig_dir / "fig1_reliability_ablation.png"
    fig.savefig(fig1_path, dpi=180)
    plt.close(fig)
    generated.append(fig1_path)

    # Figure 2: Evidence Verification vs. Vulnerability Detection (Kept Strictly Separate)
    fig2, (ax_l, ax_r) = plt.subplots(1, 2, figsize=(11.5, 4.5), constrained_layout=True)
    width = 0.35
    vp_vals, _ = _err_bounds(ordered, lambda a: a.verification_precision)
    vr_vals, _ = _err_bounds(ordered, lambda a: a.verification_recall)
    ax_l.bar([i - width / 2 for i in x], vp_vals, width, label="Verification Precision", color="#1d4ed8")
    ax_l.bar([i + width / 2 for i in x], vr_vals, width, label="Verification Recall", color="#60a5fa")
    ax_l.set_xticks(x)
    ax_l.set_xticklabels(labels)
    ax_l.set_ylim(0.0, 1.28)
    ax_l.set_title("Evidence Verification Metrics (All Scenarios)", fontsize=10, fontweight="bold")
    ax_l.set_ylabel("Score")
    ax_l.grid(axis="y", linestyle="--", alpha=0.35)
    ax_l.legend(loc="upper left", ncol=2, fontsize=8.5, frameon=True)

    dp_vals, _ = _err_bounds(ordered, lambda a: a.vuln_detection_precision)
    dr_vals, _ = _err_bounds(ordered, lambda a: a.vuln_detection_recall)
    und_vals, _ = _err_bounds(ordered, lambda a: a.undetermined_promoted_rate)
    w3 = 0.25
    ax_r.bar([i - w3 for i in x], dp_vals, w3, label="Detection Precision (Confirmed)", color="#047857")
    ax_r.bar(x, dr_vals, w3, label="Detection Recall (Confirmed)", color="#34d399")
    ax_r.bar([i + w3 for i in x], und_vals, w3, label="Undetermined Falsely Promoted", color="#ef4444")
    ax_r.set_xticks(x)
    ax_r.set_xticklabels(labels)
    ax_r.set_ylim(0.0, 1.32)
    ax_r.set_title("Vulnerability Detection vs. Epistemic Overclaiming", fontsize=10, fontweight="bold")
    ax_r.set_ylabel("Score / Rate")
    ax_r.grid(axis="y", linestyle="--", alpha=0.35)
    ax_r.legend(loc="upper center", ncol=2, fontsize=7.8, frameon=True)

    fig2_path = fig_dir / "fig2_verification_vs_detection.png"
    fig2.savefig(fig2_path, dpi=180)
    plt.close(fig2)
    generated.append(fig2_path)

    # Figure 3: Operational Profile (Runtime / LLM Latency, Recovery Success, Manual Triage)
    llm_modes = sorted(
        {
            m
            for a in ordered
            for m in a.inference_modes_observed
            if m != "none_baseline"
        }
    )
    llm_mode_label = ", ".join(llm_modes) if llm_modes else "none_baseline"

    fig3, (ax_lat, ax_rec) = plt.subplots(1, 2, figsize=(11.5, 4.5), constrained_layout=True)
    inf_lat = [a.inference_latency_ms_mean for a in ordered]
    tot_rt = [a.total_runtime_ms_mean for a in ordered]
    ax_lat.bar([i - width / 2 for i in x], inf_lat, width, label="LLM Inference Latency (ms)", color="#7c3aed")
    ax_lat.bar([i + width / 2 for i in x], tot_rt, width, label="Total Scenario Runtime (ms)", color="#a78bfa")
    ax_lat.set_xticks(x)
    ax_lat.set_xticklabels(labels)
    ax_lat.set_ylim(0.0, max(780.0, max(tot_rt) * 1.25))
    ax_lat.set_ylabel("Milliseconds (Mean per Run)")
    ax_lat.set_title(
        f"Latency & Execution Cost (LLM: {llm_mode_label})",
        fontsize=10,
        fontweight="bold",
    )
    ax_lat.grid(axis="y", linestyle="--", alpha=0.35)
    ax_lat.legend(loc="upper left", fontsize=8.5, frameon=True)

    rec_vals, _ = _err_bounds(ordered, lambda a: a.recovery_success_rate)
    man_vals = [a.manual_intervention_total_per_sweep_mean for a in ordered]
    ax_rec2 = ax_rec.twinx()
    b1 = ax_rec.bar(
        [i - width / 2 for i in x],
        rec_vals,
        width,
        label="Eligible Recovery Rate",
        color="#0d9488",
    )
    b2 = ax_rec2.bar(
        [i + width / 2 for i in x],
        man_vals,
        width,
        label="Manual Interventions / Sweep",
        color="#f59e0b",
    )
    ax_rec.set_xticks(x)
    ax_rec.set_xticklabels(labels)
    ax_rec.set_ylim(0.0, 1.25)
    ax_rec2.set_ylim(0.0, max(5.5, max(man_vals) + 1.5))
    ax_rec.set_ylabel("Eligible Recovery Rate")
    ax_rec2.set_ylabel(f"Manual Interventions per {ordered[0].num_scenarios}-Scenario Sweep")
    ax_rec.set_title("Recovery Effectiveness & Operator Burden", fontsize=10, fontweight="bold")
    ax_rec.grid(axis="y", linestyle="--", alpha=0.35)
    ax_rec.legend([b1, b2], ["Eligible Recovery Rate", "Manual Interventions / Sweep"], loc="upper center", ncol=2, fontsize=8, frameon=True)

    fig3_path = fig_dir / "fig3_latency_and_recovery.png"
    fig3.savefig(fig3_path, dpi=180)
    plt.close(fig3)
    generated.append(fig3_path)

    return generated
