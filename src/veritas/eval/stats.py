"""Scenario-clustered distribution inspection and nonparametric statistical analysis."""

from __future__ import annotations

import itertools
import json
import random
import statistics
from collections import defaultdict
from pathlib import Path

from scipy import stats

from veritas.eval.models import (
    AblationExperimentConfig,
    ConfigVariant,
    DistributionInspection,
    PairwiseStatisticalTest,
    ScenarioClusterSummary,
    StatisticalReport,
)


def _exact_paired_permutation_p(diffs: list[float]) -> float:
    """Two-sided paired randomization test over non-zero scenario differences."""
    nz = [d for d in diffs if abs(d) >= 1e-12]
    k = len(nz)
    if k == 0:
        return 1.0
    observed = abs(sum(nz))
    if k <= 16:
        extreme = 0
        total = 1 << k
        for signs in itertools.product((-1.0, 1.0), repeat=k):
            stat = abs(sum(s * d for s, d in zip(signs, nz)))
            if stat >= observed - 1e-12:
                extreme += 1
        return min(1.0, extreme / total)

    # Exact Monte-Carlo sign-flip randomization (20,000 draws) when non-zero k > 16
    rng = random.Random(20261211)
    draws = 20000
    extreme = 0
    for _ in range(draws):
        stat = abs(sum((1.0 if rng.random() < 0.5 else -1.0) * d for d in nz))
        if stat >= observed - 1e-12:
            extreme += 1
    return min(1.0, (extreme + 1) / (draws + 1))


def _cluster_bootstrap_diff_ci(
    diffs: list[float],
    *,
    resamples: int,
    seed: int,
) -> tuple[float, float]:
    n = len(diffs)
    if n == 0:
        return 0.0, 0.0
    rng = random.Random(seed)
    boots = [
        statistics.fmean(diffs[rng.randrange(n)] for _ in range(n))
        for _ in range(resamples)
    ]
    boots.sort()
    lo = boots[max(0, int(0.025 * (len(boots) - 1)))]
    hi = boots[min(len(boots) - 1, int(0.975 * (len(boots) - 1)))]
    return round(lo, 4), round(hi, 4)


def _holm_adjust(p_values: list[float]) -> list[float]:
    m = len(p_values)
    if m == 0:
        return []
    indexed = sorted(enumerate(p_values), key=lambda x: x[1])
    adjusted = [0.0] * m
    running_max = 0.0
    for rank, (orig_idx, p) in enumerate(indexed):
        val = min(1.0, (m - rank) * p)
        running_max = max(running_max, val)
        adjusted[orig_idx] = round(running_max, 6)
    return adjusted


def _inspect_distribution(
    metric_name: str,
    comparison: str,
    diffs: list[float],
    runs_per_scenario: int,
) -> DistributionInspection:
    n = len(diffs)
    non_zero = sum(1 for d in diffs if abs(d) > 1e-12)
    ties = n - non_zero
    unique_vals = len({round(d, 9) for d in diffs})

    skew_val: float | None = None
    shapiro_w: float | None = None
    shapiro_p: float | None = None
    norm_plausible = False

    if unique_vals >= 3 and n >= 3:
        skew_val = round(float(stats.skew(diffs)), 4)
        sh_res = stats.shapiro(diffs)
        shapiro_w = round(float(sh_res.statistic), 4)
        shapiro_p = round(float(sh_res.pvalue), 6)
        norm_plausible = bool(sh_res.pvalue >= 0.05)

    recs = [
        "Clustered scenario-level aggregation (never treat R repeated runs as independent)",
        "Exact paired sign-flip permutation test (valid for discrete/small N=10 with ties)",
        "Cluster-bootstrap 95% CI over scenarios",
    ]
    if non_zero > 0:
        recs.append("Wilcoxon signed-rank test (exact/rank nonparametric backup)")
    if metric_name == "benchmark_pass_rate":
        recs.append("Exact McNemar binomial test on discordant scenario indicators")

    return DistributionInspection(
        metric_name=metric_name,
        comparison=comparison,
        n_scenarios=n,
        repeated_runs_per_scenario=runs_per_scenario,
        non_zero_differences=non_zero,
        zero_ties=ties,
        min_diff=round(min(diffs), 4) if diffs else 0.0,
        max_diff=round(max(diffs), 4) if diffs else 0.0,
        mean_diff=round(statistics.fmean(diffs), 4) if diffs else 0.0,
        median_diff=round(statistics.median(diffs), 4) if diffs else 0.0,
        skewness=skew_val,
        shapiro_w=shapiro_w,
        shapiro_p=shapiro_p,
        normality_assumption_plausible=norm_plausible,
        recommended_tests=tuple(recs),
    )


def analyze_experiment_statistics(
    summaries: list[ScenarioClusterSummary],
    config: AblationExperimentConfig,
    root_dir: str | Path = ".",
) -> StatisticalReport:
    """Run distribution inspection and scenario-clustered paired tests across A-E."""
    by_cfg: dict[ConfigVariant, dict[str, ScenarioClusterSummary]] = defaultdict(dict)
    for row in summaries:
        by_cfg[row.config_id][row.scenario_id] = row

    scenario_ids = list(config.benchmark.scenario_ids)
    runs_per_scen = (
        summaries[0].num_runs if summaries else len(config.reproducibility.seeds)
    )

    comparisons: list[tuple[ConfigVariant, ConfigVariant]] = [
        (ConfigVariant.A, ConfigVariant.E),
        (ConfigVariant.B, ConfigVariant.E),
        (ConfigVariant.C, ConfigVariant.E),
        (ConfigVariant.D, ConfigVariant.E),
        (ConfigVariant.B, ConfigVariant.C),
        (ConfigVariant.C, ConfigVariant.D),
    ]

    metrics_to_test = [
        ("benchmark_pass_rate", lambda s: s.benchmark_pass_rate_mean),
        ("unsupported_claim_rate", lambda s: s.unsupported_claim_rate_mean),
        ("evidence_coverage", lambda s: s.evidence_coverage_mean),
        ("manual_interventions", lambda s: s.manual_intervention_mean),
    ]

    inspections: list[DistributionInspection] = []
    raw_tests: list[dict] = []

    for metric_name, extractor in metrics_to_test:
        family_pvals: list[float] = []
        family_records: list[dict] = []

        for idx, (cfg_a, cfg_b) in enumerate(comparisons):
            map_a = by_cfg.get(cfg_a, {})
            map_b = by_cfg.get(cfg_b, {})
            if not map_a or not map_b:
                continue

            vals_a = [extractor(map_a[sid]) for sid in scenario_ids]
            vals_b = [extractor(map_b[sid]) for sid in scenario_ids]
            diffs = [b - a for a, b in zip(vals_a, vals_b)]

            insp = _inspect_distribution(
                metric_name,
                f"{cfg_b.value} vs {cfg_a.value}",
                diffs,
                runs_per_scen,
            )
            inspections.append(insp)

            perm_p = _exact_paired_permutation_p(diffs)
            ci_lo, ci_hi = _cluster_bootstrap_diff_ci(
                diffs,
                resamples=config.reproducibility.bootstrap_resamples,
                seed=config.reproducibility.bootstrap_seed + 100 + idx,
            )

            non_zero = [d for d in diffs if abs(d) > 1e-12]
            wil_stat: float | None = None
            wil_p: float | None = None
            if non_zero:
                w_res = stats.wilcoxon(non_zero, alternative="two-sided", method="exact")
                wil_stat = round(float(w_res.statistic), 4)
                wil_p = round(float(w_res.pvalue), 6)

            mc_b: int | None = None
            mc_c: int | None = None
            mc_p: float | None = None
            if metric_name == "benchmark_pass_rate":
                bin_a = [v >= 0.5 for v in vals_a]
                bin_b = [v >= 0.5 for v in vals_b]
                mc_b = sum(1 for a, b in zip(bin_a, bin_b) if (not a and b))
                mc_c = sum(1 for a, b in zip(bin_a, bin_b) if (a and not b))
                if (mc_b + mc_c) > 0:
                    mc_p = round(
                        float(stats.binomtest(mc_b, n=mc_b + mc_c, p=0.5).pvalue),
                        6,
                    )
                else:
                    mc_p = 1.0

            family_pvals.append(perm_p)
            family_records.append(
                {
                    "metric_name": metric_name,
                    "config_a": cfg_a,
                    "config_b": cfg_b,
                    "n_scenarios": len(scenario_ids),
                    "mean_diff": round(statistics.fmean(diffs), 4),
                    "ci_lo": ci_lo,
                    "ci_hi": ci_hi,
                    "perm_p": round(perm_p, 6),
                    "wil_stat": wil_stat,
                    "wil_p": wil_p,
                    "mc_b": mc_b,
                    "mc_c": mc_c,
                    "mc_p": mc_p,
                }
            )

        holm_ps = _holm_adjust(family_pvals)
        for rec, h_p in zip(family_records, holm_ps):
            mean_d = rec["mean_diff"]
            if abs(mean_d) < 1e-9:
                interp = "No observed difference across the N scenarios."
            elif h_p < 0.05:
                interp = (
                    f"Statistically significant difference after Holm correction "
                    f"(mean delta={mean_d:+.4f}, Holm p={h_p:.4f}, N={rec['n_scenarios']} scenarios)."
                )
            else:
                interp = (
                    f"Directional difference (mean delta={mean_d:+.4f}) not crossing alpha=0.05 "
                    f"after Holm correction on N={rec['n_scenarios']} scenarios (Holm p={h_p:.4f})."
                )
            raw_tests.append(
                PairwiseStatisticalTest(
                    metric_name=rec["metric_name"],
                    config_a=rec["config_a"],
                    config_b=rec["config_b"],
                    n_scenarios=rec["n_scenarios"],
                    mean_difference_b_minus_a=mean_d,
                    cluster_bootstrap_ci_low=rec["ci_lo"],
                    cluster_bootstrap_ci_high=rec["ci_hi"],
                    exact_permutation_p_value=rec["perm_p"],
                    wilcoxon_statistic=rec["wil_stat"],
                    wilcoxon_p_value=rec["wil_p"],
                    holm_adjusted_permutation_p=h_p,
                    mcnemar_discordant_b=rec["mc_b"],
                    mcnemar_discordant_c=rec["mc_c"],
                    mcnemar_exact_p_value=rec["mc_p"],
                    interpretation=interp,
                )
            )

    report = StatisticalReport(
        experiment_id=config.experiment_id,
        distribution_inspections=tuple(inspections),
        pairwise_tests=tuple(raw_tests),
    )

    results_dir = Path(root_dir) / config.outputs.results_dir
    results_dir.mkdir(parents=True, exist_ok=True)
    (results_dir / "statistical_analysis.json").write_text(
        report.model_dump_json(indent=2),
        encoding="utf-8",
    )
    return report
