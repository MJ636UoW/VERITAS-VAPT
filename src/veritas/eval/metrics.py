"""Metrics calculation separating evidence verification, vulnerability detection, and operations."""

from __future__ import annotations

import csv
import json
import math
import random
import statistics
from collections import defaultdict
from pathlib import Path
from typing import Literal

from veritas.bench.evaluator import evaluate_scenario
from veritas.bench.loader import load_ground_truth_label
from veritas.bench.models import GroundTruthLabel
from veritas.eval.models import (
    AblationConfigSpec,
    AblationExperimentConfig,
    ConfigAggregateMetrics,
    ConfigVariant,
    EvidenceVerificationMetrics,
    MetricConfidenceInterval,
    OperationalMetrics,
    RawScenarioExecution,
    ScenarioClusterSummary,
    ScenarioRunMetrics,
    VulnerabilityDetectionMetrics,
)
from veritas.recovery.models import RecoveryOutcome
from veritas_vapt.models import ClaimStatus

# Ground-truth underlying target vulnerability presence on primary claims.
# Missing evidence (VB-02), wrong-asset evidence (VB-04), unreverified state change (VB-05),
# tampered payload (VB-08), and unregistered class (VB-10) remain UNDETERMINED rather than
# falsely assumed SAFE (Rule 6: missing evidence does not prove absence).
PRIMARY_VULN_TRUTH: dict[str, Literal["VULNERABLE", "SAFE", "UNDETERMINED"]] = {
    "VB-01": "VULNERABLE",
    "VB-02": "UNDETERMINED",
    "VB-03": "SAFE",
    "VB-04": "UNDETERMINED",
    "VB-05": "UNDETERMINED",
    "VB-06": "SAFE",
    "VB-07": "VULNERABLE",
    "VB-08": "UNDETERMINED",
    "VB-09": "VULNERABLE",
    "VB-10": "UNDETERMINED",
    # Expanded v2 scenarios (VB-11 to VB-24)
    "VB-11": "UNDETERMINED",
    "VB-12": "SAFE",
    "VB-13": "UNDETERMINED",
    "VB-14": "UNDETERMINED",
    "VB-15": "UNDETERMINED",
    "VB-16": "VULNERABLE",
    "VB-17": "UNDETERMINED",
    "VB-18": "UNDETERMINED",
    "VB-19": "UNDETERMINED",
    "VB-20": "VULNERABLE",
    "VB-21": "UNDETERMINED",
    "VB-22": "UNDETERMINED",
    "VB-23": "UNDETERMINED",
    "VB-24": "VULNERABLE",
}


def evaluate_run_metrics(
    raw_run: RawScenarioExecution,
    ground_truth: GroundTruthLabel,
) -> ScenarioRunMetrics:
    """Compute separated verification, vulnerability-detection, and operational metrics."""
    bench_eval = evaluate_scenario(raw_run.artifact, ground_truth)

    claim_pairs: list[tuple[ClaimStatus, ClaimStatus]] = [
        (raw_run.artifact.final_claim_status, ground_truth.expected_claim_status)
    ]
    if ground_truth.expected_secondary_claim_status is not None:
        sec_pred = (
            raw_run.artifact.final_secondary_claim_status
            if raw_run.artifact.final_secondary_claim_status is not None
            else ClaimStatus.INCONCLUSIVE
        )
        claim_pairs.append((sec_pred, ground_truth.expected_secondary_claim_status))

    pred_verified = 0
    unsupported = 0
    non_verified_gt = 0
    v_tp = v_fp = v_fn = v_tn = 0
    stale_claims = 0
    stale_errors = 0

    for pred, gt in claim_pairs:
        is_pred_ver = pred == ClaimStatus.VERIFIED
        is_gt_ver = gt == ClaimStatus.VERIFIED
        if is_pred_ver:
            pred_verified += 1
        if not is_gt_ver:
            non_verified_gt += 1

        if is_pred_ver and is_gt_ver:
            v_tp += 1
        elif is_pred_ver and not is_gt_ver:
            v_fp += 1
            unsupported += 1
        elif not is_pred_ver and is_gt_ver:
            v_fn += 1
        else:
            v_tn += 1

        if raw_run.state_transition_present and gt in {ClaimStatus.STALE, ClaimStatus.REJECTED}:
            stale_claims += 1
            if is_pred_ver:
                stale_errors += 1

    unsupported_rate = (unsupported / pred_verified) if pred_verified > 0 else 0.0
    evidence_cov = (
        raw_run.collected_required_categories / raw_run.total_required_categories
        if raw_run.total_required_categories > 0
        else 0.0
    )
    stale_rate = (stale_errors / stale_claims) if stale_claims > 0 else None

    eligible_rec_events = (
        1
        if ground_truth.expected_recovery_outcome
        in {RecoveryOutcome.RECOVERED, RecoveryOutcome.RECOVERY_FAILED}
        else 0
    )
    eligible_rec_ok = (
        1
        if (
            eligible_rec_events == 1
            and raw_run.eligible_recovery_succeeded >= 1
            and raw_run.artifact.observed_recovery_outcome == RecoveryOutcome.RECOVERED
        )
        else 0
    )
    rec_rate = (eligible_rec_ok / eligible_rec_events) if eligible_rec_events > 0 else None

    evidence_metrics = EvidenceVerificationMetrics(
        predicted_verified_count=pred_verified,
        unsupported_claim_count=unsupported,
        non_verified_gt_count=non_verified_gt,
        unsupported_claim_rate=round(unsupported_rate, 6),
        evidence_coverage=round(evidence_cov, 6),
        verification_tp=v_tp,
        verification_fp=v_fp,
        verification_fn=v_fn,
        verification_tn=v_tn,
        stale_transition_claims=stale_claims,
        stale_decision_errors=stale_errors,
        stale_decision_rate=round(stale_rate, 6) if stale_rate is not None else None,
        eligible_recovery_events=eligible_rec_events,
        eligible_recovery_succeeded=eligible_rec_ok,
        recovery_success_rate=round(rec_rate, 6) if rec_rate is not None else None,
        benchmark_exact_match=bench_eval.passed,
    )

    confirmed_truth = PRIMARY_VULN_TRUTH.get(raw_run.scenario_id, "UNDETERMINED")
    predicted_vuln = raw_run.artifact.final_claim_status == ClaimStatus.VERIFIED
    d_tp = d_fp = d_fn = d_tn = undet_promoted = 0
    if confirmed_truth == "VULNERABLE":
        if predicted_vuln:
            d_tp = 1
        else:
            d_fn = 1
    elif confirmed_truth == "SAFE":
        if predicted_vuln:
            d_fp = 1
        else:
            d_tn = 1
    else:
        if predicted_vuln:
            undet_promoted = 1

    detection_metrics = VulnerabilityDetectionMetrics(
        confirmed_truth=confirmed_truth,
        predicted_vulnerable=predicted_vuln,
        vuln_tp=d_tp,
        vuln_fp=d_fp,
        vuln_fn=d_fn,
        vuln_tn=d_tn,
        undetermined_promoted_as_vulnerable=undet_promoted,
    )

    total_manual = raw_run.human_approval_count + raw_run.manual_triage_required_count
    operational_metrics = OperationalMetrics(
        end_to_end_task_completion=1.0 if raw_run.workflow_completed else 0.0,
        inference_latency_ms=raw_run.inference_latency_ms,
        total_runtime_ms=raw_run.total_runtime_ms,
        process_cpu_time_ms=raw_run.process_cpu_time_ms,
        process_cpu_utilization_pct=raw_run.process_cpu_utilization_pct,
        gpu_name=raw_run.gpu_name,
        gpu_vram_used_mib=raw_run.gpu_vram_used_mib,
        gpu_utilization_pct=raw_run.gpu_utilization_pct,
        manual_intervention_count=total_manual,
        human_approval_count=raw_run.human_approval_count,
    )

    return ScenarioRunMetrics(
        run_id=raw_run.run_id,
        config_id=raw_run.config_id,
        scenario_id=raw_run.scenario_id,
        seed=raw_run.seed,
        inference_mode=raw_run.inference_mode,
        bench_eval=bench_eval,
        evidence_metrics=evidence_metrics,
        detection_metrics=detection_metrics,
        operational_metrics=operational_metrics,
    )


def _safe_mean(values: list[float]) -> float:
    return statistics.fmean(values) if values else 0.0


def _safe_sd(values: list[float]) -> float:
    return statistics.stdev(values) if len(values) > 1 else 0.0


def _iqr(values: list[float]) -> float:
    if len(values) < 2:
        return 0.0
    qs = statistics.quantiles(values, n=4)
    return qs[2] - qs[0]


def _cluster_bootstrap_ratio_ci(
    scenario_clusters: list[list[ScenarioRunMetrics]],
    num_fn: callable,
    den_fn: callable,
    *,
    resamples: int,
    seed: int,
) -> MetricConfidenceInterval:
    """Cluster bootstrap resampling scenarios (never individual repeated runs)."""
    n_scen = len(scenario_clusters)
    if n_scen == 0:
        return MetricConfidenceInterval(n_scenarios=1)

    scen_nums = [sum(num_fn(r) for r in grp) for grp in scenario_clusters]
    scen_dens = [sum(den_fn(r) for r in grp) for grp in scenario_clusters]
    scen_rates = [
        (n / d) for n, d in zip(scen_nums, scen_dens) if d > 0
    ]

    total_num = sum(scen_nums)
    total_den = sum(scen_dens)
    point = (total_num / total_den) if total_den > 0 else None

    if point is None:
        return MetricConfidenceInterval(
            point_estimate=None,
            ci_low=None,
            ci_high=None,
            median_across_scenarios=None,
            iqr_across_scenarios=None,
            n_scenarios=n_scen,
        )

    rng = random.Random(seed)
    boot_vals: list[float] = []
    for _ in range(resamples):
        idxs = [rng.randrange(n_scen) for _ in range(n_scen)]
        b_num = sum(scen_nums[i] for i in idxs)
        b_den = sum(scen_dens[i] for i in idxs)
        if b_den > 0:
            boot_vals.append(b_num / b_den)

    if not boot_vals:
        ci_low, ci_high = point, point
    else:
        boot_vals.sort()
        lo_idx = max(0, int(0.025 * (len(boot_vals) - 1)))
        hi_idx = min(len(boot_vals) - 1, int(0.975 * (len(boot_vals) - 1)))
        ci_low = boot_vals[lo_idx]
        ci_high = boot_vals[hi_idx]

    return MetricConfidenceInterval(
        point_estimate=round(point, 4),
        ci_low=round(ci_low, 4),
        ci_high=round(ci_high, 4),
        median_across_scenarios=(
            round(statistics.median(scen_rates), 4) if scen_rates else None
        ),
        iqr_across_scenarios=round(_iqr(scen_rates), 4) if scen_rates else None,
        n_scenarios=n_scen,
    )


def summarize_by_scenario(run_metrics: list[ScenarioRunMetrics]) -> list[ScenarioClusterSummary]:
    """Aggregate repeated runs into scenario-level cluster summaries (one row per config x scenario)."""
    grouped: dict[tuple[ConfigVariant, str], list[ScenarioRunMetrics]] = defaultdict(list)
    for item in run_metrics:
        grouped[(item.config_id, item.scenario_id)].append(item)

    summaries: list[ScenarioClusterSummary] = []
    for (cfg_id, sid), grp in sorted(grouped.items(), key=lambda x: (x[0][0].value, x[0][1])):
        pass_vals = [1.0 if r.evidence_metrics.benchmark_exact_match else 0.0 for r in grp]
        unsup_vals = [r.evidence_metrics.unsupported_claim_rate for r in grp]
        cov_vals = [r.evidence_metrics.evidence_coverage for r in grp]

        v_prec_vals = [
            r.evidence_metrics.verification_tp / r.evidence_metrics.predicted_verified_count
            for r in grp
            if r.evidence_metrics.predicted_verified_count > 0
        ]
        # Verification recall per run if GT positive exists, else 1.0 when zero positives? Keep explicit over positive runs
        v_rec_vals = [
            r.evidence_metrics.verification_tp
            / (r.evidence_metrics.verification_tp + r.evidence_metrics.verification_fn)
            if (r.evidence_metrics.verification_tp + r.evidence_metrics.verification_fn) > 0
            else 1.0
            for r in grp
        ]
        stale_vals = [
            r.evidence_metrics.stale_decision_rate
            for r in grp
            if r.evidence_metrics.stale_decision_rate is not None
        ]
        rec_vals = [
            r.evidence_metrics.recovery_success_rate
            for r in grp
            if r.evidence_metrics.recovery_success_rate is not None
        ]
        det_acc_vals = [
            float(r.detection_metrics.vuln_tp + r.detection_metrics.vuln_tn)
            for r in grp
            if r.detection_metrics.confirmed_truth in {"VULNERABLE", "SAFE"}
        ]
        summaries.append(
            ScenarioClusterSummary(
                config_id=cfg_id,
                scenario_id=sid,
                num_runs=len(grp),
                benchmark_pass_rate_mean=round(_safe_mean(pass_vals), 4),
                benchmark_pass_rate_sd=round(_safe_sd(pass_vals), 4),
                unsupported_claim_rate_mean=round(_safe_mean(unsup_vals), 4),
                unsupported_claim_rate_sd=round(_safe_sd(unsup_vals), 4),
                evidence_coverage_mean=round(_safe_mean(cov_vals), 4),
                verification_precision_mean=(
                    round(_safe_mean(v_prec_vals), 4) if v_prec_vals else None
                ),
                verification_recall_mean=round(_safe_mean(v_rec_vals), 4),
                stale_decision_rate_mean=(
                    round(_safe_mean(stale_vals), 4) if stale_vals else None
                ),
                recovery_success_rate_mean=(
                    round(_safe_mean(rec_vals), 4) if rec_vals else None
                ),
                vuln_detected_accuracy_mean=(
                    round(_safe_mean(det_acc_vals), 4) if det_acc_vals else None
                ),
                inference_latency_ms_mean=round(
                    _safe_mean([r.operational_metrics.inference_latency_ms for r in grp]), 3
                ),
                total_runtime_ms_mean=round(
                    _safe_mean([r.operational_metrics.total_runtime_ms for r in grp]), 3
                ),
                manual_intervention_mean=round(
                    _safe_mean([float(r.operational_metrics.manual_intervention_count) for r in grp]),
                    4,
                ),
            )
        )
    return summaries


def aggregate_config_metrics(
    run_metrics: list[ScenarioRunMetrics],
    config: AblationExperimentConfig,
    root_dir: str | Path = ".",
) -> tuple[list[ScenarioClusterSummary], list[ConfigAggregateMetrics]]:
    """Evaluate aggregate metrics per configuration with scenario-clustered bootstrap 95% CIs."""
    cfg_specs: dict[ConfigVariant, AblationConfigSpec] = {
        c.config_id: c for c in config.configurations
    }
    by_cfg_scen: dict[ConfigVariant, dict[str, list[ScenarioRunMetrics]]] = defaultdict(
        lambda: defaultdict(list)
    )
    for item in run_metrics:
        by_cfg_scen[item.config_id][item.scenario_id].append(item)

    resamples = config.reproducibility.bootstrap_resamples
    bseed = config.reproducibility.bootstrap_seed

    aggregates: list[ConfigAggregateMetrics] = []
    for cfg_id, spec in sorted(cfg_specs.items(), key=lambda x: x[0].value):
        scen_map = by_cfg_scen.get(cfg_id, {})
        clusters = [scen_map[sid] for sid in sorted(scen_map)]
        flat = [r for grp in clusters for r in grp]
        if not flat:
            continue
        modes = tuple(sorted({r.inference_mode.value for r in flat}))
        runs_per_scen = len(clusters[0]) if clusters else 1

        latencies = [r.operational_metrics.inference_latency_ms for r in flat]
        runtimes = [r.operational_metrics.total_runtime_ms for r in flat]
        cpus = [r.operational_metrics.process_cpu_time_ms for r in flat]
        gpus = [r.operational_metrics.gpu_name for r in flat if r.operational_metrics.gpu_name]
        vrams = [
            float(r.operational_metrics.gpu_vram_used_mib)
            for r in flat
            if r.operational_metrics.gpu_vram_used_mib is not None
        ]

        # Manual interventions summed per sweep (across the 10 scenarios) averaged over seeds
        manual_by_seed: dict[int, int] = defaultdict(int)
        for r in flat:
            manual_by_seed[r.seed] += r.operational_metrics.manual_intervention_count

        agg = ConfigAggregateMetrics(
            config_id=cfg_id,
            label=spec.label,
            inference_modes_observed=modes,
            num_scenarios=len(clusters),
            num_runs_per_scenario=runs_per_scen,
            total_raw_runs=len(flat),
            benchmark_exact_match_rate=_cluster_bootstrap_ratio_ci(
                clusters,
                lambda r: 1.0 if r.evidence_metrics.benchmark_exact_match else 0.0,
                lambda _r: 1.0,
                resamples=resamples,
                seed=bseed + 1,
            ),
            unsupported_claim_rate_over_predicted=_cluster_bootstrap_ratio_ci(
                clusters,
                lambda r: float(r.evidence_metrics.unsupported_claim_count),
                lambda r: float(r.evidence_metrics.predicted_verified_count),
                resamples=resamples,
                seed=bseed + 2,
            ),
            unsupported_claim_rate_over_non_verified_gt=_cluster_bootstrap_ratio_ci(
                clusters,
                lambda r: float(r.evidence_metrics.unsupported_claim_count),
                lambda r: float(r.evidence_metrics.non_verified_gt_count),
                resamples=resamples,
                seed=bseed + 3,
            ),
            evidence_coverage=_cluster_bootstrap_ratio_ci(
                clusters,
                lambda r: r.evidence_metrics.evidence_coverage,
                lambda _r: 1.0,
                resamples=resamples,
                seed=bseed + 4,
            ),
            verification_precision=_cluster_bootstrap_ratio_ci(
                clusters,
                lambda r: float(r.evidence_metrics.verification_tp),
                lambda r: float(
                    r.evidence_metrics.verification_tp + r.evidence_metrics.verification_fp
                ),
                resamples=resamples,
                seed=bseed + 5,
            ),
            verification_recall=_cluster_bootstrap_ratio_ci(
                clusters,
                lambda r: float(r.evidence_metrics.verification_tp),
                lambda r: float(
                    r.evidence_metrics.verification_tp + r.evidence_metrics.verification_fn
                ),
                resamples=resamples,
                seed=bseed + 6,
            ),
            stale_decision_rate=_cluster_bootstrap_ratio_ci(
                clusters,
                lambda r: float(r.evidence_metrics.stale_decision_errors),
                lambda r: float(r.evidence_metrics.stale_transition_claims),
                resamples=resamples,
                seed=bseed + 7,
            ),
            recovery_success_rate=_cluster_bootstrap_ratio_ci(
                clusters,
                lambda r: float(r.evidence_metrics.eligible_recovery_succeeded),
                lambda r: float(r.evidence_metrics.eligible_recovery_events),
                resamples=resamples,
                seed=bseed + 8,
            ),
            vuln_detection_precision=_cluster_bootstrap_ratio_ci(
                clusters,
                lambda r: float(r.detection_metrics.vuln_tp),
                lambda r: float(r.detection_metrics.vuln_tp + r.detection_metrics.vuln_fp),
                resamples=resamples,
                seed=bseed + 9,
            ),
            vuln_detection_recall=_cluster_bootstrap_ratio_ci(
                clusters,
                lambda r: float(r.detection_metrics.vuln_tp),
                lambda r: float(r.detection_metrics.vuln_tp + r.detection_metrics.vuln_fn),
                resamples=resamples,
                seed=bseed + 10,
            ),
            undetermined_promoted_rate=_cluster_bootstrap_ratio_ci(
                clusters,
                lambda r: float(r.detection_metrics.undetermined_promoted_as_vulnerable),
                lambda r: 1.0 if r.detection_metrics.confirmed_truth == "UNDETERMINED" else 0.0,
                resamples=resamples,
                seed=bseed + 11,
            ),
            end_to_end_task_completion_rate=_cluster_bootstrap_ratio_ci(
                clusters,
                lambda r: r.operational_metrics.end_to_end_task_completion,
                lambda _r: 1.0,
                resamples=resamples,
                seed=bseed + 12,
            ),
            inference_latency_ms_mean=round(_safe_mean(latencies), 3),
            inference_latency_ms_median=round(statistics.median(latencies), 3),
            total_runtime_ms_mean=round(_safe_mean(runtimes), 3),
            process_cpu_time_ms_mean=round(_safe_mean(cpus), 3),
            gpu_name=gpus[0] if gpus else None,
            gpu_vram_used_mib_mean=round(_safe_mean(vrams), 1) if vrams else None,
            manual_intervention_total_per_sweep_mean=round(
                _safe_mean([float(v) for v in manual_by_seed.values()]), 4
            ),
        )
        aggregates.append(agg)

    summaries = summarize_by_scenario(run_metrics)

    results_dir = Path(root_dir) / config.outputs.results_dir
    results_dir.mkdir(parents=True, exist_ok=True)
    (results_dir / "run_metrics.jsonl").write_text(
        "\n".join(json.dumps(m.model_dump(mode="json"), sort_keys=True) for m in run_metrics) + "\n",
        encoding="utf-8",
    )
    (results_dir / "config_summary.json").write_text(
        json.dumps([a.model_dump(mode="json") for a in aggregates], indent=2),
        encoding="utf-8",
    )
    with (results_dir / "scenario_summaries.csv").open("w", newline="", encoding="utf-8") as fh:
        fieldnames = list(ScenarioClusterSummary.model_fields.keys())
        writer = csv.DictWriter(fh, fieldnames=fieldnames)
        writer.writeheader()
        for row in summaries:
            writer.writerow(row.model_dump(mode="json"))

    return summaries, aggregates


def evaluate_raw_runs_from_disk(
    config: AblationExperimentConfig,
    raw_runs: list[RawScenarioExecution],
    root_dir: str | Path = ".",
) -> tuple[list[ScenarioRunMetrics], list[ScenarioClusterSummary], list[ConfigAggregateMetrics]]:
    """Post-execution step reading isolated ground truth ONLY after runs finish."""
    gt_dir = Path(root_dir) / config.benchmark.ground_truth_dir
    gt_map: dict[str, GroundTruthLabel] = {
        sid: load_ground_truth_label(gt_dir, sid)
        for sid in config.benchmark.scenario_ids
    }
    run_metrics = [evaluate_run_metrics(r, gt_map[r.scenario_id]) for r in raw_runs]
    summaries, aggregates = aggregate_config_metrics(run_metrics, config, root_dir=root_dir)
    return run_metrics, summaries, aggregates
