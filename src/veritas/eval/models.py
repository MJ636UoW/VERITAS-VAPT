"""Pydantic models for reproducible VERITAS-VAPT ablation experiments and statistical analysis."""

from __future__ import annotations

from datetime import datetime
from enum import StrEnum
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, model_validator

from veritas.bench.models import ScenarioEvaluationResult, ScenarioExecutionArtifact
from veritas.recovery.models import RecoveryOutcome
from veritas_vapt.models import utc_now


class ConfigVariant(StrEnum):
    """Experimental system ablation configurations."""

    A = "A"
    B = "B"
    C = "C"
    D = "D"
    E = "E"
    F = "F"


class InferenceMode(StrEnum):
    """Explicit disclosure of local inference runtime mode."""

    NONE = "none_baseline"
    LIVE_OLLAMA = "live_ollama"
    SEEDED_LOCAL_STUB = "seeded_local_ollama_stub"


class BenchmarkPathsConfig(BaseModel):
    """Paths and scenario subset for experiment execution."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    manifests_dir: str = Field(min_length=1)
    ground_truth_dir: str = Field(min_length=1)
    scenario_ids: tuple[str, ...] = Field(min_length=1)


class LlmExperimentSettings(BaseModel):
    """Pinned local LLM configuration."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    provider: Literal["ollama"] = "ollama"
    base_url: str = Field(min_length=1)
    model_name: str = Field(min_length=1)
    prompt_version: str = Field(min_length=1)
    timeout_seconds: float = Field(gt=0.0)
    temperature: float = Field(ge=0.0, le=2.0)
    confidence_acceptance_threshold: float = Field(ge=0.0, le=1.0)
    allow_seeded_stub_when_offline: bool = True


class RuntimeExperimentSettings(BaseModel):
    """Pinned runtime, tool, and policy settings."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    policy_version: str = Field(min_length=1)
    tool_name: str = Field(min_length=1)
    tool_version: str = Field(min_length=1)
    llm: LlmExperimentSettings
    scenario_time_limit_seconds: float = Field(gt=0.0)


class ReproducibilitySettings(BaseModel):
    """Seed schedule and cluster-bootstrap parameters."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    seeds: tuple[int, ...] = Field(min_length=1)
    bootstrap_resamples: int = Field(ge=200)
    bootstrap_seed: int


class OutputPathsConfig(BaseModel):
    """Output directories for raw records and figures."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    results_dir: str = Field(min_length=1)
    figures_dir: str = Field(min_length=1)


class AblationConfigSpec(BaseModel):
    """Feature flags defining each configuration A-E."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    config_id: ConfigVariant
    label: str = Field(min_length=1)
    use_llm: bool
    use_verifier: bool
    use_state_reconciliation: bool
    use_recovery: bool

    @model_validator(mode="after")
    def _validate_hierarchy(self) -> "AblationConfigSpec":
        if self.use_state_reconciliation and not self.use_verifier:
            raise ValueError("State reconciliation requires deterministic verification.")
        if self.use_recovery and not self.use_verifier:
            raise ValueError("Controlled recovery requires deterministic verification.")
        return self


class AblationExperimentConfig(BaseModel):
    """Top-level validated YAML experiment configuration."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    experiment_id: str = Field(min_length=1)
    title: str = Field(min_length=1)
    benchmark: BenchmarkPathsConfig
    runtime: RuntimeExperimentSettings
    reproducibility: ReproducibilitySettings
    outputs: OutputPathsConfig
    configurations: tuple[AblationConfigSpec, ...] = Field(min_length=1)


class RawScenarioExecution(BaseModel):
    """Raw unlabelled execution output recorded prior to ground-truth evaluation."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    run_id: str = Field(min_length=1)
    config_id: ConfigVariant
    scenario_id: str = Field(min_length=1)
    seed: int
    inference_mode: InferenceMode
    artifact: ScenarioExecutionArtifact
    collected_required_categories: int = Field(ge=0)
    total_required_categories: int = Field(ge=1)
    claims_evaluated: int = Field(ge=1)
    state_transition_present: bool = False
    state_reconciled_correctly_flag: bool | None = None
    eligible_recovery_attempted: int = Field(default=0, ge=0)
    eligible_recovery_succeeded: int = Field(default=0, ge=0)
    workflow_completed: bool
    llm_calls: int = Field(default=0, ge=0)
    ollama_prompt_eval_count: int = Field(default=0, ge=0)
    ollama_eval_count: int = Field(default=0, ge=0)
    llm_error_count: int = Field(default=0, ge=0)
    llm_malformed_count: int = Field(default=0, ge=0)
    llm_hallucinated_ref_count: int = Field(default=0, ge=0)
    llm_timeout_count: int = Field(default=0, ge=0)
    llm_fallback_count: int = Field(default=0, ge=0)
    model_digest: str | None = None
    quantization_level: str | None = None
    inference_latency_ms: float = Field(default=0.0, ge=0.0)
    total_runtime_ms: float = Field(ge=0.0)
    process_cpu_time_ms: float = Field(ge=0.0)
    process_cpu_utilization_pct: float = Field(default=0.0, ge=0.0)
    gpu_name: str | None = None
    gpu_vram_used_mib: int | None = None
    gpu_utilization_pct: int | None = None
    human_approval_count: int = Field(default=0, ge=0)
    manual_triage_required_count: int = Field(default=0, ge=0)
    model_name: str = Field(min_length=1)
    prompt_version: str = Field(min_length=1)
    policy_version: str = Field(min_length=1)
    tool_version: str = Field(min_length=1)
    executed_at: datetime = Field(default_factory=utc_now)


class EvidenceVerificationMetrics(BaseModel):
    """Evidence-lifecycle metrics strictly separated from vulnerability detection."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    predicted_verified_count: int = Field(ge=0)
    unsupported_claim_count: int = Field(ge=0)
    non_verified_gt_count: int = Field(ge=0)
    unsupported_claim_rate: float = Field(ge=0.0, le=1.0)
    evidence_coverage: float = Field(ge=0.0, le=1.0)
    verification_tp: int = Field(ge=0)
    verification_fp: int = Field(ge=0)
    verification_fn: int = Field(ge=0)
    verification_tn: int = Field(ge=0)
    stale_transition_claims: int = Field(ge=0)
    stale_decision_errors: int = Field(ge=0)
    stale_decision_rate: float | None = Field(default=None, ge=0.0, le=1.0)
    eligible_recovery_events: int = Field(ge=0)
    eligible_recovery_succeeded: int = Field(ge=0)
    recovery_success_rate: float | None = Field(default=None, ge=0.0, le=1.0)
    benchmark_exact_match: bool


class VulnerabilityDetectionMetrics(BaseModel):
    """Target vulnerability presence metrics on confirmed vs safe claims only.

    Scenarios where ground-truth target vulnerability status is epistemically
    undetermined (missing evidence, wrong asset, un-reverified stale state,
    tampered evidence, unsupported class) are excluded from the safe class and
    counted separately as `undetermined_promoted_as_vulnerable`.
    """

    model_config = ConfigDict(extra="forbid", frozen=True)

    confirmed_truth: Literal["VULNERABLE", "SAFE", "UNDETERMINED"]
    predicted_vulnerable: bool
    vuln_tp: int = Field(ge=0)
    vuln_fp: int = Field(ge=0)
    vuln_fn: int = Field(ge=0)
    vuln_tn: int = Field(ge=0)
    undetermined_promoted_as_vulnerable: int = Field(ge=0)


class OperationalMetrics(BaseModel):
    """Latency, CPU/GPU resource consumption, completion, and manual interventions."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    end_to_end_task_completion: float = Field(ge=0.0, le=1.0)
    inference_latency_ms: float = Field(ge=0.0)
    total_runtime_ms: float = Field(ge=0.0)
    process_cpu_time_ms: float = Field(ge=0.0)
    process_cpu_utilization_pct: float = Field(ge=0.0)
    gpu_name: str | None = None
    gpu_vram_used_mib: int | None = None
    gpu_utilization_pct: int | None = None
    manual_intervention_count: int = Field(ge=0)
    human_approval_count: int = Field(ge=0)


class ScenarioRunMetrics(BaseModel):
    """Full per-run record uniting raw execution, benchmark eval, verification, and detection."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    run_id: str
    config_id: ConfigVariant
    scenario_id: str
    seed: int
    inference_mode: InferenceMode
    bench_eval: ScenarioEvaluationResult
    evidence_metrics: EvidenceVerificationMetrics
    detection_metrics: VulnerabilityDetectionMetrics
    operational_metrics: OperationalMetrics


class ScenarioClusterSummary(BaseModel):
    """Repeated runs aggregated strictly at the scenario level (unit of independence = scenario)."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    config_id: ConfigVariant
    scenario_id: str
    num_runs: int = Field(ge=1)
    benchmark_pass_rate_mean: float = Field(ge=0.0, le=1.0)
    benchmark_pass_rate_sd: float = Field(ge=0.0)
    unsupported_claim_rate_mean: float = Field(ge=0.0, le=1.0)
    unsupported_claim_rate_sd: float = Field(ge=0.0)
    evidence_coverage_mean: float = Field(ge=0.0, le=1.0)
    verification_precision_mean: float | None = None
    verification_recall_mean: float = Field(ge=0.0, le=1.0)
    stale_decision_rate_mean: float | None = None
    recovery_success_rate_mean: float | None = None
    vuln_detected_accuracy_mean: float | None = None
    inference_latency_ms_mean: float = Field(ge=0.0)
    total_runtime_ms_mean: float = Field(ge=0.0)
    manual_intervention_mean: float = Field(ge=0.0)


class MetricConfidenceInterval(BaseModel):
    """Point estimate with cluster-bootstrap 95% confidence interval over scenarios."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    point_estimate: float | None = None
    ci_low: float | None = None
    ci_high: float | None = None
    median_across_scenarios: float | None = None
    iqr_across_scenarios: float | None = None
    n_scenarios: int = Field(ge=1)


class ConfigAggregateMetrics(BaseModel):
    """Configuration-level summary metrics computed across all scenarios and repeated runs."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    config_id: ConfigVariant
    label: str
    inference_modes_observed: tuple[str, ...]
    num_scenarios: int = Field(ge=1)
    num_runs_per_scenario: int = Field(ge=1)
    total_raw_runs: int = Field(ge=1)
    # Evidence Verification & Lifecycle Metrics
    benchmark_exact_match_rate: MetricConfidenceInterval
    unsupported_claim_rate_over_predicted: MetricConfidenceInterval
    unsupported_claim_rate_over_non_verified_gt: MetricConfidenceInterval
    evidence_coverage: MetricConfidenceInterval
    verification_precision: MetricConfidenceInterval
    verification_recall: MetricConfidenceInterval
    stale_decision_rate: MetricConfidenceInterval
    recovery_success_rate: MetricConfidenceInterval
    # Vulnerability Detection Metrics (kept strictly separate)
    vuln_detection_precision: MetricConfidenceInterval
    vuln_detection_recall: MetricConfidenceInterval
    undetermined_promoted_rate: MetricConfidenceInterval
    # Operational Metrics
    end_to_end_task_completion_rate: MetricConfidenceInterval
    inference_latency_ms_mean: float = Field(ge=0.0)
    inference_latency_ms_median: float = Field(ge=0.0)
    total_runtime_ms_mean: float = Field(ge=0.0)
    process_cpu_time_ms_mean: float = Field(ge=0.0)
    gpu_name: str | None = None
    gpu_vram_used_mib_mean: float | None = None
    manual_intervention_total_per_sweep_mean: float = Field(ge=0.0)


class DistributionInspection(BaseModel):
    """Data-structure and distribution diagnostics prior to hypothesis testing."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    metric_name: str
    comparison: str
    n_scenarios: int = Field(ge=1)
    repeated_runs_per_scenario: int = Field(ge=1)
    non_zero_differences: int = Field(ge=0)
    zero_ties: int = Field(ge=0)
    min_diff: float
    max_diff: float
    mean_diff: float
    median_diff: float
    skewness: float | None = None
    shapiro_w: float | None = None
    shapiro_p: float | None = None
    normality_assumption_plausible: bool
    recommended_tests: tuple[str, ...]


class PairwiseStatisticalTest(BaseModel):
    """Scenario-level paired hypothesis test result (never inflated by R repeated runs)."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    metric_name: str
    config_a: ConfigVariant
    config_b: ConfigVariant
    n_scenarios: int = Field(ge=1)
    mean_difference_b_minus_a: float
    cluster_bootstrap_ci_low: float
    cluster_bootstrap_ci_high: float
    exact_permutation_p_value: float = Field(ge=0.0, le=1.0)
    wilcoxon_statistic: float | None = None
    wilcoxon_p_value: float | None = None
    holm_adjusted_permutation_p: float = Field(ge=0.0, le=1.0)
    mcnemar_discordant_b: int | None = None
    mcnemar_discordant_c: int | None = None
    mcnemar_exact_p_value: float | None = None
    interpretation: str


class StatisticalReport(BaseModel):
    """Full statistical audit across configurations A-E with scenario clustering."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    experiment_id: str
    unit_of_independence: str = "VERITAS-Bench scenario (N=10); repeated seeds aggregated within scenario before testing"
    distribution_inspections: tuple[DistributionInspection, ...]
    pairwise_tests: tuple[PairwiseStatisticalTest, ...]
    generated_at: datetime = Field(default_factory=utc_now)
