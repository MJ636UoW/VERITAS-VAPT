"""Reproducible experimental evaluation pipeline for VERITAS-VAPT (Configs A-E)."""

from veritas.eval.models import (
    AblationConfigSpec,
    AblationExperimentConfig,
    ConfigAggregateMetrics,
    ConfigVariant,
    DistributionInspection,
    EvidenceVerificationMetrics,
    InferenceMode,
    OperationalMetrics,
    PairwiseStatisticalTest,
    ScenarioClusterSummary,
    ScenarioRunMetrics,
    StatisticalReport,
    VulnerabilityDetectionMetrics,
)
from veritas.eval.metrics import aggregate_config_metrics, evaluate_run_metrics
from veritas.eval.runner import load_ablation_config, run_ablation_experiment
from veritas.eval.stats import analyze_experiment_statistics

__all__ = [
    "AblationConfigSpec",
    "AblationExperimentConfig",
    "ConfigAggregateMetrics",
    "ConfigVariant",
    "DistributionInspection",
    "EvidenceVerificationMetrics",
    "InferenceMode",
    "OperationalMetrics",
    "PairwiseStatisticalTest",
    "ScenarioClusterSummary",
    "ScenarioRunMetrics",
    "StatisticalReport",
    "VulnerabilityDetectionMetrics",
    "aggregate_config_metrics",
    "analyze_experiment_statistics",
    "evaluate_run_metrics",
    "load_ablation_config",
    "run_ablation_experiment",
]
