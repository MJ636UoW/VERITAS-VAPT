"""VERITAS-Bench evidence-lifecycle benchmark schema, loader, runner, and evaluator."""

from veritas.bench.evaluator import evaluate_benchmark, evaluate_scenario
from veritas.bench.loader import (
    load_agent_manifest,
    load_all_agent_manifests,
    load_ground_truth_label,
)
from veritas.bench.models import (
    FORBIDDEN_AGENT_KEYS,
    AgentScenarioManifest,
    AssetSpec,
    BenchmarkEvaluationReport,
    ClaimSpec,
    ControlledObservationSpec,
    EvidenceDependencySpec,
    FailureInjectionSpec,
    GroundTruthLabel,
    LeakageError,
    ScenarioCategory,
    ScenarioEvaluationResult,
    ScenarioExecutionArtifact,
    StateTransitionSpec,
)
from veritas.bench.runner import execute_scenario

__all__ = [
    "FORBIDDEN_AGENT_KEYS",
    "AgentScenarioManifest",
    "AssetSpec",
    "BenchmarkEvaluationReport",
    "ClaimSpec",
    "ControlledObservationSpec",
    "EvidenceDependencySpec",
    "FailureInjectionSpec",
    "GroundTruthLabel",
    "LeakageError",
    "ScenarioCategory",
    "ScenarioEvaluationResult",
    "ScenarioExecutionArtifact",
    "StateTransitionSpec",
    "evaluate_benchmark",
    "evaluate_scenario",
    "execute_scenario",
    "load_agent_manifest",
    "load_all_agent_manifests",
    "load_ground_truth_label",
]
