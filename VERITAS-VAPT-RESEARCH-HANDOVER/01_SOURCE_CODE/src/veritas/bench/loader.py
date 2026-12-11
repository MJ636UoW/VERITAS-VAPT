"""Isolated loaders enforcing separation between agent manifests and ground truth."""

from __future__ import annotations

import json
from pathlib import Path

from veritas.bench.models import AgentScenarioManifest, GroundTruthLabel, LeakageError


def load_agent_manifest(manifests_dir: str | Path, scenario_id: str) -> AgentScenarioManifest:
    """Load an agent-visible scenario manifest, rejecting any ground-truth directory or fields."""
    directory = Path(manifests_dir)
    if "ground_truth" in {p.lower() for p in directory.parts}:
        raise LeakageError(
            f"Refusing to load agent manifest from ground-truth path '{directory}'."
        )
    path = directory / f"{scenario_id}.json"
    raw = json.loads(path.read_text(encoding="utf-8"))
    return AgentScenarioManifest.model_validate(raw)


def load_all_agent_manifests(manifests_dir: str | Path) -> list[AgentScenarioManifest]:
    """Load all agent-visible scenario manifests sorted by scenario_id."""
    directory = Path(manifests_dir)
    if "ground_truth" in {p.lower() for p in directory.parts}:
        raise LeakageError(
            f"Refusing to load agent manifests from ground-truth path '{directory}'."
        )
    manifests: list[AgentScenarioManifest] = []
    for path in sorted(directory.glob("*.json")):
        manifests.append(load_agent_manifest(directory, path.stem))
    return manifests


def load_ground_truth_label(ground_truth_dir: str | Path, scenario_id: str) -> GroundTruthLabel:
    """Load an isolated post-execution GroundTruthLabel for evaluation only."""
    path = Path(ground_truth_dir) / f"{scenario_id}.json"
    raw = json.loads(path.read_text(encoding="utf-8"))
    return GroundTruthLabel.model_validate(raw)
