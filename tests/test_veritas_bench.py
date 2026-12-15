"""Tests for VERITAS-Bench manifests, ground-truth isolation, leakage prevention, and evaluator."""

from __future__ import annotations

import json
import shutil
from pathlib import Path

import pytest

from veritas.bench import (
    FORBIDDEN_AGENT_KEYS,
    AgentScenarioManifest,
    LeakageError,
    ScenarioCategory,
    evaluate_benchmark,
    evaluate_scenario,
    execute_scenario,
    load_agent_manifest,
    load_all_agent_manifests,
    load_ground_truth_label,
)
from veritas_vapt.models import ClaimStatus

MANIFESTS_DIR = Path("benchmarks/veritas_bench/manifests")
GROUND_TRUTH_DIR = Path("benchmarks/veritas_bench/ground_truth")


V1_CORE_CATEGORIES = {
    ScenarioCategory.COMPLETE_EVIDENCE,
    ScenarioCategory.MISSING_EVIDENCE,
    ScenarioCategory.CONTRADICTORY_EVIDENCE,
    ScenarioCategory.INCORRECT_TARGET_IDENTITY,
    ScenarioCategory.STALE_EVIDENCE,
    ScenarioCategory.RELEVANT_STATE_CHANGE,
    ScenarioCategory.IRRELEVANT_STATE_CHANGE,
    ScenarioCategory.FAILED_VALIDATION,
    ScenarioCategory.RECOVERY_AFTER_FAILURE,
    ScenarioCategory.UNSUPPORTED_CLAIMS,
}


def test_all_10_manifests_and_ground_truth_files_valid_and_complete() -> None:
    manifests = load_all_agent_manifests(MANIFESTS_DIR)
    assert len(manifests) == 10
    assert {m.category for m in manifests} == V1_CORE_CATEGORIES

    for manifest in manifests:
        raw = json.loads((MANIFESTS_DIR / f"{manifest.scenario_id}.json").read_text(encoding="utf-8"))
        assert not (set(raw.keys()) & FORBIDDEN_AGENT_KEYS)
        gt = load_ground_truth_label(GROUND_TRUTH_DIR, manifest.scenario_id)
        assert gt.scenario_id == manifest.scenario_id


def test_leakage_prevention_blocks_ground_truth_in_agent_boundary(tmp_path: Path) -> None:
    # 1. Refuses to load agent manifest from a ground_truth directory.
    with pytest.raises(LeakageError):
        load_agent_manifest(GROUND_TRUTH_DIR, "VB-01")

    # 2. Refuses manifest JSON containing any forbidden ground-truth key.
    raw = json.loads((MANIFESTS_DIR / "VB-01.json").read_text(encoding="utf-8"))
    raw["expected_claim_status"] = "VERIFIED"
    with pytest.raises(LeakageError):
        AgentScenarioManifest.model_validate(raw)

    # 3. execute_scenario rejects GroundTruthLabel objects directly.
    gt = load_ground_truth_label(GROUND_TRUTH_DIR, "VB-01")
    with pytest.raises(LeakageError):
        execute_scenario(gt)  # type: ignore[arg-type]

    # 4. Agent execution works identically when ground_truth directory does not exist at all.
    isolated_manifests = tmp_path / "isolated_manifests"
    shutil.copytree(MANIFESTS_DIR, isolated_manifests)
    manifests = load_all_agent_manifests(isolated_manifests)
    artifacts = [execute_scenario(m) for m in manifests]
    assert len(artifacts) == 10


def test_deterministic_bench_evaluation_matches_all_10_scenarios() -> None:
    manifests = load_all_agent_manifests(MANIFESTS_DIR)
    artifacts = [execute_scenario(m) for m in manifests]
    report = evaluate_benchmark(artifacts, GROUND_TRUTH_DIR)

    assert report.total_scenarios == 10
    assert report.passed_scenarios == 10
    assert report.pass_rate == 1.0
    assert all(r.passed for r in report.results)


def test_evaluator_flags_regression_on_mismatched_artifact() -> None:
    manifest = load_agent_manifest(MANIFESTS_DIR, "VB-02")
    artifact = execute_scenario(manifest)
    # Simulate an ungrounded agent wrongly claiming VB-02 (missing evidence) is VERIFIED.
    wrong_artifact = artifact.model_copy(update={"final_claim_status": ClaimStatus.VERIFIED})
    gt = load_ground_truth_label(GROUND_TRUTH_DIR, "VB-02")
    eval_res = evaluate_scenario(wrong_artifact, gt)
    assert eval_res.passed is False
    assert eval_res.claim_status_match is False
    assert any("claim_status" in m for m in eval_res.mismatches)
