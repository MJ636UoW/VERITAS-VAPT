"""Tests verifying Configuration F runs the complete deterministic pipeline with zero LLM calls."""

from __future__ import annotations

import json
from pathlib import Path

from veritas.eval.models import ConfigVariant, InferenceMode, RawScenarioExecution

import sys
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
from run_ablation_v4_config_f import run_config_f  # noqa: E402


def test_config_f_executes_full_deterministic_pipeline_with_zero_llm_calls(tmp_path: Path) -> None:
    root = Path(__file__).resolve().parents[1]
    out_cfg = tmp_path / "cfg_f.yaml"
    out_cfg.write_text(
        (root / "experiments" / "configs" / "ablation_v4_config_f.yaml")
        .read_text(encoding="utf-8")
        .replace("experiments/v4/config_f/results", str((tmp_path / "results").as_posix()))
        .replace("experiments/v4/config_f/figures", str((tmp_path / "figures").as_posix())),
        encoding="utf-8",
    )
    summary = run_config_f(out_cfg, root)
    assert summary["total_runs"] == 48
    assert summary["total_llm_calls"] == 0
    assert list(summary["inference_modes_observed"]) == [InferenceMode.NONE.value]
    assert summary["benchmark_exact_match_rate"] == 1.0
    assert summary["unsupported_claim_rate_over_predicted"] == 0.0

    raw_rows = [
        RawScenarioExecution.model_validate_json(l)
        for l in (tmp_path / "results" / "raw_runs.jsonl").read_text(encoding="utf-8").splitlines()
        if l.strip()
    ]
    assert len(raw_rows) == 48
    assert all(r.config_id == ConfigVariant.F for r in raw_rows)
    assert all(r.llm_calls == 0 and r.inference_latency_ms == 0.0 for r in raw_rows)
    assert (tmp_path / "results" / "events" / "claims.jsonl").exists()
    assert (tmp_path / "results" / "events" / "state_changes.jsonl").exists()
    assert (tmp_path / "results" / "events" / "recovery_events.jsonl").exists()
