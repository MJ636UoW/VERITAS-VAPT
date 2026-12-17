"""Execute Configuration F (complete VERITAS framework without LLM inference)."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Any

from veritas.bench.loader import load_agent_manifest
from veritas.eval.metrics import evaluate_raw_runs_from_disk
from veritas.eval.models import ConfigVariant, InferenceMode, RawScenarioExecution
from veritas.eval.runner import _execute_single_run, load_ablation_config


def run_config_f(config_path: str | Path = "experiments/configs/ablation_v4_config_f.yaml", root_dir: str | Path = ".") -> dict[str, Any]:
    root = Path(root_dir).resolve()
    cfg = load_ablation_config(root / config_path)
    results_dir = root / cfg.outputs.results_dir
    events_dir = results_dir / "events"
    results_dir.mkdir(parents=True, exist_ok=True)
    events_dir.mkdir(parents=True, exist_ok=True)

    for cfg_spec in cfg.configurations:
        if cfg_spec.config_id != ConfigVariant.F or cfg_spec.use_llm:
            raise ValueError("Configuration F requires config_id='F' with use_llm=False.")

    manifests = {
        sid: load_agent_manifest(root / cfg.benchmark.manifests_dir, sid)
        for sid in cfg.benchmark.scenario_ids
    }

    raw_path = results_dir / "raw_runs.jsonl"
    if raw_path.exists():
        raw_path.unlink()
    for fname in ("observations.jsonl", "claims.jsonl", "verification_outcomes.jsonl", "state_changes.jsonl", "recovery_events.jsonl"):
        ep = events_dir / fname
        if ep.exists():
            ep.unlink()

    all_runs: list[RawScenarioExecution] = []
    cfg_spec = cfg.configurations[0]
    for seed in cfg.reproducibility.seeds:
        for sid in cfg.benchmark.scenario_ids:
            event_sink: dict[str, list[dict[str, Any]]] = {
                "observations": [],
                "claims": [],
                "verification_outcomes": [],
                "state_changes": [],
                "recovery_events": [],
            }
            rec = _execute_single_run(
                manifest=manifests[sid],
                config_spec=cfg_spec,
                exp_cfg=cfg,
                seed=seed,
                llm_client=None,
                inference_mode=InferenceMode.NONE,
                event_sink=event_sink,
            )
            if rec.llm_calls != 0 or rec.inference_mode != InferenceMode.NONE or rec.inference_latency_ms != 0.0:
                raise AssertionError(f"LLM activity detected in Config F run {rec.run_id}")
            all_runs.append(rec)
            with raw_path.open("a", encoding="utf-8") as fh:
                fh.write(json.dumps(rec.model_dump(mode="json"), sort_keys=True) + "\n")
            for ev_name, rows in event_sink.items():
                if rows:
                    with (events_dir / f"{ev_name}.jsonl").open("a", encoding="utf-8") as efh:
                        for row in rows:
                            efh.write(json.dumps(row, sort_keys=True) + "\n")

    run_metrics, summaries, aggregates = evaluate_raw_runs_from_disk(cfg, all_runs, root_dir=root)
    agg = aggregates[0]
    total_llm_calls = sum(r.llm_calls for r in all_runs)
    assert total_llm_calls == 0

    summary = {
        "experiment_id": cfg.experiment_id,
        "total_runs": len(all_runs),
        "total_llm_calls": total_llm_calls,
        "inference_modes_observed": agg.inference_modes_observed,
        "benchmark_exact_match_rate": agg.benchmark_exact_match_rate.point_estimate,
        "unsupported_claim_rate_over_predicted": agg.unsupported_claim_rate_over_predicted.point_estimate,
        "verification_precision": agg.verification_precision.point_estimate,
        "verification_recall": agg.verification_recall.point_estimate,
        "stale_decision_rate": agg.stale_decision_rate.point_estimate,
        "recovery_success_rate": agg.recovery_success_rate.point_estimate,
        "end_to_end_task_completion_rate": agg.end_to_end_task_completion_rate.point_estimate,
        "total_runtime_ms_mean": agg.total_runtime_ms_mean,
        "process_cpu_time_ms_mean": agg.process_cpu_time_ms_mean,
        "manual_intervention_total_per_sweep_mean": agg.manual_intervention_total_per_sweep_mean,
    }
    (results_dir / "config_f_verification_summary.json").write_text(
        json.dumps(summary, indent=2), encoding="utf-8"
    )
    print(f"Completed {cfg.experiment_id}: runs={len(all_runs)}, total_llm_calls={total_llm_calls}")
    print(json.dumps(summary, indent=2))
    return summary


def main() -> None:
    parser = argparse.ArgumentParser(description="Run VERITAS-VAPT Configuration F (no LLM).")
    parser.add_argument("--config", default="experiments/configs/ablation_v4_config_f.yaml")
    parser.add_argument("--root", default=".")
    args = parser.parse_args()
    run_config_f(args.config, args.root)


if __name__ == "__main__":
    main()
