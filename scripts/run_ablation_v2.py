"""Resumable live-Ollama ablation runner for veritas_ablation_v2 (preserves v0.1.0 outputs)."""

from __future__ import annotations

import argparse
import json
import statistics
from pathlib import Path
from typing import Any

from veritas.bench.loader import load_agent_manifest
from veritas.eval.metrics import evaluate_raw_runs_from_disk
from veritas.eval.models import InferenceMode, RawScenarioExecution
from veritas.eval.ollama_harness import open_local_llm_client
from veritas.eval.plots import generate_ablation_plots
from veritas.eval.runner import _execute_single_run, load_ablation_config
from veritas.eval.stats import analyze_experiment_statistics


def main() -> None:
    parser = argparse.ArgumentParser(description="Run VERITAS-VAPT v2 ablation experiment.")
    parser.add_argument(
        "--config",
        default="experiments/configs/ablation_v2.yaml",
        help="Path to v2 ablation YAML configuration.",
    )
    parser.add_argument(
        "--root",
        default=".",
        help="Repository root directory.",
    )
    args = parser.parse_args()

    root = Path(args.root).resolve()
    cfg = load_ablation_config(root / args.config)
    results_dir = root / cfg.outputs.results_dir
    events_dir = results_dir / "events"
    results_dir.mkdir(parents=True, exist_ok=True)
    events_dir.mkdir(parents=True, exist_ok=True)

    raw_path = results_dir / "raw_runs.jsonl"
    existing_by_key: dict[tuple[str, str, int], RawScenarioExecution] = {}
    if raw_path.exists():
        for line in raw_path.read_text(encoding="utf-8").splitlines():
            if line.strip():
                rec = RawScenarioExecution.model_validate_json(line)
                existing_by_key[(rec.config_id.value, rec.scenario_id, rec.seed)] = rec

    manifests = {
        sid: load_agent_manifest(root / cfg.benchmark.manifests_dir, sid)
        for sid in cfg.benchmark.scenario_ids
    }

    total_planned = (
        len(cfg.configurations)
        * len(cfg.reproducibility.seeds)
        * len(cfg.benchmark.scenario_ids)
    )
    print(
        f"Starting {cfg.experiment_id}: {total_planned} total planned runs "
        f"(resumed {len(existing_by_key)} completed).",
        flush=True,
    )

    all_runs: list[RawScenarioExecution] = []
    with open_local_llm_client(cfg.runtime.llm) as (llm_client, llm_mode, _stub):
        if llm_mode != InferenceMode.LIVE_OLLAMA:
            raise RuntimeError(
                f"v2 requires LIVE_OLLAMA, got {llm_mode.value}. Aborting rather than relabeling stub results."
            )

        for cfg_spec in cfg.configurations:
            for seed in cfg.reproducibility.seeds:
                for sid in cfg.benchmark.scenario_ids:
                    key = (cfg_spec.config_id.value, sid, seed)
                    if key in existing_by_key:
                        all_runs.append(existing_by_key[key])
                        continue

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
                        llm_client=llm_client if cfg_spec.use_llm else None,
                        inference_mode=InferenceMode.LIVE_OLLAMA if cfg_spec.use_llm else InferenceMode.NONE,
                        event_sink=event_sink,
                    )
                    all_runs.append(rec)
                    with raw_path.open("a", encoding="utf-8") as fh:
                        fh.write(json.dumps(rec.model_dump(mode="json"), sort_keys=True) + "\n")
                    for ev_name, rows in event_sink.items():
                        if rows:
                            ev_file = events_dir / f"{ev_name}.jsonl"
                            with ev_file.open("a", encoding="utf-8") as efh:
                                for row in rows:
                                    efh.write(json.dumps(row, sort_keys=True) + "\n")

                    print(
                        f"[{len(all_runs)}/{total_planned}] cfg={cfg_spec.config_id.value} "
                        f"seed={seed} {sid} -> status={rec.artifact.final_claim_status.value} "
                        f"lat_ms={rec.inference_latency_ms:.0f} err={rec.llm_error_count}",
                        flush=True,
                    )

    # Evaluate post-run metrics, scenario-clustered statistics, and PNG figures
    run_metrics, summaries, aggregates = evaluate_raw_runs_from_disk(cfg, all_runs, root_dir=root)
    stat_report = analyze_experiment_statistics(summaries, cfg, root_dir=root)
    figs = generate_ablation_plots(aggregates, cfg, root_dir=root)

    # Live LLM telemetry summary (errors, tokens, digests, fallbacks)
    telemetry_summary: list[dict[str, Any]] = []
    for cfg_spec in cfg.configurations:
        sub = [r for r in all_runs if r.config_id == cfg_spec.config_id]
        telemetry_summary.append(
            {
                "config_id": cfg_spec.config_id.value,
                "inference_modes": sorted({r.inference_mode.value for r in sub}),
                "runs": len(sub),
                "total_llm_calls": sum(r.llm_calls for r in sub),
                "total_prompt_tokens": sum(r.ollama_prompt_eval_count for r in sub),
                "total_eval_tokens": sum(r.ollama_eval_count for r in sub),
                "total_llm_errors": sum(r.llm_error_count for r in sub),
                "malformed_or_validation_errors": sum(r.llm_malformed_count for r in sub),
                "hallucinated_ref_errors": sum(r.llm_hallucinated_ref_count for r in sub),
                "timeouts": sum(r.llm_timeout_count for r in sub),
                "config_b_fallbacks": sum(r.llm_fallback_count for r in sub),
                "digests": sorted({r.model_digest for r in sub if r.model_digest}),
                "quantization_levels": sorted({r.quantization_level for r in sub if r.quantization_level}),
                "mean_inference_latency_ms": round(statistics.fmean(r.inference_latency_ms for r in sub), 2),
                "mean_total_runtime_ms": round(statistics.fmean(r.total_runtime_ms for r in sub), 2),
                "gpu_vram_used_mib_max": max(
                    (r.gpu_vram_used_mib for r in sub if r.gpu_vram_used_mib is not None),
                    default=None,
                ),
            }
        )
    (results_dir / "live_llm_telemetry_summary.json").write_text(
        json.dumps(telemetry_summary, indent=2), encoding="utf-8"
    )

    print(f"Completed {cfg.experiment_id}: {len(run_metrics)} evaluated runs, {len(figs)} plots.")
    for t in stat_report.pairwise_tests:
        if t.metric_name == "benchmark_pass_rate":
            print(
                f"  {t.metric_name} [{t.config_b.value} vs {t.config_a.value}]: "
                f"diff={t.mean_difference_b_minus_a:+.4f}, perm_p={t.exact_permutation_p_value:.6f}, "
                f"holm_p={t.holm_adjusted_permutation_p:.6f}"
            )


if __name__ == "__main__":
    main()
