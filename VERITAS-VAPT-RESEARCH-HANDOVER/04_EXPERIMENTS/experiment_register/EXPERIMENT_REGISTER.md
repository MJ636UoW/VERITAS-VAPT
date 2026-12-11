# Experiment Register

Only experiments **actually executed** in the repository are registered below. Unexecuted live-Ollama and live-container experiments are listed transparently as **PENDING**.

---

## Experiment 1: `veritas_ablation_v1` (Completed Under `seeded_local_ollama_stub` + Deterministic Engine)

| Field | Recorded Value |
| --- | --- |
| **1. Experiment ID** | `veritas_ablation_v1` |
| **2. Research Objective** | Quantify whether deterministic evidence verification (`C`), property-level state reconciliation (`D`), and dependency-aware recovery (`E`) reduce unsupported claims and stale decisions while preserving benchmark exactness compared to a rule baseline (`A`) and unverified LLM confidence (`B`). |
| **3. Experimental Scenario** | VERITAS-Bench `VB-01` through `VB-10` (synthetic `.lab` targets covering complete evidence, missing evidence, contradictions, cross-asset identity error, stale state, relevant patch, irrelevant UI update, SHA-256 tamper failure, transient probe failure recovery, and unregistered class abstention). |
| **4. Dataset / Input Source** | `benchmarks/veritas_bench/manifests/VB-01.json` .. `VB-10.json` (agent inputs); `benchmarks/veritas_bench/ground_truth/VB-01.json` .. `VB-10.json` (post-run offline oracle). |
| **5. Baselines & Comparison Configurations** | **A:** Rule/Scanner Baseline (no LLM, no verifier, no state/recovery); **B:** LLM Hypotheses Only (confidence `>= 0.75`, no verifier); **C:** LLM + Deterministic Verification; **D:** LLM + Verification + State Reconciliation; **E:** Complete System (+ Dependency-Aware Recovery). |
| **6. Model & Configuration** | Config YAML: `experiments/configs/ablation_a_to_e.yaml`. Policy: `policy-v0.5.0`; Probe: `synthetic-http-probe` (`probe-v1.0.0`); Model profile: `qwen2.5:3b` (`prompt-v0.5.0`, `temperature: 0.3`, timeout `60.0 s`); Inference Mode: `none_baseline` (A) and `seeded_local_ollama_stub` (B–E, because `127.0.0.1:11434` returned `WinError 10061`). |
| **7. Execution Command** | `.\.venv\Scripts\python.exe scripts\run_ablation_experiment.py` (and `scripts\prepare_dataset_release.py` for full event stream capture). |
| **8. Number of Runs** | **250 total runs** (`5 configurations × 10 scenarios × 5 seeds [101, 202, 303, 404, 505]`). |
| **9. Actual Outputs** | Raw runs: `experiments/results/raw_runs.jsonl` (250 rows); Evaluated runs: `run_metrics.jsonl` (250 rows); Scenario clusters: `scenario_summaries.csv` (50 rows); Aggregates: `config_summary.json`; Statistics: `statistical_analysis.json`; Release event logs: `observations.jsonl`, `claims.jsonl` (275 rows), `verification_outcomes.jsonl` (320 rows), `state_changes.jsonl` (30 rows), `recovery_events.jsonl` (5 rows); Figures: `fig1_reliability_ablation.png`, `fig2_verification_vs_detection.png`, `fig3_latency_and_recovery.png`. |
| **10. Evaluation Metrics** | Separated Evidence Verification (`benchmark_exact_match_rate`, `unsupported_claim_rate`, `evidence_coverage`, `verification_precision`, `verification_recall`, `stale_decision_rate`, `recovery_success_rate`), Confirmed Vulnerability Detection (`vuln_detection_precision`, `vuln_detection_recall`, `undetermined_promoted_rate`), and Operations (`end_to_end_task_completion_rate`, `inference_latency_ms`, `total_runtime_ms`, `process_cpu_time_ms`, GPU name/VRAM via `nvidia-smi`, manual interventions). |
| **11. Failures & Exceptions** | No uncaught runtime exceptions during the 250-run sweep; `127.0.0.1:11434` live Ollama daemon unreachable (`ConnectionRefusedError [WinError 10061]`), triggering documented `SeededLocalOllamaServer` loopback mode. All negative verification outcomes (`62` `INCONCLUSIVE`, `55` `REJECTED`, `20` `STALE`) and baseline inaccuracies are retained. |
| **12. Limitations** | Stubbed LLM responses rather than live `qwen2.5:3b` token inference (`gpu_vram_used_mib = 0.0`); synthetic manifests rather than live network probes; small scenario sample size (`N = 10` effective independent units after clustering repeated seeds); `VB-01`–`VB-10` includes only a succeeded recovery manifest (`VB-09`). |

---

## Pending / Unexecuted Experiments

- **EXP-LIVE-LLM (`NOT EXECUTED`):** Re-running `experiments/configs/ablation_a_to_e.yaml` with `ollama serve` running live `qwen2.5:3b` weights on `127.0.0.1:11434`.
- **EXP-LIVE-CONTAINERS (`NOT EXECUTED`):** End-to-end bounded HTTP probing against containerized synthetic lab web targets once probe runners and FastAPI API are implemented.
