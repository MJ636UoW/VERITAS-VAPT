# Independent Experimental Replication Report (`veritas_ablation_v3_replication`)

**Status:** **COMPLETED** (`240/240` runs independently executed from clean output directories against live `qwen2.5:3b` via Ollama `0.32.13`; `v0.2.0` outputs in `experiments/v2/` verified unmodified against tag `v0.2.0-research-freeze`)  
**Configuration:** [ablation_v3_replication.yaml](file:///d:/VAPT_PAPER/experiments/configs/ablation_v3_replication.yaml)  
**Replicated Artifacts:** [raw_runs.jsonl](file:///d:/VAPT_PAPER/experiments/v3/replication/results/raw_runs.jsonl), [config_summary.json](file:///d:/VAPT_PAPER/experiments/v3/replication/results/config_summary.json), [statistical_analysis.json](file:///d:/VAPT_PAPER/experiments/v3/replication/results/statistical_analysis.json), [live_llm_telemetry_summary.json](file:///d:/VAPT_PAPER/experiments/v3/replication/results/live_llm_telemetry_summary.json), [fig1](file:///d:/VAPT_PAPER/experiments/v3/replication/figures/fig1_reliability_ablation.png), [fig2](file:///d:/VAPT_PAPER/experiments/v3/replication/figures/fig2_verification_vs_detection.png), [fig3](file:///d:/VAPT_PAPER/experiments/v3/replication/figures/fig3_latency_and_recovery.png)

---

## 1. Replication Scope & Integrity Checks

1. **Frozen Baseline Preservation:** `git diff --stat v0.2.0-research-freeze -- experiments/v2/ benchmarks/veritas_bench_v2/ benchmarks/veritas_bench/ experiments/results/ docs/v2/` returned zero changes.
2. **Model & Digest Confirmation:** Configs B–E executed `418` live Ollama HTTP calls (`allow_seeded_stub_when_offline: false`, `inference_mode="live_ollama"`) using exact SHA-256 digest `357c53fb659c5076de1d65ccb0b397446227b71a42be9d1603d46168015c9e4b` (`qwen2.5:3b`, `Q4_K_M`, `100% CPU` compute).
3. **Raw-to-Aggregate Recalculation:** Re-evaluating all `240` rows of replication [raw_runs.jsonl](file:///d:/VAPT_PAPER/experiments/v3/replication/results/raw_runs.jsonl) via `evaluate_run_metrics` + `aggregate_config_metrics` matched replication [config_summary.json](file:///d:/VAPT_PAPER/experiments/v3/replication/results/config_summary.json) across every metric (`V3_RAW_RECALC_EXACT: 240 True`).
4. **Figure Regeneration:** Visually inspected all three regenerated figures (`fig1`–`fig3`) rendered directly from `v3` replication aggregates (`N=24` sweep axis confirmed).

---

## 2. Side-by-Side Comparison (`v0.2.0` vs. `v0.3.0` Independent Replication)

### A. Architectural Metrics (`A–E`, `240` Runs Each)

- **Configs A, C, D, and E (`192` of `240` runs):** Replicated with **zero numerical difference (`0.0000` delta)** across all 12 aggregate reliability/detection metrics and manual intervention counts (`A=12.0`, `C=12.0`, `D=6.0`, `E=2.0`).
- **Config B (`LLM Hypotheses Only`) Small Numerical Discrepancies Observed:**

| Config B Metric | `v0.2.0` (`experiments/v2/`) | `v0.3.0` Replication (`experiments/v3/replication/`) | Delta (`v3 - v2`) | Root Cause Documented |
|---|---:|---:|---:|---|
| `benchmark_exact_match_rate` | `0.0417` | `0.0417` | `0.0000` | Identical |
| `unsupported_claim_rate_over_predicted` | `0.7949` | `0.7895` | **`-0.0054`** | `[85/240]` `VB-13` seed `202` timed out (`INCONCLUSIVE`) during host sleep |
| `unsupported_claim_rate_over_non_verified_gt` | `0.7750` | `0.7500` | **`-0.0250`** | One fewer unverified promotion on `VB-13` |
| `verification_precision` | `0.2051` | `0.2105` | **`+0.0054`** | Denominator decreased by 1 FP (`VB-13`) |
| `undetermined_promoted_rate` | `0.7667` | `0.7333` | **`-0.0334`** | `VB-13` is an `UNDETERMINED` scenario |
| `end_to_end_task_completion_rate` | `1.0000` | `0.9792` | **`-0.0208`** | `47/48` completed (`B`, `VB-13`, seed `202` hit `10,260,985.9 ms` sleep stall) |
| `inference_latency_ms_mean` / `median` | `9,131.37` / `8,338.39` | `223,472.11` / `9,023.17` | Skewed mean | Mean inflated by host sleep spike; median matches closely (`+684.8 ms`) |

### B. Live Token & Error Telemetry (`qwen2.5:3b`, `418` Calls Each)

| Config | Calls (`v2 / v3`) | Prompt Tokens (`v2 / v3`) | Eval Tokens (`v2 / v3`) | Total Errors (`v2 / v3`) | Breakdown (`v3`: Hallucinated / Malformed / Timeout) |
|---|---:|---:|---:|---:|---|
| **B** | `52 / 52` | `12,961 / 12,712` | `6,186 / 5,991` | `11 / 11` | `10` hallucinated, `0` malformed, `1` timeout (host sleep) |
| **C** | `118 / 118` | `26,058 / 26,058` | `10,497 / 10,441` | `12 / 9` | `9` hallucinated, `0` malformed, `0` timeout |
| **D** | `118 / 118` | `26,088 / 26,088` | `10,174 / 10,469` | `11 / 10` | `9` hallucinated, **`1` malformed JSON**, `0` timeout |
| **E** | `130 / 130` | `28,625 / 28,625` | `11,853 / 12,019` | `10 / 9` | `9` hallucinated, `0` malformed, `0` timeout |

### C. Pairwise Statistical Tests & Holm Multiplicity

- **Zero differences** across all `benchmark_pass_rate`, `evidence_coverage`, and `manual_interventions` pairwise tests (`E vs A` `Holm p=0.0003`, `E vs B` `p=0.0003`, `E vs C` `p=0.001953`, `C vs B` `p=0.002930`; exploratory `D vs C` & `E vs D` unchanged at `Holm p=0.0625`).
- Only two small shifts occurred on `unsupported_claim_rate` due to Config B `VB-13`:
  - `E vs B`: `-0.6042` (`v2`) -> `-0.5833` (`v3`), both `Holm p = 0.000366` (remains statistically significant).
  - `C vs B`: `-0.4583` (`Holm p=0.00293`) -> `-0.4375` (`Holm p=0.003906`, remains statistically significant).

---

## 3. Replication Verdict

Core verification, invalidation, recovery, and confirmatory statistical conclusions replicate identically across independent live `qwen2.5:3b` runs despite expected minor stochastic LLM generation variation (`temperature=0.3`), `1` newly observed malformed-JSON failure trapped safely in Config D, and `1` host-sleep-induced timeout in Config B.
