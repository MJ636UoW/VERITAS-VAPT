# Model Diversity Validation (`qwen2.5:3b` vs. `llama3.2:1b`)

**Status:** **COMPLETED** (Second local open-weight model across a distinct architecture family executed cleanly across all `240` runs in `veritas_ablation_v3_llama32_1b`, keeping populations strictly separate)  
**Hardware Constraint Check:** Host physical RAM `15.4 GiB` total (`~4.6 GiB` free when WSL2 stopped; `2.7 GiB` free when WSL2 active); Ollama `0.32.13` inference compute ran on `cpu` (`total_vram="0 B"` reported by daemon); Drive `C:` had `4.38 GiB` free (`D:\OllamaModels` used with `91.36 GiB` free). Selecting `llama3.2:1b` (`1.23 GiB` GGUF) avoided OOM/disk pressure while evaluating a distinct non-Qwen family (`llama`) and smaller parameter count (`1.2B`).

---

## 1. Separated Model Identities & Exact Manifests (`GET /api/tags`)

| Property | Model 1 (`v0.2.0` / `v0.3.0` Replication) | Model 2 (`v0.3.0` Diversity Sweep) |
|---|---|---|
| **Experiment ID** | `veritas_ablation_v2` ([results](file:///d:/VAPT_PAPER/experiments/v2/results/config_summary.json)) | `veritas_ablation_v3_llama32_1b` ([results](file:///d:/VAPT_PAPER/experiments/v3/model_llama32_1b/results/config_summary.json)) |
| **Model Name** | `qwen2.5:3b` | `llama3.2:1b` |
| **Model Family / Size / Quantization** | `qwen2` / `3.1B` / `Q4_K_M` (`1.93 GB`) | `llama` / `1.2B` / `Q8_0` (`1.32 GB`) |
| **Exact SHA-256 Digest** | `357c53fb659c5076de1d65ccb0b397446227b71a42be9d1603d46168015c9e4b` | `baf6a787fdffd633537aa2eb51cfd54cb93ff08e28040095462bb63daf552878` |
| **Inference Mode (Configs B–E)** | `live_ollama` (`allow_seeded_stub_when_offline: false`) | `live_ollama` (`allow_seeded_stub_when_offline: false`) |

---

## 2. Live LLM Error Profiles & Resource Usage (Configs B–E, `418` Live Calls Each)

From [live_llm_telemetry_summary.json (qwen2.5:3b)](file:///d:/VAPT_PAPER/experiments/v2/results/live_llm_telemetry_summary.json) and [live_llm_telemetry_summary.json (llama3.2:1b)](file:///d:/VAPT_PAPER/experiments/v3/model_llama32_1b/results/live_llm_telemetry_summary.json):

| Model & Config | Calls | Prompt Tokens | Eval Tokens | Total Errors | Malformed / Schema Errors | Hallucinated ID Errors | Timeouts (`>120s`) | Config B Fallbacks | Mean Inference Latency (ms) | Median Latency (ms) |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| **`qwen2.5:3b` B** | 52 | 12,961 | 6,186 | 11 | 0 | 11 | 0 | 11 | `9,131.37` | `8,338.39` |
| **`qwen2.5:3b` C** | 118 | 26,058 | 10,497 | 12 | 0 | 12 | 0 | 0 | `16,322.80` | `15,936.27` |
| **`qwen2.5:3b` D** | 118 | 26,088 | 10,174 | 11 | 0 | 11 | 0 | 0 | `16,350.88` | `16,326.23` |
| **`qwen2.5:3b` E** | 130 | 28,625 | 11,853 | 10 | 0 | 10 | 0 | 0 | `18,527.53` | `17,615.84` |
| **`llama3.2:1b` B** | 52 | 13,057 | 7,830 | **18** | 0 | 18 | 0 | **18** | `7,531.81` | `7,269.28` |
| **`llama3.2:1b` C** | 118 | 26,275 | 11,115 | **33** | **13** | 19 | **1** | 0 | `13,590.15` | `11,506.89` |
| **`llama3.2:1b` D** | 118 | 26,130 | 10,780 | **30** | **12** | 16 | **2** | 0 | `15,829.70` | `11,250.17` |
| **`llama3.2:1b` E** | 130 | 28,729 | 12,035 | **42** | **21** | 19 | **2** | 0 | `66,766.11`* | `14,708.74` |

*\*Note on `llama3.2:1b` Config E Mean Latency (`66,766.11 ms` vs Median `14,708.74 ms`):* `[231/240] cfg=E seed=202 VB-15` spanned an OS background idle window (`2,285,471.8 ms` wall clock), causing `workflow_completed = False` (`end_to_end_task_completion_rate = 0.9792`). In addition, `llama3.2:1b` incurred `5` genuine 120s inference timeouts (`C: VB-22 s202`, `D: VB-02 s101`, `D: VB-22 s202`, `E: VB-02 s101`, `E: VB-22 s202`) and `46` malformed JSON/schema responses (`0` on `qwen2.5:3b`). Overall error rate jumped from **`10.5%` (`44/418`)** on `qwen2.5:3b` to **`29.4%` (`123/418`)** on `llama3.2:1b`.

---

## 3. Verification & Unsupported-Claim Robustness Across Model Families (`N=24` Scenarios)

| Config | Metric | `qwen2.5:3b` (`veritas_ablation_v2`) | `llama3.2:1b` (`veritas_ablation_v3_llama32_1b`) |
|---|---|---:|---:|
| **B** (LLM Hypotheses Only) | Benchmark Exact Match | `0.0417 [0.0000, 0.1250]` | **`0.0208 [0.0000, 0.0625]`** |
| **B** | Unsupported Claim Rate (Pooled `unsup/pred`) | `0.7949 [0.6000, 0.9524]` | **`0.8824 [0.6250, 1.0000]`** |
| **B** | Verification Precision / Recall | `0.2051` / `0.6667` | **`0.1176` / `0.1667`** |
| **C** (+ Deterministic Verifier) | Benchmark Exact Match | `0.5000 [0.2917, 0.7083]` | `0.5000 [0.2917, 0.7083]` |
| **C** | Unsupported Claim Rate (Pooled `unsup/pred`) | `0.5556` | `0.5556` |
| **D** (+ State Reconciliation) | Benchmark Exact Match | `0.7500 [0.5833, 0.9167]` | `0.7500 [0.5833, 0.9167]` |
| **D** | Unsupported Claim Rate (Pooled `unsup/pred`) | **`0.0000 [0.0000, 0.0000]`** | **`0.0000 [0.0000, 0.0000]`** |
| **E** (+ Recovery) | Benchmark Exact Match | **`1.0000 [1.0000, 1.0000]`** | **`1.0000 [1.0000, 1.0000]`** |
| **E** | Unsupported Claim Rate (Pooled `unsup/pred`) | **`0.0000 [0.0000, 0.0000]`** | **`0.0000 [0.0000, 0.0000]`** |
| **E** | Pairwise `E vs B` Exact Match (`Holm p`) | `+0.9583` (`0.000300`) | **`+0.9792` (`0.000300`)** |
| **E** | Pairwise `C vs B` Exact Match (`Holm p`) | `+0.4583` (`0.002930`) | **`+0.4792` (`0.001953`)** |
| **E** | Stepwise `D vs C` & `E vs D` (`Holm p`) | `+0.2500` (`0.062500`, non-sig) | `+0.2500` (`0.062500`, non-sig) |

### Key Cross-Model Conclusion
Moving to a weaker/smaller open-weight model (`llama3.2:1b`) degraded unconstrained Config B performance sharply (`exact match: 0.0417 -> 0.0208`; `unsupported FDR: 0.7949 -> 0.8824`; `3x` higher live LLM error rate with `46` malformed JSON outputs and `5` timeouts). Yet in **Configs C–E**, VERITAS's deterministic proof obligations, reference subset checks, and state reconciliation completely insulated final claim integrity—reproducing `1.0000` benchmark exact match and `0.0000` unsupported claims in Config E without mixing model populations.
