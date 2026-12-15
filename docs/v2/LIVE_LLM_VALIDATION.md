# Priority 1 Validation — Real Local LLM (`qwen2.5:3b` via Ollama `0.32.13`)

**Status:** **Completed**  
**Experiment ID:** `veritas_ablation_v2` (and `exp_live_lab_v2` auxiliary check)  
**Original `v0.1.0` Stub Baseline:** Strictly preserved unmodified in `experiments/results/` (labeled `seeded_local_ollama_stub`).

---

## 1. Local Ollama Installation & Model Verification

1. **Ollama Binary & Runtime:** Installed at `C:\Users\manda\.local\...` / `%LOCALAPPDATA%\Programs\Ollama\ollama.exe`, CLI version `ollama version is 0.32.13`.
2. **Storage & Daemon Configuration:** Because the host user variable `OLLAMA_MODELS` initially pointed to an unmounted volume (`F:\LALA\OllamaModels`), the local daemon was started explicitly against `D:\OllamaModels` bound to `127.0.0.1:11434`.
3. **Model Pull & Exact Manifest Metadata (`inspect_model_metadata` via `/api/tags`):**
   - Model name: `qwen2.5:3b`
   - Short model ID: `357c53fb659c`
   - Full SHA-256 digest: `357c53fb659c5076de1d65ccb0b397446227b71a42be9d1603d46168015c9e4b`
   - Quantization level: `Q4_K_M` (`3.1B` parameters, `1.9 GB` on disk; `2.2 GB` active allocation in `ollama ps` with `4096` context window).
   - Strict enforcement: `experiments/configs/ablation_v2.yaml` sets `allow_seeded_stub_when_offline: false`, guaranteeing zero silent fallback to `SeededLocalOllamaServer`.

---

## 2. Single-Inference Live Sanity Check

Executed via [check_live_ollama.py](file:///d:/VAPT_PAPER/scripts/check_live_ollama.py), output saved in [live_ollama_check.json](file:///d:/VAPT_PAPER/experiments/v2/live_ollama_check.json):
- **Status:** HTTP 200 OK (`format="json"`, `temperature=0.0`, `seed=42`, `num_predict=64`).
- **Observed Latency Breakdown:** Cold model load + inference wall time `9,871.367 ms` (`load_duration: 7,659,369,700 ns`, `prompt_eval_duration: 69,368,200 ns`, `eval_duration: 2,135,519,700 ns`).
- **Token Counts:** `prompt_eval_count = 51`, `eval_count = 30`.
- **Compute Device Observation:** `ollama ps` reported **`PROCESSOR: 100% CPU`** even though the host contains an `NVIDIA GeForce RTX 3060 Laptop GPU` (`6144 MiB` total VRAM via `nvidia-smi`). We report this host scheduling behavior transparently rather than relabeling CPU execution as GPU acceleration.

---

## 3. Full Live-LLM Ablation Telemetry (Configurations A–E, `N=24` Scenarios x `R=2` Seeds)

Saved in [live_llm_telemetry_summary.json](file:///d:/VAPT_PAPER/experiments/v2/results/live_llm_telemetry_summary.json) and [raw_runs.jsonl](file:///d:/VAPT_PAPER/experiments/v2/results/raw_runs.jsonl):

| Config | Observed Mode | Runs | Total LLM Calls | Prompt Tokens | Eval Tokens | Total Errors | Hallucinated ID Errors | Malformed / Schema Errors | Timeouts | Config B Fallbacks | Mean Inference Latency (ms) | Mean Total Runtime (ms) | Max Observed Process/Driver VRAM (MiB) |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| **A** | `none_baseline` | 48 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0.00 | 4.32 | N/A |
| **B** | `live_ollama` | 48 | 52 | 12,961 | 6,186 | 11 | 11 | 0 | 0 | 11 | 9,131.37 | 9,291.25 | 219 |
| **C** | `live_ollama` | 48 | 118 | 26,058 | 10,497 | 12 | 12 | 0 | 0 | 0 | 16,322.80 | 16,664.04 | 234 |
| **D** | `live_ollama` | 48 | 118 | 26,088 | 10,174 | 11 | 11 | 0 | 0 | 0 | 16,350.88 | 16,703.92 | 171 |
| **E** | `live_ollama` | 48 | 130 | 28,625 | 11,853 | 10 | 10 | 0 | 0 | 0 | 18,527.53 | 18,914.16 | 171 |
| **Total (B–E)** | `live_ollama` | **192** | **418** | **93,732** | **38,710** | **44** | **44** | **0** | **0** | **11** | — | — | — |

### Key Empirical Findings From Real LLM Behavior

1. **Structured JSON Reliability vs Semantic Grounding:** Across all 418 live `qwen2.5:3b` calls under Ollama `format="json"` + Pydantic validation, **0 malformed JSON / schema errors** and **0 timeouts** occurred. However, the unverified model hallucinated non-existent observation/evidence IDs in **44 out of 418 calls (`10.5%` overall; `21.2%` of Config B calls)**.
2. **Real Error Distribution by Scenario:** Hallucinated evidence IDs occurred consistently in sparse/ambiguous/failed scenarios (`VB-02`, `VB-04`, `VB-09`, `VB-17`, `VB-18`, `VB-19`, `VB-20`, `VB-21`).
   - In **Config B** (no deterministic gate), those 11 hypothesis-generation errors triggered `11` logged Config B fallbacks (`fallback_used`), leaving unsupported claims unblocked; Config B even exhibited seed-dependent claim status variance on `VB-02` (seed `101` vs `202`).
   - In **Configs C, D, and E**, `VeritasOllamaAssistant` caught every hallucinated reference via strict subset validation against in-scope `observation_ids`, and the deterministic verifier (`ClaimVerificationEngine`) prevented fabricated references from ever escalating into `VERIFIED` findings (`unsupported_claim_rate = 0.0000` in D and E).
3. **Host Resource Footprint:** Mean Python client CPU time per scenario ranged from `3.91 ms` (Config A) to `65.10 ms` (Config E), because inference compute ran in the separate `ollama.exe` server process (`100% CPU` allocation reported by `ollama ps`, `2.2 GB` model working set), while system display/driver VRAM sampled via `nvidia-smi` stayed between `171–234 MiB` (`gpu_vram_used_mib_mean`: `199.1`, `173.5`, `171.0`, `171.0 MiB` for B–E).
4. **Live-Lab Verification (`exp_live_lab_v2`):** Executing live `qwen2.5:3b` against HTTP observations captured from `SyntheticLabHttpServer` succeeded cleanly in `22,769.223 ms` (`summarise_observations`) and `21,113.476 ms` (`generate_hypotheses`), documented in [live_lab_report.json](file:///d:/VAPT_PAPER/experiments/v2/live_lab/live_lab_report.json).

---

## 4. Separation From `v0.1.0` Stub Results

- `v0.1.0` (`veritas_ablation_v1`, `N=10`): `inference_modes_observed: ["seeded_local_ollama_stub"]`, zero real token generation, `mean_inference_latency_ms <= 6.2 ms`, preserved untouched in [config_summary.json](file:///d:/VAPT_PAPER/experiments/results/config_summary.json).
- `v0.2.0` (`veritas_ablation_v2`, `N=24`): `inference_modes_observed: ["live_ollama"]` for Configs B–E, real CPU/wall latency (`9.1 s` to `18.5 s` per scenario), real hallucination error trapping (`44` caught errors), stored cleanly in [config_summary.json](file:///d:/VAPT_PAPER/experiments/v2/results/config_summary.json).
