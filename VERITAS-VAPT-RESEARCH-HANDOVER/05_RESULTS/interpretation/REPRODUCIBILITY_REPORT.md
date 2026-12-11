# Reproducibility Report: VERITAS-VAPT Ablation Study (Configurations A–E)

**Experiment ID:** `veritas_ablation_v1`  
**Execution Date:** 2026-12-11  
**Configuration File:** [ablation_a_to_e.yaml](../experiments/configs/ablation_a_to_e.yaml)  
**Runner Entry Point:** [run_ablation_experiment.py](../scripts/run_ablation_experiment.py)

---

## 1. Environment, Hardware, and Runtime Disclosure

| Component | Exact Recorded Value |
| --- | --- |
| **Operating System** | Windows 11 (`Windows-11-10.0.26300-SP0`) |
| **CPU** | AMD64 Family 25 Model 80 Stepping 0, AuthenticAMD (16 logical CPUs) |
| **RAM / GPU** | 16 GB system RAM; NVIDIA GeForce RTX 3060 Laptop GPU (6144 MiB VRAM, driver `596.36`) |
| **Python Environment** | `D:\VAPT_PAPER\.venv\Scripts\python.exe` (`Python 3.14.6`, `pydantic 2.14.4`, `PyYAML 6.0.4`, `matplotlib 3.11.2`, `scipy 1.18.1`) |
| **Policy & Tool Versions** | `policy-v0.5.0`, `synthetic-http-probe` (`probe-v1.0.0`), `prompt-v0.5.0` |
| **Configured Local Model** | `qwen2.5:3b` via Ollama HTTP API (`http://127.0.0.1:11434`, `temperature = 0.3`, threshold `0.75`) |
| **Observed Inference Mode** | Config A: `none_baseline`; Configs B–E: **`seeded_local_ollama_stub`** |
| **Live Daemon Status** | `http://127.0.0.1:11434/api/tags` returned `ConnectionRefusedError [WinError 10061]`; therefore Configs B–E ran over loopback HTTP against `SeededLocalOllamaServer` using full `OllamaClient` + `VeritasOllamaAssistant` Pydantic validation and live `nvidia-smi` queries |
| **Benchmark & Repeats** | VERITAS-Bench `VB-01`–`VB-10` ($N = 10$ scenarios) × $R = 5$ seeds (`101, 202, 303, 404, 505`) × 5 configs = **250 raw runs** |

> [!NOTE]
> Because the live Ollama daemon was offline on `127.0.0.1:11434`, recorded LLM latencies (`94.38`–`222.92 ms/run`) and `gpu_vram_used_mib = 0.0` reflect loopback HTTP + `nvidia-smi` telemetry overhead under the seeded stub rather than `qwen2.5:3b` neural token-generation throughput. To reproduce with live local weights, start Ollama (`ollama run qwen2.5:3b`) and re-run `.\.venv\Scripts\python.exe scripts\run_ablation_experiment.py`.

---

## 2. Experimental Configurations

All configurations ran sequentially on identical manifests (`VB-01`–`VB-10`), target scopes, tool versions, `30.0 s` scenario time limits, and post-execution `GroundTruthLabel` evaluation rules without exposing ground-truth labels during execution:

- **Config A (`A: Rule/Scanner Baseline (No LLM)`):** Shallow single-rule pre-state observation scanner; no LLM, no deterministic verifier, no state reconciliation, no recovery.
- **Config B (`B: LLM Hypotheses Only (No Verification)`):** `VeritasOllamaAssistant.generate_hypotheses(...)` on pre-state observations; promotes claims whenever `model_confidence >= 0.75` without deterministic verification, state reconciliation, or recovery.
- **Config C (`C: LLM + Deterministic Verification`):** Config B + 9-check deterministic claim verifier and claim-specific proof obligations; no state reconciliation or recovery.
- **Config D (`D: LLM + Verification + State Reconciliation`):** Config C + property-level `StateReconciliationEngine`, post-change reassessment, and selective invalidation; no recovery.
- **Config E (`E: Complete System (+ Recovery)`):** Config D + dependency-aware `RecoveryEngine` bounded same-tool recovery.

---

## 3. Observed Results: Evidence Verification vs. Vulnerability Detection

Evidence verification metrics and underlying target vulnerability detection metrics are kept strictly separate. In accordance with Rule 6 (*missing evidence does not prove absence*), scenarios whose target status is epistemically undetermined (`VB-02`, `VB-04`, `VB-05`, `VB-08`, `VB-10`) are excluded from the confirmed-safe denominator and tracked separately under **Undetermined Falsely Promoted Rate**.

### 3.1 Evidence Lifecycle & Verification Metrics (`experiments/results/config_summary.json`)

| Config | Benchmark Exact Match [95% Cluster CI] | Unsupported Claim Rate (over Pred. Verified) [95% CI] | Evidence Coverage [95% CI] | Verification Precision | Verification Recall | Stale Decision Error Rate | Eligible Recovery Rate |
| --- | --- | --- | --- | --- | --- | --- | --- |
| **A** | `0.1000` [`0.0000`, `0.3000`] | `0.7778` [`0.5455`, `1.0000`] | `0.7000` [`0.4000`, `1.0000`] | `0.2222` | `0.6667` | `1.0000` | `0.0000` |
| **B** | `0.1000` [`0.0000`, `0.3000`] | `0.7674` [`0.4737`, `1.0000`] | `0.7000` [`0.4000`, `1.0000`] | `0.2326` | `0.6667` | `0.7333` | `0.0000` |
| **C** | `0.6000` [`0.3000`, `0.9000`] | `0.6000` [`0.2000`, `1.0000`] | `0.7000` [`0.4000`, `1.0000`] | `0.4000` | `0.6667` | `1.0000` | `0.0000` |
| **D** | `0.9000` [`0.7000`, `1.0000`] | `0.0000` [`0.0000`, `0.0000`] | `0.7000` [`0.4000`, `1.0000`] | `1.0000` | `0.6667` | `0.0000` | `0.0000` |
| **E** | **`1.0000`** [`1.0000`, `1.0000`] | **`0.0000`** [`0.0000`, `0.0000`] | **`0.8000`** [`0.5000`, `1.0000`] | **`1.0000`** | **`1.0000`** | **`0.0000`** | **`1.0000`** |

**Key Mechanistic Observation (Config C vs. Config D):**  
Deterministic verification alone (**Config C**) eliminates all static false-positive promotions (`VB-02`, `VB-03`, `VB-04`, `VB-08`, `VB-10`), lifting Benchmark Exact Match from `0.10` to `0.60`. However, because Config C lacks state reconciliation, claims verified prior to target changes (`VB-05`, `VB-06`, and `VB-07` secondary UI claim) remain `VERIFIED` after state updates (`stale_decision_rate = 1.00`, causing `3/5 = 0.60` of its post-run `VERIFIED` assertions to be unsupported). Adding property-level state reconciliation (**Config D**) drives both Stale Decision Error Rate and Unsupported Claim Rate to `0.0000`, while selective invalidation preserves unrelated verified claims (`VB-07` primary HSTS claim).

### 3.2 Vulnerability Detection & Operational Metrics (`experiments/results/config_summary.json`)

| Config | Confirmed Vuln Precision [95% CI] | Confirmed Vuln Recall [95% CI] | Undetermined Falsely Promoted Rate [95% CI] | E2E Completion Rate | Mean LLM Latency (ms) | Mean Total Runtime (ms) | Mean Process CPU (ms) | Manual Interventions / 10-Scenario Sweep |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| **A** | `0.5000` [`0.0000`, `1.0000`] | `0.6667` [`0.0000`, `1.0000`] | `0.8000` [`0.3333`, `1.0000`] | `1.0000` | `0.00` | `8.77` | `7.81` | `4.00` |
| **B** | `0.5000` [`0.0000`, `1.0000`] | `0.6667` [`0.0000`, `1.0000`] | `0.8800` [`0.7200`, `1.0000`] | `1.0000` | `94.38` | `295.68` | `39.69` | `4.00` |
| **C** | `0.6667` [`0.0000`, `1.0000`] | `0.6667` [`0.0000`, `1.0000`] | `0.2000` [`0.0000`, `0.6667`] | `1.0000` | `216.91` | `623.39` | `76.56` | `4.00` |
| **D** | `1.0000` [`1.0000`, `1.0000`] | `0.6667` [`0.0000`, `1.0000`] | `0.0000` [`0.0000`, `0.0000`] | `1.0000` | `212.12` | `621.77` | `83.75` | `1.00` |
| **E** | **`1.0000`** [`1.0000`, `1.0000`] | **`1.0000`** [`1.0000`, `1.0000`] | **`0.0000`** [`0.0000`, `0.0000`] | `1.0000` | `222.92` | `642.38` | `88.75` | **`0.00`** |

Within-scenario seed variance occurred exclusively in **Config B** (`VB-04` unsupported rate `SD = 0.4472`; `VB-07` `SD = 0.2236`; `VB-08` `SD = 0.5477`) due to `temperature = 0.3` confidence perturbations near `0.75`. Deterministic verification and downstream state/recovery layers (`C`, `D`, `E`) exhibited `SD = 0.0000` across all 5 seeds.

---

## 4. Visual Comparisons

### Figure 1: Evidence Lifecycle Reliability & 95% Scenario-Clustered Bootstrap CIs
![Reliability Ablation](../experiments/figures/fig1_reliability_ablation.png)

### Figure 2: Evidence Verification vs. Confirmed Vulnerability Detection
![Verification vs Detection](../experiments/figures/fig2_verification_vs_detection.png)

### Figure 3: Runtime Latency, Recovery Effectiveness, and Operator Triage Burden
![Latency and Recovery](../experiments/figures/fig3_latency_and_recovery.png)

---

## 5. Statistical Methodology and Results (`experiments/results/statistical_analysis.json`)

### 5.1 Unit of Independence & Distribution Inspection

Although $250$ raw runs were executed ($5 \text{ configs} \times 10 \text{ scenarios} \times 5 \text{ seeds}$), the $5$ seeded runs on a single scenario share the same scenario manifest and evidence structure and are **not independent observations**. Treating $50$ `(scenario, seed)` pairs per configuration as $n = 50$ would artificially inflate power by $5\times$. All hypothesis tests and confidence intervals therefore aggregate repeated runs **within each scenario first** (`scenario_summaries.csv`), enforcing **$N = 10$ independent scenarios** as the effective sample size.

Distribution inspection of scenario-level paired differences (`normality_assumption_plausible = false` across all comparisons; differences take discrete step values in `{0.0, 0.5, 1.0}` with `zero_ties` ranging from `1` to `9` out of `10`) ruled out parametric paired $t$-tests. We therefore apply:
1. **Cluster-Bootstrap 95% CIs** (`10,000` scenario resamples with `bootstrap_seed = 20261211`).
2. **Exact Paired Sign-Flip Permutation Test** (complete enumeration over $2^{10} = 1024$ sign assignments).
3. **Exact Wilcoxon Signed-Rank Test** (`zero_method="wilcox"`).
4. **Exact McNemar Binomial Test** on discordant scenario-level pass indicators.
5. **Holm–Bonferroni adjustment** across the 6 pre-planned pairwise comparisons within each metric family.

### 5.2 Selected Pairwise Test Summary ($N = 10$ Independent Scenarios)

| Metric | Comparison | Scenario Mean $\Delta$ | 95% Cluster Bootstrap CI | Exact Perm. $p$ | Holm-Adj. $p$ | Exact Wilcoxon $p$ | Exact McNemar $p$ |
| --- | --- | --- | --- | --- | --- | --- | --- |
| `benchmark_pass_rate` | **E vs A** | `+0.9000` | `[+0.7000, +1.0000]` | `0.003906` | `0.023438` | `0.003906` | `0.003906` |
| `benchmark_pass_rate` | **E vs B** | `+0.9000` | `[+0.7000, +1.0000]` | `0.003906` | `0.023438` | `0.003906` | `0.003906` |
| `benchmark_pass_rate` | **C vs B** | `+0.5000` | `[+0.2000, +0.8000]` | `0.062500` | `0.250000` | `0.062500` | `0.062500` |
| `benchmark_pass_rate` | **E vs C** | `+0.4000` | `[+0.1000, +0.7000]` | `0.125000` | `0.375000` | `0.125000` | `0.125000` |
| `benchmark_pass_rate` | **D vs C** | `+0.3000` | `[+0.0000, +0.6000]` | `0.250000` | `0.500000` | `0.250000` | `0.250000` |
| `benchmark_pass_rate` | **E vs D** | `+0.1000` | `[+0.0000, +0.3000]` | `1.000000` | `1.000000` | `1.000000` | `1.000000` |
| `unsupported_claim_rate` | **E vs B** | `-0.6500` | `[-0.8900, -0.3800]` | `0.007812` | `0.046875` | `0.007812` | — |
| `unsupported_claim_rate` | **E vs A** | `-0.6500` | `[-0.9000, -0.3500]` | `0.015625` | `0.078125` | `0.015625` | — |
| `unsupported_claim_rate` | **C vs B** | `-0.4000` | `[-0.7000, -0.0800]` | `0.062500` | `0.250000` | `0.062500` | — |
| `unsupported_claim_rate` | **E vs C** | `-0.2500` | `[-0.5000, +0.0000]` | `0.250000` | `0.750000` | `0.250000` | — |

*(Note: `statistical_analysis.json` averages per-scenario unsupported claim rates across all 10 scenarios, yielding `-0.6500` for E vs A/B, whereas `config_summary.json` reports the global ratio estimator over all predicted `VERIFIED` claims, `0.7778` for A and `0.7674` for B.)*

---

## 6. Limitations and Threats to Validity

1. **Simulated LLM Loopback Stub:** Because no live Ollama daemon was reachable on `127.0.0.1:11434`, Configs B–E measured stubbed structured JSON responses (`qwen2.5:3b` temperature perturbation model) rather than live quantized model hallucinations, multi-turn parsing failures, and GPU inference latencies. Re-running with live `qwen2.5:3b` weights is required before generalizing LLM latency or failure rates.
2. **Small Number of Scenarios ($N = 10$):** Under strict scenario-level pairing without sample inflation, the full system (`E`) significantly outperforms baselines (`A`, `B`; Holm $p = 0.0234$) on Benchmark Exact Match and reduces unsupported claims vs. `B` (Holm $p = 0.0469$), whereas intermediate ablation steps targeting narrow scenario subsets (`E vs D` differs only on `VB-09`, $n_{\text{discordant}} = 1$; `D vs C` differs on the 3 state-transition scenarios) lack statistical power at $\alpha = 0.05$ after Holm correction. Expanding VERITAS-Bench with additional independent multi-state and multi-failure scenarios is future work.
3. **Synthetic Harness Observations:** Observations derive from deterministic scenario manifests rather than live HTTP requests against containerized vulnerable web targets.
