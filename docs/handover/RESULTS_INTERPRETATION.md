# Results Interpretation (`veritas_ablation_v1`)

This interpretation covers the `250` runs stored in `experiments/results/` (`config_summary.json`, `scenario_summaries.csv`, `statistical_analysis.json`).

---

## 1. Summary of Observed Outcomes (Configs A–E)

1. **Shallow Baselines Overclaim Heavily on Incomplete/Invalid Evidence (`Config A` & `Config B`):**
   - **Config A (Rule/Scanner Baseline):** Exact benchmark match `0.1000` (`[0.00, 0.30]`), unsupported claim rate `0.7778` (`[0.5455, 1.00]`), and `0.8000` (`[0.3333, 1.00]`) of epistemically undetermined scenarios falsely promoted as verified/vulnerable. It fails on contradictory evidence (`VB-03`), cross-asset binding (`VB-04`), state invalidation/patching (`VB-05`, `VB-06`, `VB-07_ui`), payload tampering (`VB-08`), recovery (`VB-09`), and unsupported classes (`VB-10`).
   - **Config B (LLM Hypotheses Only, Threshold `0.75`):** Exact benchmark match `0.1000` (`[0.00, 0.30]`) and unsupported claim rate `0.7674` (`[0.4737, 1.00]`), exhibiting non-zero within-scenario seed variance (`VB-04 SD = 0.4472`, `VB-07 SD = 0.2236`, `VB-08 SD = 0.5477`) purely from stochastic `model_confidence` drift around `0.75`.

2. **Deterministic Verification Alone (`Config C`) Eliminates Static Errors but Fails Post-State Drift:**
   - Exact benchmark match improves from `0.1000` to `0.6000` (`[0.30, 0.90]`), eliminating false promotions on missing, contradictory, wrong-asset, tampered, and unregistered scenarios (`VB-02, 03, 04, 08, 10`).
   - **Critical Negative Finding:** Config C's post-run unsupported claim rate remains `0.6000` (`3/5` `VERIFIED` claims unsupported) and stale decision error rate remains `1.0000` because pre-change `VERIFIED` claims (`VB-05`, `VB-06`, `VB-07_ui`) are never invalidated after target state transitions.

3. **Property-Level State Reconciliation (`Config D`) Resolves Stale & Patched Claims Selectively:**
   - Benchmark exact match rises to `0.9000` (`[0.70, 1.00]`); stale decision error rate and unsupported claim rate both drop to `0.0000` (`[0.00, 0.00]`); confirmed vulnerability detection precision hits `1.0000` while selectively preserving the unaffected `clm_vb07_auth` claim on `VB-07` (`ui.theme` UI update). Only `VB-09` (failed probe) remains unresolved (`manual_interventions = 1.00/sweep`, `recovery = 0.0000`).

4. **Complete System with Dependency-Aware Recovery (`Config E`) Reaches `1.0000` on Synthetic Suite:**
   - Bounded same-tool recovery resolves `VB-09`, raising eligible recovery rate to `1.0000`, evidence coverage from `0.7000` to `0.8000` (`[0.50, 1.00]`), confirmed vulnerability detection recall from `0.6667` to `1.0000`, and exact benchmark match to `1.0000`, with `0.00` manual triage required.

---

## 2. Statistical Nuance (Clustered $N = 10$ vs. Repeated Seeds)

- Repeating 5 random seeds yields $250$ raw rows, **not** $n = 50$ independent observations per config. All hypothesis tests aggregate repeated seeds per scenario first ($N = 10$ independent scenarios).
- Because scenario differences are discrete/non-normal (`normality_assumption_plausible = false` across all comparisons), exact sign-flip permutation (`2^10 = 1024`), exact Wilcoxon signed-rank, exact McNemar, and Holm adjustments were used:
  - **Statistically Significant (Holm-corrected):** `benchmark_pass_rate` for **E vs A** and **E vs B** (`mean_diff = +0.9000`, 95% CI `[+0.70, +1.00]`, exact permutation `p = 0.003906`, Holm `p = 0.023438`); per-scenario `unsupported_claim_rate` for **E vs B** (`mean_diff = -0.6500`, Holm `p = 0.046875`).
  - **Underpowered at $N = 10$ (Interpret Caution):** Incremental differences **C vs B** (`+0.5000`, Holm `p = 0.25`), **E vs C** (`+0.4000`, Holm `p = 0.375`), **D vs C** (`+0.3000`, Holm `p = 0.50`), and **E vs D** (`+0.1000`, $1$ discordant scenario `VB-09`, `p = 1.00`) reflect deterministic architectural behavior on targeted failure scenarios but cannot claim standalone frequentist significance without more scenarios.

---

## 3. Scope Guard Against Over-Interpretation

- Results strictly demonstrate **logical/lifecycle behavior under controlled synthetic manifests and `seeded_local_ollama_stub`**.
- Latency (`212`–`223 ms/run` in C–E) reflects loopback HTTP + `nvidia-smi` subprocess overhead, **not** GPU LLM decoding speed.
