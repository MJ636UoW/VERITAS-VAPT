# Priority 4 Validation — Statistical Reanalysis (`veritas_ablation_v2`, `N=24`)

**Status:** **Completed**  
**Raw Source:** [raw_runs.jsonl](file:///d:/VAPT_PAPER/experiments/v2/results/raw_runs.jsonl) (`240` run records = `5` configs x `24` scenarios x `2` seeds)  
**Processed Outputs:** [config_summary.json](file:///d:/VAPT_PAPER/experiments/v2/results/config_summary.json), [scenario_summaries.csv](file:///d:/VAPT_PAPER/experiments/v2/results/scenario_summaries.csv), [statistical_analysis.json](file:///d:/VAPT_PAPER/experiments/v2/results/statistical_analysis.json)

---

## 1. Raw-to-Aggregate Recalculation Verification

Independent recalculation via `evaluate_run_metrics` + `aggregate_config_metrics` across all `240` records in `raw_runs.jsonl` matched every aggregate point estimate across Configs A–E with **zero discrepancies** (`RECALC_EXACT_MATCH: True`, empty mismatch list).

*(Transparent metadata note: [statistical_analysis.json](file:///d:/VAPT_PAPER/experiments/v2/results/statistical_analysis.json#L3) contains a static string `"VERITAS-Bench scenario (N=10)"` inside `unit_of_independence` carried over from `src/veritas/eval/stats.py`; all computed fields and `n_scenarios` reflect the actual `N=24` scenarios.)*

---

## 2. Pooled Ratio Estimates vs Scenario-Level Unweighted Averages

As required by Priority 4, **pooled cluster-bootstrap ratios** (`sum(num) / sum(den)` in `config_summary.json`, matching `METRIC_DEFINITION_AUDIT.md`) are separated from **unweighted scenario-level means** (computed across the `N=24` clusters in `scenario_summaries.csv` and used as the paired unit in `statistical_analysis.json`).

| Config | Benchmark Exact Match (Pooled = Scenario Mean) | Unsupported Claim Rate (Pooled: `unsup / pred_ver`) | Unsupported Claim Rate (`unsup / non_ver_gt`) | Unsupported Claim Rate (Scenario Mean, 0 if no `VERIFIED` pred) | Verification Precision (Pooled) | Verification Precision (Scenario Mean, defined subsets `n`) | Evidence Coverage (Pooled = Scenario Mean) | Manual Interventions (Mean / Sweep of 24; Mean / Scenario) |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| **A** | `0.0417` `[0.0000, 0.1250]` | `0.7778` `[0.5833, 0.9474]` | `0.7000` `[0.4762, 0.8947]` | `0.5208` | `0.2222` `[0.0556, 0.4211]` | `0.2188` (`n=16`) | `0.6458` `[0.4583, 0.8333]` | `12.0` / sweep (`0.5000` / scen) |
| **B** | `0.0417` `[0.0000, 0.1250]` | `0.7949` `[0.6000, 0.9524]` | `0.7750` `[0.5789, 0.9412]` | `0.6042` | `0.2051` `[0.0476, 0.4091]` | `0.2105` (`n=19`) | `0.6458` `[0.4583, 0.8333]` | `12.0` / sweep (`0.5000` / scen) |
| **C** | `0.5000` `[0.2917, 0.7083]` | `0.5556` `[0.1667, 0.8750]` | `0.2500` `[0.0500, 0.4706]` | `0.1458` | `0.4444` `[0.1250, 0.8333]` | `0.5000` (`n=7`) | `0.6458` `[0.4583, 0.8333]` | `12.0` / sweep (`0.5000` / scen) |
| **D** | `0.7500` `[0.5833, 0.9167]` | `0.0000` `[0.0000, 0.0000]` | `0.0000` `[0.0000, 0.0000]` | `0.0000` | `1.0000` `[1.0000, 1.0000]` | `1.0000` (`n=4`) | `0.6458` `[0.4583, 0.8333]` | `6.0` / sweep (`0.2500` / scen) |
| **E** | `1.0000` `[1.0000, 1.0000]` | `0.0000` `[0.0000, 0.0000]` | `0.0000` `[0.0000, 0.0000]` | `0.0000` | `1.0000` `[1.0000, 1.0000]` | `1.0000` (`n=6`) | `0.7292` `[0.5417, 0.8958]` | `2.0` / sweep (`0.0833` / scen) |

### Why Pooled Ratio and Scenario Mean Differ on Config C Unsupported Claim Rate

In Config C, only `7` of `24` scenarios produced any `VERIFIED` predictions (`4` correct scenarios `VB-01, VB-10, VB-11, VB-24` plus `3` stale/state-drift scenarios `VB-05, VB-15, VB-16` plus partial counts giving pooled `5/9 = 0.5556`, vs averaging `0.0` across all `17` abstaining scenarios yielding scenario-mean `0.1458`). Reporting **both** prevents selective framing:
- **Over non-verified GT claims** (`unsupported_claim_rate_over_non_verified_gt`): Config C reduces unsupported promotions from `77.5%` (B) to `25.0%`, and Configs D/E reduce it to `0.0%`.
- **Over predicted `VERIFIED` claims** (`1 - verification_precision`): Whenever Config C predicts `VERIFIED` without state reconciliation, `55.6%` of its `VERIFIED` labels remain invalid under stale states; adding State Reconciliation (Config D) drives this to `0.0%`.

### Separated Vulnerability Detection & Secondary Lifecycle Metrics

| Config | Verification Recall | Stale Decision Error Rate | Eligible Recovery Rate (`2/3` max by design) | Vuln Detection Precision | Vuln Detection Recall | Undetermined Promoted Rate |
|---|---:|---:|---:|---:|---:|---:|
| **A** | `0.6667` | `1.0000` | `0.0000` | `0.5714` | `0.6667` | `0.6000` |
| **B** | `0.6667` | `0.8000` | `0.0000` | `0.5714` | `0.6667` | `0.7667` |
| **C** | `0.6667` | `1.0000` | `0.0000` | `0.8000` | `0.6667` | `0.1333` |
| **D** | `0.6667` | `0.0000` | `0.0000` | `1.0000` | `0.6667` | `0.0000` |
| **E** | `1.0000` | `0.0000` | `0.6667` `[0.0, 1.0]` | `1.0000` | `1.0000` | `0.0000` |

Note on Config E recovery (`0.6667`): Out of `3` eligible recovery scenarios (`VB-09`, `VB-17`, `VB-20`), Config E recovers evidence and passes benchmark ground truth in `VB-09` and `VB-20` (`2/3`), while `VB-17` intentionally exercises deterministic bounded retry exhaustion yielding `RECOVERY_FAILED` (`eligible_recovery_succeeded = 0` for `VB-17`, matching `ground_truth`).

---

## 3. Distribution Diagnostics & Clustered Paired Hypothesis Tests (`N=24` Scenarios)

All hypothesis tests operate on the `N=24` scenario-level averages (`R=2` seeds collapsed per scenario before differencing) so seeds are never treated as independent replicates. Shapiro-Wilk tests confirmed strong non-normality (`W <= 0.734`, `p <= 0.000029` wherever non-degenerate), requiring nonparametric sign-flip permutation, Wilcoxon signed-rank, exact McNemar binomial tests, and Holm step-down multiplicity correction across the 6 planned comparisons per metric family.

| Metric Family | Comparison | Non-Zero Discordant Scenarios (`N=24`) | Mean Delta (`B - A`) | Cluster-Bootstrap 95% CI | Exact / MC Perm. `p` | Wilcoxon `p` | McNemar `p` | Holm-Adjusted `p` | Holm `alpha=0.05` Result |
|---|---|---:|---:|---|---:|---:|---:|---:|---|
| **Benchmark Exact Match** | **E vs A** | 23 (`b=23, c=0`) | `+0.9583` | `[+0.8750, +1.0000]` | `0.000050` | `0.000000` | `0.000000` | `0.000300` | **Significant** |
| **Benchmark Exact Match** | **E vs B** | 23 (`b=23, c=0`) | `+0.9583` | `[+0.8750, +1.0000]` | `0.000050` | `0.000000` | `0.000000` | `0.000300` | **Significant** |
| **Benchmark Exact Match** | **E vs C** | 12 (`b=12, c=0`) | `+0.5000` | `[+0.2917, +0.7083]` | `0.000488` | `0.000488` | `0.000488` | `0.001953` | **Significant** |
| **Benchmark Exact Match** | **C vs B** | 11 (`b=11, c=0`) | `+0.4583` | `[+0.2500, +0.6667]` | `0.000977` | `0.000977` | `0.000977` | `0.002930` | **Significant** |
| **Benchmark Exact Match** | **D vs C** | 6 (`b=6, c=0`) | `+0.2500` | `[+0.0833, +0.4167]` | `0.031250` | `0.031250` | `0.031250` | `0.062500` | **Not significant** (after Holm) |
| **Benchmark Exact Match** | **E vs D** | 6 (`b=6, c=0`) | `+0.2500` | `[+0.0833, +0.4167]` | `0.031250` | `0.031250` | `0.031250` | `0.062500` | **Not significant** (after Holm) |
| **Unsupported Claim Rate** | **E vs B** | 15 | `-0.6042` | `[-0.7917, -0.4167]` | `0.000061` | `0.000061` | — | `0.000366` | **Significant** |
| **Unsupported Claim Rate** | **E vs A** | 13 | `-0.5208` | `[-0.7083, -0.3333]` | `0.000244` | `0.000244` | — | `0.001221` | **Significant** |
| **Unsupported Claim Rate** | **C vs B** | 13 | `-0.4583` | `[-0.6667, -0.2500]` | `0.000732` | `0.000732` | — | `0.002930` | **Significant** |
| **Unsupported Claim Rate** | **D vs C** | 4 | `-0.1458` | `[-0.2917, -0.0417]` | `0.125000` | `0.125000` | — | `0.375000` | **Not significant** |
| **Unsupported Claim Rate** | **E vs C** | 4 | `-0.1458` | `[-0.2917, -0.0208]` | `0.125000` | `0.125000` | — | `0.375000` | **Not significant** |
| **Unsupported Claim Rate** | **E vs D** | 0 | `0.0000` | `[0.0000, 0.0000]` | `1.000000` | — | — | `1.000000` | **No difference** |
| **Evidence Coverage** | **E vs A/B/C/D** | 2 | `+0.0833` | `[0.0000, +0.2083]` | `0.500000` | `0.500000` | — | `1.000000` | **Not significant** |
| **Manual Interventions** | **E vs A/B/C** | 10 | `-0.4167` | `[-0.6250, -0.2083]` | `0.001953` | `0.001953` | — | `0.011719` | **Significant** |
| **Manual Interventions** | **D vs C** | 6 | `-0.2500` | `[-0.4167, -0.0833]` | `0.031250` | `0.031250` | — | `0.093750` | **Not significant** (after Holm) |
| **Manual Interventions** | **E vs D** | 4 | `-0.1667` | `[-0.3333, -0.0417]` | `0.125000` | `0.125000` | — | `0.250000` | **Not significant** |

---

## 4. Honest Statistical Interpretation & Power Constraints

1. **Supported Claims:** Replacing unverified heuristics / unconstrained LLM hypotheses with deterministic claim verification (`C vs B`, `E vs A`, `E vs B`, `E vs C`) yields **statistically significant** gains in benchmark exact match (`+45.8` to `+95.8` pp, Holm `p <= 0.0029`) and **statistically significant** reductions in unsupported vulnerability claims (`-45.8` to `-60.4` pp scenario mean, Holm `p <= 0.0029`) plus lower manual intervention burden (`E vs A/B/C`: `-0.4167` / scenario, Holm `p = 0.0117`).
2. **Non-Significant / Marginally Powered Stepwise Increments (Retained Honestly):**
   - Stepwise increments `D vs C` (state reconciliation alone across `6` discordant state-change scenarios) and `E vs D` (recovery engine across `6` discordant failure/recovery scenarios) are unidirectional (`mean delta = +0.2500`, `6/0` discordant pairs, exact unadjusted `p = 0.03125`, bootstrap 95% CI `[+0.0833, +0.4167]`), **but fail to cross `alpha = 0.05` after Holm step-down multiplicity correction (`Holm p = 0.0625`)** because 2-sided exact sign-flip power with `k = 6` discordant scenarios bottoms out at `2 * (1/2)^6 = 0.03125`, and multiplying by the `2`-remaining family rank yields `0.0625`.
   - `evidence_coverage` differences (`+8.3` pp in Config E from `2` recovery scenarios `VB-09` and `VB-20`) are **non-significant (`Holm p = 1.0`)**.
   - **Rule Compliance:** These non-significant Holm tests are retained in full. Achieving `Holm p < 0.05` specifically for the isolated `D vs C` or `E vs D` component increment requires at least `7` discordant scenarios within those specialized sub-slices (`2 * 0.5^7 * 2 = 0.03125 < 0.05`).
