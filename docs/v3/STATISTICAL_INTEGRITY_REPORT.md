# Statistical Integrity Report (`v0.3.0`)

**Status:** **COMPLETED** (Full audit of `v0.2.0` statistical calculations, tests, CIs, multiplicity adjustments, and metric definitions without modifying original `v0.2.0` outputs)  
**Audited Code & Artifacts:** [stats.py](file:///d:/VAPT_PAPER/src/veritas/eval/stats.py), [metrics.py](file:///d:/VAPT_PAPER/src/veritas/eval/metrics.py), [config_summary.json](file:///d:/VAPT_PAPER/experiments/v2/results/config_summary.json), [scenario_summaries.csv](file:///d:/VAPT_PAPER/experiments/v2/results/scenario_summaries.csv), [statistical_analysis.json](file:///d:/VAPT_PAPER/experiments/v2/results/statistical_analysis.json)

---

## 1. Scenario-Level Independence & Clustering Verification

- **Unit of Independence:** Individual VERITAS-Bench scenario (`N = 24`, `VB-01`–`VB-24`).
- **Repeated Seeds Handling (`R = 2`, seeds `[101, 202]`):** `summarize_by_scenario` collapses each `(config_id, scenario_id)` cell to a single scenario cluster mean **before** paired differencing `d_i = mean(B, i) - mean(A, i)` (`stats.py#L143-L183`). Repeated runs are never treated as `N = 48` independent samples.
- **Cosmetic Metadata Bug Confirmed Non-Computational:** [statistical_analysis.json](file:///d:/VAPT_PAPER/experiments/v2/results/statistical_analysis.json#L3) prints the literal string `"VERITAS-Bench scenario (N=10)..."` inside `unit_of_independence` (and `stats.py#L110` references `"small N=10"`). Code inspection confirms `n_scenarios = len(config.benchmark.scenario_ids) = 24` drives every bootstrap resample, permutation distribution, Wilcoxon signed-rank test, and McNemar binomial calculation.

---

## 2. Mathematical Proof of Confirmatory vs. Exploratory Boundaries (`D vs C` & `E vs D`)

For paired benchmark exact match (`N = 24`), recalculation directly from [scenario_summaries.csv](file:///d:/VAPT_PAPER/experiments/v2/results/scenario_summaries.csv) confirms the exact discordant scenario sets:

| Comparison | Mean Delta (`B - A`) | 95% Cluster-Bootstrap CI | Discordant Count `k` (`b / c`) | Exact Discordant Scenarios | Raw Exact 2-Sided `p` | Holm-Adjusted `p` (`m = 6`) | Evidentiary Classification |
|---|---:|---|---:|---|---:|---:|---|
| **`E vs A`** | `+0.9583` | `[+0.8750, +1.0000]` | `23 (23 / 0)` | All except `VB-01` | `0.000050` | **`0.000300`** | **Confirmatory (Significant)** |
| **`E vs B`** | `+0.9583` | `[+0.8750, +1.0000]` | `23 (23 / 0)` | All except `VB-01` | `0.000050` | **`0.000300`** | **Confirmatory (Significant)** |
| **`E vs C`** | `+0.5000` | `[+0.2917, +0.7083]` | `12 (12 / 0)` | `VB-05,06,07,09,15–21,24` | `0.000488` | **`0.001953`** | **Confirmatory (Significant)** |
| **`C vs B`** | `+0.4583` | `[+0.2500, +0.6667]` | `11 (11 / 0)` | `VB-02–04,08,10–14,22,23` | `0.000977` | **`0.002930`** | **Confirmatory (Significant)** |
| **`D vs C`** | `+0.2500` | `[+0.0833, +0.4167]` | **`6 (6 / 0)`** | `VB-05,06,07,15,16,24` | `0.031250` | **`0.062500`** | **Exploratory (Marginally Underpowered after Holm)** |
| **`E vs D`** | `+0.2500` | `[+0.0833, +0.4167]` | **`6 (6 / 0)`** | `VB-09,17,18,19,20,21` | `0.031250` | **`0.062500`** | **Exploratory (Marginally Underpowered after Holm)** |

**Why `Holm p = 0.0625` is mathematically inevitable at `k = 6`:**
1. In an exact two-sided paired sign-flip test (or Wilcoxon signed-rank / McNemar exact binomial test) with `k = 6` non-zero discordant scenarios, even a `6–0` unanimous directional improvement achieves `p_min = 2 * (1/2)^6 = 0.03125`.
2. Within the `m = 6` family under Holm step-down correction, `D vs C` and `E vs D` share ranks `5` and `6` (multipliers `2` and `1`, monotonic step-down max `= max(p_5 * 2, p_6 * 1) = 0.0625`).
3. Consequently, **VERITAS-VAPT does NOT claim isolated Holm-corrected statistical significance (`alpha = 0.05`) for `D vs C` or `E vs D`** in `v0.2.0`; they are reported honestly as consistent unidirectional exploratory gains (`+25.0 pp`, `6/0` discordant pairs, bootstrap CI excluding `0`, raw `p = 0.03125`), while confirmatory statistical significance rests strictly on `C vs B`, `E vs C`, `E vs A`, and `E vs B`.

---

## 3. Pooled Ratio vs. Unweighted Scenario Average & Conditional Metrics Audit

Audit of [metrics.py](file:///d:/VAPT_PAPER/src/veritas/eval/metrics.py) vs [stats.py](file:///d:/VAPT_PAPER/src/veritas/eval/stats.py) identifies three essential methodological distinctions:

1. **Two Distinct `Unsupported Claim Rate` Definitions (Must Never Be Conflated):**
   - **Pooled FDR (`unsupported_claim_rate_over_predicted` in `config_summary.json`):** `sum(FP_verified) / sum(Pred_verified)` (`A=0.7778`, `B=0.7949`, `C=0.5556`, `D=0.0000`, `E=0.0000`). Scenarios with `0` predicted `VERIFIED` claims contribute `0` to numerator and denominator.
   - **Pooled Over Non-Verified Ground Truth (`unsupported_claim_rate_over_non_verified_gt`):** `sum(FP_verified) / sum(GT != VERIFIED)` (`A=0.7000`, `B=0.7750`, `C=0.2500`, `D=0.0000`, `E=0.0000`), measuring escalation errors relative to every non-verified claim in the benchmark.
   - **Unweighted Scenario Mean (`unsupported_claim_rate_mean` in `scenario_summaries.csv`, used by `stats.py`):** Assigns `0.0` unsupported rate to runs that abstain safely (`0` predicted `VERIFIED`), averaging equally over all `24` scenarios (`A=0.5208`, `B=0.6042`, `C=0.1458`, `D=0.0000`, `E=0.0000`). Both pooled ratios (`config_summary.json`) and scenario-mean tests (`statistical_analysis.json`) are internally consistent under their documented formulas.
2. **Verification vs. Vulnerability Detection Separation (`Rule 6` Enforced):**
   - `verification_precision` / `verification_recall` evaluate epistemic claim correctness over all `N = 24` scenarios (`A=0.2222 / 0.6667`, `B=0.2051 / 0.6667`, `C=0.4444 / 0.6667`, `D=1.0000 / 0.6667`, `E=1.0000 / 1.0000`).
   - `vuln_detection_precision` / `vuln_detection_recall` restrict strictly to confirmed `PRIMARY_VULN_TRUTH in {"VULNERABLE", "SAFE"}` (`D: 1.0000 / 0.6667`, `E: 1.0000 / 1.0000`), while `undetermined_promoted_rate` tracks overclaiming on `UNDETERMINED` scenarios (`A=0.6000`, `B=0.7667`, `C=0.1333`, `D=0.0000`, `E=0.0000`).
3. **Metrics Without Formal Paired Hypothesis Tests in `stats.py`:**
   - `verification_precision`, `verification_recall`, `vuln_detection_precision`, `vuln_detection_recall`, `stale_decision_rate`, and `recovery_success_rate` are reported with **10,000-resample scenario-cluster bootstrap 95% CIs**, but do not run Holm-corrected p-values because several conditional denominators (`TP+FP == 0` when abstaining or `recovery_events` present on only `3` scenarios) leave too few defined paired clusters for meaningful paired rank tests.
