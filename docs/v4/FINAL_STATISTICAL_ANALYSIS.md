# Final Statistical Analysis (`v0.4`, Phase 10)

**Recalculation Source:** [scripts/generate_v4_analysis_and_artifacts.py](file:///d:/VAPT_PAPER/scripts/generate_v4_analysis_and_artifacts.py)  
**Primary Raw Outputs:** [paired_comparisons.csv](file:///d:/VAPT_PAPER/experiments/v4/analysis/paired_comparisons.csv), [confidence_intervals.csv](file:///d:/VAPT_PAPER/experiments/v4/analysis/confidence_intervals.csv), [table_v4_1_fair_baseline_comparison.csv](file:///d:/VAPT_PAPER/experiments/v4/analysis/table_v4_1_fair_baseline_comparison.csv)

---

## 1. Fair Baseline Comparison Results (`N=24` Scenarios, 48 Runs/Config)

| Series & Config | Metric 1 (Full Match) | Metric 2 (Claim Status) | Strict Operational Success | Pooled Unsupported FDR | Mean Runtime (ms) |
|---|---:|---:|---:|---:|---:|
| `qwen2.5:3b` **A** (Scanner) | `0.0417` (`2/48`) | `0.3750` (`18/48`) | `0.3750` (`18/48`) | `0.7778` | `4.32` |
| `qwen2.5:3b` **B** (LLM Only) | `0.0417` (`2/48`) | `0.2292` (`11/48`) | `0.2292` (`11/48`) | `0.7949` | `9,291.25` |
| `qwen2.5:3b` **C** (+ Verifier) | `0.5000` (`24/48`) | `0.7500` (`36/48`) | `0.7500` (`36/48`) | `0.5556` | `16,664.04` |
| `qwen2.5:3b` **D** (+ State) | `0.7500` (`36/48`) | `0.9167` (`44/48`) | `0.9167` (`44/48`) | `0.0000` | `16,703.92` |
| `qwen2.5:3b` **E** (Full + LLM) | `1.0000` (`48/48`) | `1.0000` (`48/48`) | `1.0000` (`48/48`) | `0.0000` | `18,914.16` |
| `llama3.2:1b` **B** (LLM Only) | `0.0208` (`1/48`) | `0.2500` (`12/48`) | `0.2500` (`12/48`) | `0.8824` | `8,110.40` |
| `llama3.2:1b` **E** (Full + LLM) | `1.0000` (`48/48`) | `1.0000` (`48/48`) | **`0.9792` (`47/48`)** | `0.0000` | `68,151.86`* |
| `v0.4` **F** (Det-Only VERITAS) | `1.0000` (`48/48`) | `1.0000` (`48/48`) | `1.0000` (`48/48`) | `0.0000` | `10.29` |

*\*Notice on Strict Operational Success:* `llama3.2:1b` Config E run `(VB-15, seed 202)` timed out / stalled (`total_runtime_ms = 2,286,927.06 ms`, `workflow_completed = False`). Retaining timeout runs in the denominator drops `llama3.2:1b` Config E strictly below Config F (`0.9792` vs `1.0000`).

---

## 2. Scenario-Clustered Paired Tests (`N=24` Independent Clusters)

- **Test Precision Note:** Comparisons with `k <= 16` non-zero discordant scenarios use **exact exhaustive sign-flip enumeration (`2^k`)**; comparisons with `k > 16` use **20,000-draw Monte Carlo randomization** (reported explicitly in `test_method`).

| Pairwise Comparison | Metric 1 Delta `[95% CI]` | M1 `p_raw` / `Holm p` | Metric 2 Delta `[95% CI]` | M2 `p_raw` / `Holm p` | Classification |
|---|---:|---:|---:|---:|---|
| **`E vs A` (`qwen`)** | `+0.9583` `[0.8750, 1.0000]` | `0.00005` / **`0.00030`** (`MC`) | `+0.6250` `[0.4167, 0.7917]` | `0.000061` / **`0.000305`** (`2^15`) | Confirmatory |
| **`E vs B` (`qwen`)** | `+0.9583` `[0.8750, 1.0000]` | `0.00005` / **`0.00030`** (`MC`) | `+0.7708` `[0.6042, 0.9167]` | `0.00005` / **`0.00030`** (`MC`) | Confirmatory |
| **`E vs C` (`qwen`)** | `+0.5000` `[0.2917, 0.7083]` | `0.000488` / **`0.001952`** (`2^12`) | `+0.2500` `[0.0833, 0.4167]` | `0.03125` / **`0.09375`** (`2^6`) | M1 Confirmatory / M2 Exploratory |
| **`C vs B` (`qwen`)** | `+0.4583` `[0.2500, 0.6667]` | `0.000977` / **`0.002931`** (`2^11`) | `+0.5208` `[0.3333, 0.7083]` | `0.000244` / **`0.000976`** (`2^13`) | Confirmatory |
| **`D vs C` (`qwen`)** | `+0.2500` `[0.0833, 0.4167]` | `0.03125` / **`0.0625`** (`2^6`) | `+0.1667` `[0.0417, 0.3333]` | `0.125` / **`0.250`** (`2^4`) | Exploratory (Non-sig Holm) |
| **`E vs D` (`qwen`)** | `+0.2500` `[0.0833, 0.4167]` | `0.03125` / **`0.0625`** (`2^6`) | `+0.0833` `[0.0000, 0.2083]` | `0.500` / **`0.500`** (`2^2`) | Exploratory (Non-sig Holm) |
| **`E vs F` (LLM vs Det)** | **`0.0000`** `[0.0000, 0.0000]` | **`1.0000`** (`k=0`) | **`0.0000`** `[0.0000, 0.0000]` | **`1.0000`** (`k=0`) | Exact Null Difference |
| **`E(llama) vs F` Strict Op** | — | — | `-0.0208` `[-0.0625, 0.0000]` (`Strict`) | `1.0000` (`2^1`) | Operational Overhead Penalty |

---

## 3. Degenerate Bootstrap CI & External Validity Warning

Cluster-bootstrap 95% confidence intervals equal `[1.0000, 1.0000]` for Configs `E` and `F` (`confidence_intervals.csv`, `degenerate_zero_width_ci = 1`). On a modest `N=24` synthetic benchmark where deterministic rules pass `24/24` scenarios by design, a `[1.0, 1.0]` interval reflects zero within-sample variance — **not** a bound on real-world generalization, as demonstrated immediately by `1/8` mismatch (`MUT-03`) on external OWASP Mutillidae II.
