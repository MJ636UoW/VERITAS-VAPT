# VERITAS-VAPT Isolated Ground-Truth Evaluation Package (`v0.1.0`)

**Package:** `veritas-vapt-eval-v0.1.0`  
**Data License:** `CC-BY-4.0` ([LICENSE-DATA](LICENSE-DATA))  
**Code License:** `MIT` ([LICENSE](LICENSE))

This package contains **post-execution evaluation labels and aggregate benchmark results** for VERITAS-Bench (`VB-01`–`VB-10`). It is intentionally separated from `veritas-vapt-dataset-v0.1.0` so that AI agents or baseline tools reading the public dataset package cannot access `expected_*` oracle fields during execution.

## Contents

- `ground_truth/VB-01.json` .. `VB-10.json`: Canonical `GroundTruthLabel` files.
- `ground_truth/ground_truth_labels.jsonl` & `ground_truth_labels.parquet`: Unified oracle tables including separated underlying target truth (`confirmed_vuln_truth`: `VULNERABLE`, `SAFE`, `UNDETERMINED`).
- `results/run_metrics.parquet`: Per-run evaluated verification metrics, separated vulnerability detection metrics, and operational costs across `250` runs.
- `results/scenario_summaries.parquet`: Per-scenario (`N = 10`) clustered summaries aggregating the 5 random seeds per configuration.
- `results/config_summary.json`: Configuration-level estimates with 95% scenario-clustered bootstrap CIs.
- `results/statistical_analysis.json`: Distribution checks, exact paired sign-flip permutation tests, exact Wilcoxon signed-rank tests, exact McNemar tests, and Holm-adjusted p-values.
- `figures/*.png`: Ablation visualizations generated via Matplotlib.
