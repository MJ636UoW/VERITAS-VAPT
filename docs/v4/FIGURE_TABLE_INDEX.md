# Figure and Table Index (`v0.4-final-validation`)

All **15 publication tables** (`09_TABLES/{CSV,LATEX}/`) and **17 publication figures** (`10_FIGURES/{PDF,PNG}/`) were generated deterministically by [generate_v4_analysis_and_artifacts.py](file:///d:/VAPT_PAPER/scripts/generate_v4_analysis_and_artifacts.py) and [generate_v4_figures.py](file:///d:/VAPT_PAPER/scripts/generate_v4_figures.py) from raw experimental records. Full captions, numerators/denominators, and provenance metadata reside in `09_TABLES/table_catalog_metadata.json` and `10_FIGURES/figure_catalog_metadata.json`.

## 1. Publication Tables (`table_01`–`table_15`)

| # | Title | CSV File | LaTeX File | Primary Data Origin |
|---:|---|---|---|---|
| 1 | Framework Components and Responsibilities | `table_01_framework_components.csv` | `table_01_framework_components.tex` | `src/veritas_vapt/`, `src/veritas/` |
| 2 | VERITAS-Bench v2 Categories | `table_02_benchmark_categories.csv` | `table_02_benchmark_categories.tex` | `benchmarks/veritas_bench_v2/manifests/` |
| 3 | Experimental Configurations A-F | `table_03_experimental_configurations.csv` | `table_03_experimental_configurations.tex` | `experiments/configs/` |
| 4 | Primary Ablation Results (`qwen2.5:3b` A-E vs F) | `table_04_primary_results.csv` | `table_04_primary_results.tex` | `v0.2` + `v0.4` `raw_runs.jsonl` |
| 5 | Fair Claim-Status Exact Match Comparison | `table_05_fair_claim_status_correctness.csv` | `table_05_fair_claim_status_correctness.tex` | `table_v4_2_claim_status_correctness.csv` |
| 6 | Verification and Unsupported-Claim Metrics | `table_06_verification_and_unsupported_metrics.csv` | `table_06_verification_and_unsupported_metrics.tex` | `v0.2` `config_summary.json` + `v0.4` |
| 7 | Paired Scenario-Clustered Statistical Comparisons | `table_07_paired_statistical_comparisons.csv` | `table_07_paired_statistical_comparisons.tex` | `paired_comparisons.csv` |
| 8 | State Reconciliation Outcomes (`VB-01..24`) | `table_08_state_reconciliation_results.csv` | `table_08_state_reconciliation_results.tex` | `STATE_RECONCILIATION_RESULTS.csv` |
| 9 | Dependency-Aware Recovery Validation | `table_09_recovery_outcomes.csv` | `table_09_recovery_outcomes.tex` | `RECOVERY_VALIDATION_RESULTS.csv` |
| 10 | Local Model Comparison (`qwen2.5:3b` vs `llama3.2:1b`) | `table_10_local_model_comparison.csv` | `table_10_local_model_comparison.tex` | `v0.2` & `v0.3_llama32_1b` telemetry |
| 11 | Live Ollama Error Breakdown and Token Telemetry | `table_11_llm_telemetry_and_errors.csv` | `table_11_llm_telemetry_and_errors.tex` | `v0.2`, `v0.3_rep`, `v0.3_llama32_1b` |
| 12 | Configuration E (LLM+VERITAS) vs Config F (Det) | `table_12_config_e_vs_f.csv` | `table_12_config_e_vs_f.tex` | `table_v4_4_e_vs_f_comparison.csv` |
| 13 | Held-Out HTTP Validation (Portal & Mutillidae II) | `table_13_heldout_validation.csv` | `table_13_heldout_validation.tex` | `EXT-01..08` + `MUT-01..08` JSONs |
| 14 | Runtime and Computational Overhead | `table_14_runtime_overhead.csv` | `table_14_runtime_overhead.tex` | `v0.2`, `v0.3`, `v0.4` `raw_runs.jsonl` |
| 15 | Research Limitations and Threats to Validity | `table_15_research_limitations.csv` | `table_15_research_limitations.tex` | `BENCHMARK_INDEPENDENCE_AUDIT.md`, `MUT-03` |

## 2. Publication Figures (`fig01`–`fig17`, Vector PDF + 300 DPI PNG)

| # | Figure Name | Vector PDF & 300 DPI PNG Base Name | Data / Code Basis |
|---:|---|---|---|
| 1 | Overall Framework Architecture | `fig01_architecture` | Verified modules & trust boundaries (`src/veritas_vapt/`, `src/veritas/`) |
| 2 | Evidence Lifecycle and Claim Verification | `fig02_evidence_lifecycle` | 9-check flow in `src/veritas_vapt/lifecycle.py` |
| 3 | Evidence Dependency & State Reconciliation | `fig03_state_reconciliation` | `src/veritas/state/{rules,engine}.py` |
| 4 | Experimental Evaluation Workflow | `fig04_experimental_workflow` | Manifest/GT separation & clustered stats (`src/veritas/{bench,eval}/`) |
| 5 | Benchmark Category Distribution | `fig05_benchmark_categories` | `table_02_benchmark_categories.csv` |
| 6 | A-F Full Benchmark Exact Match | `fig06_exact_match_af` | `confidence_intervals.csv` (Metric 1) |
| 7 | A-F Final Claim-Status Correctness | `fig07_metric1_vs_metric2_af` | `confidence_intervals.csv` (Metric 1 vs Metric 2) |
| 8 | Unsupported Verified Claim Rate | `fig08_unsupported_claim_rate` | `table_06_verification_and_unsupported_metrics.csv` |
| 9 | Verification Precision and Recall | `fig09_verification_prec_rec` | `table_04_primary_results.csv` |
| 10 | State Reconciliation Performance | `fig10_state_reconciliation` | `STATE_RECONCILIATION_RESULTS.csv` |
| 11 | Recovery Outcomes | `fig11_recovery_outcomes` | `RECOVERY_VALIDATION_RESULTS.csv` |
| 12 | Qwen vs Llama Model Comparison | `fig12_qwen_vs_llama` | `v0.2` & `v0.3_llama32_1b` `config_summary.json` |
| 13 | LLM Error Distribution | `fig13_llm_error_distribution` | `table_11_llm_telemetry_and_errors.csv` |
| 14 | Configuration E vs Configuration F | `fig14_config_e_vs_f` | `table_v4_4_e_vs_f_comparison.csv` & Metric 1 CIs |
| 15 | Runtime Comparison | `fig15_runtime_comparison` | `table_14_runtime_overhead.csv` |
| 16 | Held-Out Validation (`EXP-EXT-V3` + `OWASP Mutillidae II`) | `fig16_heldout_validation` | `table_13_heldout_validation.csv` |
| 17 | Effect Sizes and Confidence Intervals | `fig17_effect_sizes_cis` | `paired_comparisons.csv` (Metric 1) |
