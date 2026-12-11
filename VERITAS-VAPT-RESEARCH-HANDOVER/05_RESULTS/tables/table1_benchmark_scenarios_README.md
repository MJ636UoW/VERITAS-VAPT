# Table 1: VERITAS-Bench Scenario Distribution (`table1_benchmark_scenarios.csv`)

- **Measures:** Structural complexity, prior confidence, state/failure configuration, and isolated ground-truth labels across all 10 synthetic VERITAS-Bench scenarios (`VB-01`–`VB-10`).
- **Calculation:** Directly extracted from `AgentScenarioManifest` (`benchmarks/veritas_bench/manifests/`) joined offline with `GroundTruthLabel` (`benchmarks/veritas_bench/ground_truth/`) and `PRIMARY_VULN_TRUTH`.
- **Source Experiment:** Benchmark schema inventory (`veritas_ablation_v1` input suite).
- **Raw vs. Derived Columns:** `scenario_id`, `category`, `prior_model_confidence`, `expected_*` are raw manifest/ground-truth attributes; `*_count` and `has_*` are exact structural counts/booleans.
