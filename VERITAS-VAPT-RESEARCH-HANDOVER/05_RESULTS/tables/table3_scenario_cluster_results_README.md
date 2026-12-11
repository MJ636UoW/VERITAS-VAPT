# Table 3: Scenario-Clustered Results (`table3_scenario_cluster_results.csv`)

- **Measures:** Mean and within-scenario SD across the 5 random seeds for each `(config_id, scenario_id)` cell (`50` rows total).
- **Calculation:** Direct copy of `experiments/results/scenario_summaries.csv` aggregated per scenario before statistical hypothesis testing so repeated seeds are never treated as independent samples.
- **Source Experiment:** `veritas_ablation_v1` (`250` raw runs).
- **Raw vs. Derived Columns:** `config_id`, `scenario_id`, `num_runs` are grouping keys; all `*_mean` and `*_sd` columns are derived within-scenario summaries (blank cells denote scenario-inapplicable metrics such as `stale_decision_rate_mean` when no state change exists).
