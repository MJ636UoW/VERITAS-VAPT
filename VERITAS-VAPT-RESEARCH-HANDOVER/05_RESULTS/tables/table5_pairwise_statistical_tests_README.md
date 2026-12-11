# Table 5: Scenario-Clustered Pairwise Statistical Tests (`table5_pairwise_statistical_tests.csv`)

- **Measures:** Paired differences (`B - A`), scenario-clustered 95% bootstrap CIs, exact permutation p-values (`2^10 = 1024`), Holm-Bonferroni adjusted p-values, exact Wilcoxon signed-rank, and exact McNemar binomial tests.
- **Calculation:** Directly exported from `experiments/results/statistical_analysis.json` with `N = 10` scenarios as the strict unit of independence.
- **Source Experiment:** `veritas_ablation_v1`.
- **Raw vs. Derived Columns:** Every statistic is computed deterministically over scenario-clustered aggregates (`Table 3`). `NA` indicates tests inapplicable to zero-difference vectors or non-binary metrics.
