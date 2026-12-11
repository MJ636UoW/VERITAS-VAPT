# Table 2: Ablation Configuration Summary (`table2_ablation_configuration_summary.csv`)

- **Measures:** End-to-end comparison of Configurations A through E across evidence verification metrics, separated vulnerability detection metrics, latency, CPU/GPU telemetry, and manual triage count.
- **Calculation:** Directly exported from `experiments/results/config_summary.json` using ratio point estimates and 10,000-resample scenario cluster-bootstrap 95% CIs (`N = 10` scenarios × `5` seeds).
- **Source Experiment:** `veritas_ablation_v1` (Configs B–E used `seeded_local_ollama_stub` because live Ollama `127.0.0.1:11434` was unreachable; Config A `gpu_vram_used_mib_mean = NA`).
- **Raw vs. Derived Columns:** `total_raw_runs`, `gpu_name` are recorded run metadata; rates, CIs, means, and medians are derived aggregates over the `250` raw runs.
