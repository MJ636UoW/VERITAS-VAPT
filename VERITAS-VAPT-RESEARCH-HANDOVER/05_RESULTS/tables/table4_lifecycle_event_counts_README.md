# Table 4: Lifecycle Event Breakdown (`table4_lifecycle_event_counts.csv`)

- **Measures:** Exact counts of claim statuses (`VERIFIED`, `REJECTED`, `INCONCLUSIVE`, `STALE`), deterministic reason codes (`DIRECT_CONTRADICTION`, `CROSS_ASSET_EVIDENCE`, `INTEGRITY_HASH_MISMATCH`), state-change events, and recovery events per configuration.
- **Calculation:** Programmatic aggregation across `03_DATASETS/raw/` JSONL streams (`claims.jsonl`, `verification_outcomes.jsonl`, `state_changes.jsonl`, `recovery_events.jsonl`).
- **Source Experiment:** `veritas_ablation_v1` event capture (`250` runs; `VB-07` contains `2` claims per run -> `55` claim records per configuration).
- **Raw vs. Derived Columns:** `config_id` is grouping key; all count columns are exact deterministic sums over the raw event JSONL logs.
