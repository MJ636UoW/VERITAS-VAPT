# Master Data Dictionary (`VERITAS-VAPT v0.1.0`)

This master index consolidates the three data schemas shipped inside `03_DATASETS/data_documentation/`:

1. **Core SQLite & Pydantic Domain Model (14 Entities):** Detailed in `DATA_DICTIONARY_DOMAIN.md` (from `docs/DATA_DICTIONARY.md`) and `DATABASE_SCHEMA.md`:
   - `Experiment`, `TargetScope`, `Asset`, `AssetStateVersion`, `Observation`, `EvidenceItem`, `VulnerabilityHypothesis`, `Claim`, `ContradictoryEvidence`, `VerificationResult`, `ProvenanceRecord`, `PolicyVersionRecord`, `ModelConfiguration`, `ExecutionRecord`, `AuditEvent`, `InvalidationEvent`.
2. **VERITAS-Bench Scenarios & Ground Truth:** Detailed in `BENCHMARK_DATA_DICTIONARY.md`:
   - `AgentScenarioManifest` (agent-visible synthetic manifests `VB-01`–`VB-10`, strictly forbidding `FORBIDDEN_AGENT_KEYS`), `GroundTruthLabel` (isolated post-run oracle), `ScenarioExecutionArtifact`, `ScenarioEvaluationResult`, `BenchmarkEvaluationReport`.
3. **Public JSONL Event Streams & Parquet Tabular Datasets:** Detailed in `RELEASE_DATA_DICTIONARY.md`:
   - Raw JSONL event streams (`03_DATASETS/raw/`): `observations.jsonl`, `claims.jsonl`, `verification_outcomes.jsonl`, `state_changes.jsonl`, `recovery_events.jsonl`, `scenario_manifests.jsonl`, `raw_runs.jsonl`.
   - Processed Snappy Parquet tables (`03_DATASETS/processed/`): `observations.parquet`, `claims.parquet`, `verification_outcomes.parquet`, `run_executions.parquet`, `run_metrics.parquet`, `scenario_summaries.parquet`, plus `scenario_summaries.csv`.
   - Ground truth (`03_DATASETS/ground_truth/`): `VB-01.json`–`VB-10.json`, `ground_truth_labels.jsonl`, `ground_truth_labels.parquet`.

See the companion files in `03_DATASETS/data_documentation/` for field-by-field definitions, constraints, and enum domains.
