# Master Evidence Index (`v0.4-final-validation`)

This index maps every top-level directory inside `VERITAS-VAPT-FINAL-PUBLICATION-EVIDENCE.zip` (and its source in `d:\VAPT_PAPER`) so an independent reviewer can audit every artifact, code file, raw output, and statistical table.

| Package Folder | Contents | Original Source Version |
|---|---|---|
| `00_READ_FIRST/` | `FINAL_RESEARCH_REPORT.md`, `MASTER_EVIDENCE_INDEX.md`, `FINAL_EXPERIMENT_REGISTER.md`, `FIGURE_TABLE_INDEX.md` | `v0.4` |
| `01_SOURCE_CODE/` | Complete Python implementation (`src/veritas_vapt/`, `src/veritas/`), `pyproject.toml`, `README.md` | `v0.1`–`v0.4` |
| `02_TESTS/` | All pytest unit/integration suites (`tests/`) + verbatim `FINAL_TEST_LOG.txt` | `v0.1`–`v0.4` |
| `03_ARCHITECTURE/` | Architecture, data flow, threat model, pseudocode, technical spec & data schemas | `v0.1` & `v0.4` |
| `04_BENCHMARK/` | Agent-visible manifests (`veritas_bench_v1`, `v2`, `external_validation_v3`, `heldout_mutillidae_v4`) | `v0.1`–`v0.4` |
| `05_GROUND_TRUTH/` | Strictly separated ground-truth labels (`ground_truth/` directories) | `v0.1`–`v0.3` |
| `06_RAW_RESULTS/` | Immutable run-level JSONL records (`v0.1` 250 runs, `v0.2` 240 runs, `v0.3` 480 runs, `v0.4` Config F 48 runs) | `v0.1`–`v0.4` |
| `07_PROCESSED_RESULTS/` | Fair baseline comparisons (`table_v4_1`–`4`), `STATE_RECONCILIATION_RESULTS.csv`, `RECOVERY_VALIDATION_RESULTS.csv` | `v0.4` |
| `08_STATISTICS/` | Raw-recomputed `scenario_level_results.csv`, `confidence_intervals.csv`, `paired_comparisons.csv`, and v0.2/v0.3 JSONs | `v0.2`–`v0.4` |
| `09_TABLES/` | All **15** publication tables (`CSV/`, `LATEX/`, `table_catalog_metadata.json`) | `v0.4` |
| `10_FIGURES/` | All **17** figures (`PDF/`, `PNG/` @ 300 DPI, generating `SCRIPTS/`, `figure_catalog_metadata.json`) | `v0.4` |
| `11_LLM_TELEMETRY/` | Live Ollama `qwen2.5:3b` (`357c53fb659c`) & `llama3.2:1b` (`baf6a787fdff`) summaries | `v0.2`–`v0.3` |
| `12_LAB_VALIDATION/` | `v0.2` HTTP lab, `v0.3` Docker synthetic lab & External Portal (`EXT-01..08`), `v0.4` OWASP Mutillidae II (`MUT-01..08`) | `v0.2`–`v0.4` |
| `13_LITERATURE/` | `LITERATURE_COMPARISON_V4.md`, `references_v4.bib` (incl. Barbosa 2026, Kirk et al. 2026, CSA APAS 2026), `literature_matrix.csv` | `v0.2`–`v0.4` |
| `14_RESEARCH_AUDIT/` | `AI_CONTRIBUTION_AUDIT.md`, `BENCHMARK_INDEPENDENCE_AUDIT.md`, `STATE_RECONCILIATION_ANALYSIS.md`, `RECOVERY_AND_LLM_AUDIT.md`, `HELDOUT_MUTILLIDAE_VALIDATION.md`, `FINAL_STATISTICAL_ANALYSIS.md`, `REMAINING_PUBLICATION_BLOCKERS.md` | `v0.4` |
| `15_MANUSCRIPT_EVIDENCE/` | `FINAL_CLAIM_TO_EVIDENCE.csv` and `FINAL_METRIC_DICTIONARY.md` | `v0.4` |
| `16_REPRODUCIBILITY/` | `ENVIRONMENT_MANIFEST.json`, `configs/*.yaml`, `scripts/*.py` | `v0.4` |
| Root Files | `SHA256SUMS.txt` plus copies of key index/audit reports for instant top-level inspection | `v0.4` |
