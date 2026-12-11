# Reproducibility Checklist: VERITAS-VAPT (`v0.1.0`)

## 1. Environment & Dependency Pinning

- [x] Python runtime recorded: `Python 3.14.6` (`requires-python >= 3.12` in [pyproject.toml](../pyproject.toml)).
- [x] Dependencies declared via [pyproject.toml](../pyproject.toml): `pydantic>=2.0,<3.0`, `pyyaml>=6.0,<7.0`; optional `[dev]`, `[eval]`, `[dataset]` (`pytest>=8.0`, `matplotlib>=3.8`, `scipy>=1.11`, `pyarrow>=15.0`).
- [x] Hardware documented in [docs/OLLAMA_INTEGRATION.md](OLLAMA_INTEGRATION.md) and [docs/REPRODUCIBILITY_REPORT.md](REPRODUCIBILITY_REPORT.md): Windows 11 (`Windows-11-10.0.26300-SP0`), AMD64 16 logical CPUs, 16 GB RAM, NVIDIA GeForce RTX 3060 Laptop GPU (`6144 MiB` VRAM, driver `596.36`).
- [x] SQLite schema versioned (`CURRENT_SCHEMA_VERSION = 4`) via deterministic migrations in `src/veritas_vapt/migrations.py`.

## 2. Experiment & Version Controls

- [x] External configuration file: [experiments/configs/ablation_a_to_e.yaml](../experiments/configs/ablation_a_to_e.yaml) (no scenario parameters hardcoded in Python evaluation runner).
- [x] Pinned versions recorded on every raw run and dataset export:
  - Dataset version: `0.1.0`
  - Policy version: `policy-v0.5.0`
  - Probe version: `synthetic-http-probe` (`probe-v1.0.0`)
  - LLM config: `ollama`, `qwen2.5:3b`, `prompt-v0.5.0`, `temperature: 0.3`, `timeout_seconds: 60.0`, acceptance threshold `0.75`
- [x] Random seeds documented and saved per record: `(101, 202, 303, 404, 505)`; cluster bootstrap seed `20261211` (`10,000` resamples).
- [ ] **Open Item — Live LLM Daemon Verification:** Local Ollama (`127.0.0.1:11434`) was offline (`ConnectionRefusedError [WinError 10061]`). Runs used `seeded_local_ollama_stub`; re-execution against live `ollama run qwen2.5:3b` is required before claiming live LLM performance.

## 3. Data Isolation, Recalculability & Statistical Integrity

- [x] Agent manifests physically separated (`benchmarks/veritas_bench/manifests/`) from isolated oracle files (`benchmarks/veritas_bench/ground_truth/`).
- [x] Leakage-free execution verified both by test (`test_ablation_runner_is_leakage_free_without_ground_truth_on_disk`) and package audit (`leakage_findings = 0`).
- [x] Independent recalculation check passed: recomputing `evaluate_raw_runs_from_disk` from all `250` records in `experiments/results/raw_runs.jsonl` exactly matched `experiments/results/config_summary.json` (`True`).
- [x] Repeated runs aggregated by scenario (`N = 10` independent scenarios; `R = 5` seeds never treated as $n = 50$ independent observations).
- [x] Non-parametric & exact small-sample tests applied (`analyze_experiment_statistics`): exact paired permutation (`2^10 = 1024`), exact Wilcoxon signed-rank, exact McNemar, Holm–Bonferroni step-down adjustment, and scenario cluster-bootstrap 95% CIs.
- [x] Plots regenerated deterministically from saved `config_summary.json` (`fig1_reliability_ablation.png`, `fig2_verification_vs_detection.png`, `fig3_latency_and_recovery.png`).

## 4. Release Packaging, Checksums & Disclosure Gate

- [x] Public JSONL event files (`observations.jsonl`, `claims.jsonl`, `verification_outcomes.jsonl`, `state_changes.jsonl`, `recovery_events.jsonl`, `scenario_manifests.jsonl`) and Snappy Parquet tables (`observations.parquet`, `claims.parquet`, `verification_outcomes.parquet`, `run_executions.parquet`) exported in `releases/v0.1.0/veritas-vapt-dataset-v0.1.0/`.
- [x] Ground-truth labels and evaluation outputs isolated in `releases/v0.1.0/veritas-vapt-eval-v0.1.0/`.
- [x] Dual licensing present: [LICENSE](../LICENSE) (`MIT`) + [LICENSE-DATA](../LICENSE-DATA) (`CC-BY-4.0`), plus [CITATION.cff](../CITATION.cff) and [.zenodo.json](../.zenodo.json) (without fabricated DOIs).
- [x] SHA-256 checksums recorded in [releases/v0.1.0/SHA256SUMS.txt](../releases/v0.1.0/SHA256SUMS.txt) and per-package `manifest.json`.
- [x] Automated audit passed (`56` files, `2424` records, `0` findings) in [DISCLOSURE_AND_LICENSE_AUDIT.json](../releases/v0.1.0/DISCLOSURE_AND_LICENSE_AUDIT.json) with `"published": false`.
- [x] Full test suite passed after final code changes: `49 passed in 208.38s` ([docs/TEST_RESULTS.md](TEST_RESULTS.md)).
