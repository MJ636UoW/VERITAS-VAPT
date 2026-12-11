# VERITAS-VAPT Dataset Release (`v0.1.0`) — Staging & Disclosure Checklist

This staged release prepares both versioned GitHub Release assets and a DOI-ready Zenodo archive for **VERITAS-VAPT (`v0.1.0`)**.

## Release Artifacts
1. **`veritas-vapt-dataset-v0.1.0.zip`** (Public Dataset Package — zero ground-truth labels)
   - Versioned scenario manifests (`scenarios/manifests/VB-*.json`, `scenario_manifests.jsonl`)
   - JSONL lifecycle events (`observations.jsonl`, `claims.jsonl`, `verification_outcomes.jsonl`, `state_changes.jsonl`, `recovery_events.jsonl`)
   - Snappy Parquet analytical tables (`observations.parquet`, `claims.parquet`, `verification_outcomes.parquet`, `run_executions.parquet`)
   - Experiment metadata, model/tool/policy versions, `DATASET_CARD.md`, `DATA_DICTIONARY.md`, `REPRODUCTION.md`, `LICENSE` (MIT), `LICENSE-DATA` (CC-BY-4.0), `CITATION.cff`, and `.zenodo.json`
2. **`veritas-vapt-eval-v0.1.0.zip`** (Separate Ground-Truth Evaluation Package)
   - Isolated ground-truth labels (`ground_truth/VB-*.json`, JSONL & Parquet)
   - Evaluated run metrics (`run_metrics.parquet`), scenario summaries (`scenario_summaries.parquet`), `config_summary.json`, `statistical_analysis.json`, and figures (`figures/*.png`)
3. **`SHA256SUMS.txt`** — SHA-256 checksums for both ZIP archives.

## Pre-Publication Gate Status
- Automated secret, credential, PII, private-network, unauthorized-target, data-leakage, license, and disclosure checks are executed via `audit_release_directory(...)` and written to `DISCLOSURE_AND_LICENSE_AUDIT.json`.
- Per project release rules, **no data is published automatically** (`published = false`). Review `DISCLOSURE_AND_LICENSE_AUDIT.json`, verify license and creator metadata in `.zenodo.json` and `CITATION.cff`, and only then tag/upload `v0.1.0` to GitHub Releases and Zenodo to mint a real DOI.
