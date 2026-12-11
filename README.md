# VERITAS-VAPT

An evidence-grounded research framework for AI-assisted vulnerability assessment and penetration testing (VAPT).

## Research Objective

VERITAS-VAPT investigates whether a machine-checkable evidence lifecycle, deterministic claim verification, and state-aware evidence invalidation improve the reliability of AI-assisted VAPT.

## Core Principles

- **Hypotheses are not findings:** LLM-generated hypotheses remain unverified until promoted and checked against deterministic observations.
- **Model confidence is not evidence:** Confidence scores are stored only as non-evidential metadata.
- **Missing evidence does not prove absence:** Unobserved or stale claims resolve to `INDETERMINATE_MISSING_EVIDENCE`.
- **Negative and stale records are preserved:** Refuted claims, failed verifications, stale evidence, and invalidation events remain persisted in SQLite.
- **Authorized local/lab scope only:** Target schemas reject public hosts and disallow arbitrary LLM shell execution.

## Project Structure

- `config/default.yaml` — External configuration and safety policy invariants.
- `src/veritas_vapt/` — Core domain models, deterministic verification engine, proof obligations, structured logging, and SQLite persistence.
- `src/veritas/state/` — Property-level state reconciliation, dependency mapping, selective invalidation, and reassessment task engine.
- `src/veritas/recovery/` — Dependency-aware, policy-preserving recovery engine and eligibility-scoped metrics.
- `src/veritas/llm/` — Local-only Ollama integration (`qwen2.5:3b`), structured JSON validation, grounding guards, and CPU/GPU telemetry.
- `src/veritas/bench/` — VERITAS-Bench schemas, leakage-safe loaders, deterministic benchmark runner, and evaluator.
- `src/veritas/eval/` — Reproducible A–E ablation runner, metrics separator (verification vs. detection), scenario-clustered statistical analyzer, and plot generator.
- `src/veritas/release/` — Dataset sanitization, secret/PII/leakage audit gates, JSONL/Parquet exporter, and DOI-ready Zenodo packager.
- `benchmarks/veritas_bench/` — Controlled synthetic benchmark scenario manifests (`VB-01`–`VB-10`) and separated ground-truth labels.
- `experiments/`, `releases/`, & `scripts/` — External ablation configs, reproducibility runners, staged `v0.1.0` JSONL/Parquet dataset + isolated eval packages (not yet published).
- `tests/` — Unit and integration test suite.
- `docs/` — Formal architecture, threat model, verification policy, audit, dataset card, and test results:
  - [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) — 10-component system architecture and present vs. proposed scope.
  - [docs/DATA_FLOW.md](docs/DATA_FLOW.md) — Trust boundaries, sequence diagrams, and state machines.
  - [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md) — Threat scenarios, security controls, and safety boundaries.
  - [docs/VERIFICATION_POLICY.md](docs/VERIFICATION_POLICY.md) — Epistemic rules, selective invalidation, and reproducibility contract.
  - [docs/VERIFICATION_ENGINE.md](docs/VERIFICATION_ENGINE.md) — Deterministic 9-check decision logic, proof obligations, and limitations.
  - [docs/STATE_RECONCILIATION.md](docs/STATE_RECONCILIATION.md) — Property-level state reconciliation, dependency mapping, and reassessment tasks.
  - [docs/RECOVERY_ENGINE.md](docs/RECOVERY_ENGINE.md) — Dependency-aware recovery workflow, safety prohibitions, and recovery event schema.
  - [docs/OLLAMA_INTEGRATION.md](docs/OLLAMA_INTEGRATION.md) — Local Ollama (`qwen2.5:3b`) integration, safety guards, and host hardware/telemetry documentation.
  - [docs/VERITAS_BENCH.md](docs/VERITAS_BENCH.md) — VERITAS-Bench design, literature comparison (AutoPenBench, PentestEval), and scenario specifications.
  - [docs/BENCHMARK_DATA_DICTIONARY.md](docs/BENCHMARK_DATA_DICTIONARY.md) — Data dictionary for VERITAS-Bench manifests, ground truth, and evaluation metrics.
  - [docs/REPRODUCIBILITY_REPORT.md](docs/REPRODUCIBILITY_REPORT.md) — Reproducible A–E ablation evaluation, scenario-clustered statistical tests, and runtime disclosures.
  - [docs/DATASET_CARD.md](docs/DATASET_CARD.md), [docs/RELEASE_DATA_DICTIONARY.md](docs/RELEASE_DATA_DICTIONARY.md), [docs/REPRODUCTION.md](docs/REPRODUCTION.md) — Dataset card, JSONL/Parquet release dictionary, and reproduction guide.
  - [docs/DATASET_RELEASE_GUIDE.md](docs/DATASET_RELEASE_GUIDE.md) — Pre-publication staging checklist (`published = false` until review).
  - [docs/ARCHITECTURE_DECISIONS.md](docs/ARCHITECTURE_DECISIONS.md) — Architecture Decision Records (ADRs).
  - [docs/DATA_DICTIONARY.md](docs/DATA_DICTIONARY.md) — Pydantic data dictionary for all 14 domain entities.
  - [docs/DATABASE_SCHEMA.md](docs/DATABASE_SCHEMA.md) — SQLite schema, ER diagram, immutability triggers, and migrations.
  - [docs/CODE_AUDIT.md](docs/CODE_AUDIT.md), [docs/KNOWN_LIMITATIONS.md](docs/KNOWN_LIMITATIONS.md), [docs/TEST_RESULTS.md](docs/TEST_RESULTS.md) — Audit and test artifacts.
  - [docs/FINAL_TECHNICAL_AUDIT.md](docs/FINAL_TECHNICAL_AUDIT.md), [docs/REPRODUCIBILITY_CHECKLIST.md](docs/REPRODUCIBILITY_CHECKLIST.md), [docs/CLAIM_TO_EVIDENCE_MATRIX.md](docs/CLAIM_TO_EVIDENCE_MATRIX.md), [docs/RESEARCH_LIMITATIONS.md](docs/RESEARCH_LIMITATIONS.md) — Pre-publication audit, claim traceability, and publication-readiness assessment.

## Setup and Testing

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -e ".[dev,eval,dataset]"
.\.venv\Scripts\python.exe -m pytest
.\.venv\Scripts\python.exe scripts\run_ablation_experiment.py
.\.venv\Scripts\python.exe scripts\prepare_dataset_release.py
```

## Milestone Status

- **Core Lifecycle, Verification, State Reconciliation, Recovery, Local Ollama, VERITAS-Bench, Ablation Evaluation & Dataset Release Staging (`v0.1.0`):** Implemented, migrated (`schema_version = 4`), benchmarked (`VB-01`–`VB-10`), evaluated across Configurations A–E (`49 passed`), and staged into `releases/v0.1.0/` (`published = false` awaiting final review). See [docs/DATASET_CARD.md](docs/DATASET_CARD.md), [docs/REPRODUCIBILITY_REPORT.md](docs/REPRODUCIBILITY_REPORT.md), and [docs/TEST_RESULTS.md](docs/TEST_RESULTS.md).
- **Upcoming:** FastAPI REST API and containerized live-lab target harness.
