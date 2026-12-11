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
- `src/veritas_vapt/` — Core domain models, deterministic verification rules, structured logging, and SQLite persistence.
- `tests/` — Unit and integration test suite.
- `docs/architecture.md` — Milestone 1 architecture and lifecycle specification.

## Setup and Testing

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -e ".[dev]"
.\.venv\Scripts\python.exe -m pytest
```

## Milestone Status

- **Milestone 1 (Core Schemas, Deterministic Verification & SQLite Lifecycle):** Implemented and tested. See [docs/architecture.md](docs/architecture.md).
- **Upcoming:** FastAPI REST API, local Ollama adapter, and synthetic target harness.
