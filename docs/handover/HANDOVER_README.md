# VERITAS-VAPT Research Handover Package (`v0.1.0`)

**Prepared For:** Independent Research Audit & Academic Manuscript Preparation  
**Repository:** `https://github.com/MJ636UoW/VERITAS-VAPT`  
**Audit Date:** 2026-12-11

This archive preserves a self-contained, scrubbed, independently inspectable snapshot of **VERITAS-VAPT** across source code, tests, architecture documentation, datasets (JSONL, Parquet, and isolated ground truth), executed experiment records, CSV/JSON/statistical outputs, generated figures, literature review status, and research-integrity audits.

> [!IMPORTANT]
> **Audit Stance:** Every claim and status label in this handover strictly separates **implemented, executed, and verified behaviors** from **stubbed LLM inference (`seeded_local_ollama_stub`)** and **unimplemented/pending work** (FastAPI REST API, live bounded HTTP probe runners, containerized vulnerable lab targets, and systematic multi-database literature search). Do not cite stubbed latency or synthetic scenario pass rates as live LLM/container VAPT results.

---

## Directory Guide

| Directory | Contents |
| --- | --- |
| `00_READ_FIRST/` | Start here: `HANDOVER_README.md`, `FINAL_PROJECT_STATUS.md`, `HANDOVER_CHECKLIST.md`. |
| `01_SOURCE_CODE/` | Complete Python packages (`src/veritas_vapt/`, `src/veritas/`), `tests/`, `configs/`, `pyproject.toml`, licenses (`MIT` & `CC-BY-4.0`), `CITATION.cff`, `.zenodo.json`. |
| `02_ARCHITECTURE/` | System architecture, data flow, threat model, policy invariants, deterministic verifier, state reconciliation, recovery, and Ollama specs (`docs/*.md`). |
| `03_DATASETS/` | Separated `raw/` (manifests & JSONL events), `processed/` (Parquet tables & scenario summaries), `ground_truth/` (isolated `VB-01`–`VB-10` labels), and unified `DATA_DICTIONARY.md`. |
| `04_EXPERIMENTS/` | `EXPERIMENT_REGISTER.md`, pinned YAML/JSON configs, immutable raw execution logs (`raw_runs.jsonl`), audit output, and test logs. |
| `05_RESULTS/` | Exported CSV tables (each with an explanatory `*_README.md`), PNG figures + generating script + `FIGURE_MANIFEST.md`, statistical outputs, and `RESULTS_INTERPRETATION.md`. |
| `06_LITERATURE_REVIEW/` | Verified benchmark literature matrix, related-work notes, research-gap assessment, verified `references.bib`/`REFERENCES.md`, and transparent `LITERATURE_REVIEW_STATUS.md`. |
| `07_RESEARCH_AUDIT/` | `IMPLEMENTATION_AUDIT.md`, `CODE_AUDIT.md`, `TEST_RESULTS.md`, limitations docs, and `MANUSCRIPT_EVIDENCE_MAP.md`. |
| `08_REPRODUCIBILITY/` | Host environment snapshot, `pip freeze`, exact reproduction commands, runner scripts, and `REPRODUCIBILITY_GUIDE.md`. |
| `SHA256SUMS.txt` | SHA-256 digest manifest covering every file in the handover archive. |

---

## Quick Verification Commands

Verify checksums inside `VERITAS-VAPT-RESEARCH-HANDOVER`:

```powershell
Get-FileHash -Algorithm SHA256 (Get-ChildItem -Recurse -File | Where-Object Name -ne 'SHA256SUMS.txt')
```

Reproduce tests and ablation from `01_SOURCE_CODE/`:

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -e ".[dev,eval,dataset]"
.\.venv\Scripts\python.exe -m pytest -v
.\.venv\Scripts\python.exe scripts\run_ablation_experiment.py
```
