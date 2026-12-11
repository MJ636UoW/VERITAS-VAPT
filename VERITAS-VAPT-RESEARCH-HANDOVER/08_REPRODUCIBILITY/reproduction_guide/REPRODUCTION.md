# Reproduction Instructions (`v0.1.0`)

Follow these steps from the repository root (`VERITAS-VAPT`) to reproduce the VERITAS-Bench dataset, A–E ablation evaluation, statistical analysis, figures, and scrubbed release packages.

---

## 1. Environment Setup

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -e ".[dev,eval,dataset]"
```

Optional (for live local Ollama weights instead of the seeded loopback stub):

```powershell
ollama pull qwen2.5:3b
ollama serve
```

When `http://127.0.0.1:11434` is offline, the runner falls back cleanly to `SeededLocalOllamaServer` and explicitly records `inference_mode = seeded_local_ollama_stub` in raw outputs and metadata.

---

## 2. Verify Test Suite

```powershell
.\.venv\Scripts\python.exe -m pytest
```

All tests—including unit, state reconciliation, recovery, Ollama schema/guardrail checks, VERITAS-Bench leakage tests, ablation pipeline tests, and dataset release secret/leakage audit tests—must pass before packaging.

---

## 3. Reproduce A–E Ablation Experiments & Figures

```powershell
.\.venv\Scripts\python.exe scripts\run_ablation_experiment.py --config experiments\configs\ablation_a_to_e.yaml
```

This writes raw outputs under `experiments/results/` and figures under `experiments/figures/`.

---

## 4. Build & Verify Versioned Release Packages (Dry-Run Stage Only)

```powershell
.\.venv\Scripts\python.exe scripts\prepare_dataset_release.py
```

This script:
1. Executes Configurations A–E across `VB-01`–`VB-10` × 5 seeds (`101, 202, 303, 404, 505`) while capturing JSONL lifecycle events (`observations`, `claims`, `verification_outcomes`, `state_changes`, `recovery_events`) and Parquet analytical tables.
2. Scrubs paths, emails, secrets, and forbidden oracle fields before writing `veritas-vapt-dataset-v0.1.0` and `veritas-vapt-eval-v0.1.0` separately.
3. Runs automated secret, PII, unauthorized-target, data-leakage, license, and disclosure verification checks and records the result in `releases/v0.1.0/DISCLOSURE_AND_LICENSE_AUDIT.json`.
4. Halts with `published = false` (no remote GitHub Release or Zenodo upload is performed automatically).
