# Master Reproducibility Guide: VERITAS-VAPT (`v0.1.0`)

This guide reproduces the exact test results, A–E ablation dataset, CSV/Parquet tables, statistical analysis, PNG plots, and release audit from source code.

---

## 1. Prerequisites & Environment

- **Operating System Tested:** `Windows 11` (`Windows-11-10.0.26300-SP0`), 16 logical CPUs, 16 GB RAM, NVIDIA GeForce RTX 3060 Laptop GPU (`6144 MiB` VRAM, driver `596.36`).
- **Python Version Tested:** `Python 3.14.6` (`requires-python >= 3.12`).
- **Dependencies:** Recorded in `08_REPRODUCIBILITY/environment/requirements_freeze.txt` (`pydantic==2.14.4`, `PyYAML==6.0.4`, `pytest==9.2.0`, `scipy==1.18.1`, `matplotlib==3.11.2`, `pyarrow==26.0.1`, `numpy==2.5.5`).

Setup from `01_SOURCE_CODE/` (or repository root):

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -e ".[dev,eval,dataset]"
```

---

## 2. Step-by-Step Execution

### Step 1: Run Automated Verification Suite (49 Tests)
```powershell
.\.venv\Scripts\python.exe -m pytest -v
```
Expected result: `49 passed` (`0` failed, `0` skipped). Note that `tests/test_ollama_integration.py` tests against an in-process HTTP stub.

### Step 2: Run A–E Ablation Experiment & Generate Statistical Tests + PNG Figures
```powershell
.\.venv\Scripts\python.exe scripts\run_ablation_experiment.py --config experiments\configs\ablation_a_to_e.yaml
```
Optional live-LLM execution: start local Ollama with `ollama pull qwen2.5:3b` and `ollama serve` on `127.0.0.1:11434` before executing Step 2; if unreachable, the harness automatically records `inference_mode = seeded_local_ollama_stub`.

### Step 3: Build Sanitized JSONL/Parquet Dataset Release & Disclosure Audit (`published = false`)
```powershell
.\.venv\Scripts\python.exe scripts\prepare_dataset_release.py
```

### Step 4: Rebuild Research Handover Tables & Archive
```powershell
.\.venv\Scripts\python.exe scripts\build_research_handover.py
```

---

## 3. Random Seeds & Statistical Determinism

- **Run Seeds:** `101, 202, 303, 404, 505` (deterministic SHA-256 request seeding in `SeededLocalOllamaServer` + recorded in `ModelConfiguration.parameters`).
- **Bootstrap Seed:** `20261211` (`10,000` scenario-level resamples).
- **Exact Permutation Test:** Deterministic complete enumeration over all $2^{10} = 1024$ sign flips.
