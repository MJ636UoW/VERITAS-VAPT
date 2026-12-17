# Reproduction Commands (`v0.4-final-validation`)

All commands assume PowerShell in `d:\VAPT_PAPER` with the project `.venv` activated (or `.venv\Scripts\python.exe` invoked directly) and `$env:OPENBLAS_NUM_THREADS="1"` set on Windows to prevent OpenBLAS memory-allocation errors in `scipy`/`numpy`.

## 1. Environment Installation & Editable Setup
```powershell
python -m venv .venv
.\.venv\Scripts\pip.exe install -e ".[dev]"
```

## 2. Automated Verification Test Suite (55 Tests)
```powershell
$env:OPENBLAS_NUM_THREADS="1"
.\.venv\Scripts\python.exe -m pytest -v
```

## 3. Configuration F Deterministic Control Execution (48 Runs, 0 LLM Calls)
```powershell
$env:OPENBLAS_NUM_THREADS="1"
.\.venv\Scripts\python.exe scripts/build_v4_phase1_manifest.py
.\.venv\Scripts\python.exe scripts/run_ablation_v4_config_f.py
```

## 4. Historical Benchmark & Model Diversity Executions (`v0.1`–`v0.3`)
*(Do not overwrite preserved historical outputs; requires local Ollama server `0.32.13` with `qwen2.5:3b` and `llama3.2:1b` pulled for live sweeps.)*
```powershell
$env:OPENBLAS_NUM_THREADS="1"
.\.venv\Scripts\python.exe scripts/run_ablation_experiment.py        # v0.1.0 (N=10, seeded stub)
.\.venv\Scripts\python.exe scripts/run_ablation_v2.py                # v0.2.0 (N=24, live qwen2.5:3b)
.\.venv\Scripts\python.exe scripts/run_ablation_v2.py --config experiments/configs/ablation_v3_replication.yaml
.\.venv\Scripts\python.exe scripts/run_ablation_v2.py --config experiments/configs/ablation_v3_llama32_1b.yaml
```

## 5. Held-Out Container & Local Lab Evaluations (`v0.3` & `v0.4`)
```powershell
$env:OPENBLAS_NUM_THREADS="1"
.\.venv\Scripts\python.exe scripts/run_external_validation.py        # EXP-EXT-V3 (ExternalPortalAppServer)
.\.venv\Scripts\python.exe scripts/run_docker_lab_validation.py      # exp_docker_lab_v3 (requires Docker engine)
# Requires OWASP Mutillidae II containers (`database`, `www`) started on 127.0.0.1:8888:
.\.venv\Scripts\python.exe scripts/run_v4_heldout_mutillidae.py      # exp_heldout_mutillidae_v4
```

## 6. Metrics, Clustered Statistics, Publication Tables (15) & Figures (17)
```powershell
$env:OPENBLAS_NUM_THREADS="1"
.\.venv\Scripts\python.exe scripts/generate_v4_analysis_and_artifacts.py
.\.venv\Scripts\python.exe scripts/generate_v4_figures.py
```

## 7. Dataset Sanitization & Master Publication Archive Assembly
```powershell
$env:OPENBLAS_NUM_THREADS="1"
.\.venv\Scripts\python.exe scripts/prepare_dataset_release.py
.\.venv\Scripts\python.exe scripts/build_final_publication_zip.py
```
