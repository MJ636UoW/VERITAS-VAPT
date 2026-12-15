# VERITAS-VAPT `v2` Post-Handover Validation Results Register

**Scope:** Consolidated register for Priorities 1–6 post-handover validation and experimental gap closure (`veritas_ablation_v2`, `veritas_bench_v2`, `exp_live_lab_v2`).  
**Preservation Guarantee:** All original `v0.1.0` records (`experiments/results/`, `benchmarks/veritas_bench/`, `releases/v0.1.0/`, `VERITAS-VAPT-RESEARCH-HANDOVER*`) remain **unmodified**.

---

## 1. Priority-by-Priority Completion & Block Status

| Priority | Workstream | Primary Deliverable(s) | Status | Blocking / Partial Details |
|---|---|---|---|---|
| **Priority 1** | Real Local LLM Execution (`qwen2.5:3b` via Ollama `0.32.13`) | [LIVE_LLM_VALIDATION.md](file:///d:/VAPT_PAPER/docs/v2/LIVE_LLM_VALIDATION.md), [live_ollama_check.json](file:///d:/VAPT_PAPER/experiments/v2/live_ollama_check.json), [live_llm_telemetry_summary.json](file:///d:/VAPT_PAPER/experiments/v2/results/live_llm_telemetry_summary.json) | **Completed** | Ollama `0.32.13` ran `qwen2.5:3b` (`357c53fb659c`, `Q4_K_M`) with `100% CPU` compute (`ollama ps`) rather than RTX 3060 GPU offload; reported transparently. |
| **Priority 2** | Expanded Independent Benchmark (`N=24` Scenarios) | [EXPANDED_BENCHMARK_PLAN.md](file:///d:/VAPT_PAPER/docs/v2/EXPANDED_BENCHMARK_PLAN.md), [generate_veritas_bench_v2.py](file:///d:/VAPT_PAPER/scripts/generate_veritas_bench_v2.py), `benchmarks/veritas_bench_v2/` | **Completed** | `VB-01`..`VB-24` verified with ground-truth isolation (`24/24` benchmark validation checks passing). |
| **Priority 3** | Controlled Live HTTP Lab Validation | [LIVE_LAB_VALIDATION.md](file:///d:/VAPT_PAPER/docs/v2/LIVE_LAB_VALIDATION.md), [src/veritas/lab/](file:///d:/VAPT_PAPER/src/veritas/lab/probe_runner.py), [live_lab_report.json](file:///d:/VAPT_PAPER/experiments/v2/live_lab/live_lab_report.json) | **Partially completed** (`Blocked` for Docker runtime) | Bounded HTTP probe lifecycle + live `qwen2.5:3b` + state change `v1->v2` verified against isolated local `SyntheticLabHttpServer` on `127.0.0.1`; **Docker container build/run blocked** because Docker Desktop Linux engine pipe (`//./pipe/dockerDesktopLinuxEngine`) was offline on host. |
| **Priority 4** | Statistical & Metric Audit + Reanalysis (`N=24`) | [METRIC_DEFINITION_AUDIT.md](file:///d:/VAPT_PAPER/docs/v2/METRIC_DEFINITION_AUDIT.md), [STATISTICAL_REANALYSIS.md](file:///d:/VAPT_PAPER/docs/v2/STATISTICAL_REANALYSIS.md), [statistical_analysis.json](file:///d:/VAPT_PAPER/experiments/v2/results/statistical_analysis.json) | **Completed** | Recalculated from `240` raw runs with zero mismatches (`RECALC_EXACT_MATCH: True`); pooled vs scenario-level metrics separated; non-significant `D vs C` / `E vs D` Holm `p=0.0625` retained. |
| **Priority 5** | Expanded Academic Literature Search & BibTeX | [LITERATURE_SEARCH_PROTOCOL.md](file:///d:/VAPT_PAPER/docs/v2/LITERATURE_SEARCH_PROTOCOL.md), [UPDATED_RESEARCH_GAP.md](file:///d:/VAPT_PAPER/docs/v2/UPDATED_RESEARCH_GAP.md), [references_v2.bib](file:///d:/VAPT_PAPER/docs/v2/references_v2.bib) | **Partially completed** | Direct publisher search strings, criteria, and DOI-verified peer-reviewed/preprint records logged across USENIX Security, ACM CCS, ICLR, ICML, IEEE Access, MICRO, arXiv; **full systematic multi-database CSV/RIS screening export (IEEE Xplore / ScienceDirect / ACM full-index queries)** requires interactive/institutional database access beyond unauthenticated search snippets. |
| **Priority 6** | Validation Documentation Suite (`docs/v2/`) | All 9 markdown deliverables + figures in [experiments/v2/figures/](file:///d:/VAPT_PAPER/experiments/v2/figures/fig1_reliability_ablation.png) | **Completed** | All 9 reports written directly from observed files and command outputs. |

---

## 2. Experiment Register (`v2` Artifacts Only)

| Experiment ID | Mode & Sample Size | Scope & Input Source | Key Measured Outputs | Raw & Processed File Paths |
|---|---|---|---|---|
| `veritas_ablation_v2` | Config A: `none_baseline` (`48` runs); Configs B–E: live `qwen2.5:3b` (`192` runs); `N=24` scenarios x `R=2` seeds (`101, 202`) | `benchmarks/veritas_bench_v2/manifests/` + isolated `ground_truth/` | Exact Match: `A=0.0417`, `B=0.0417`, `C=0.5000`, `D=0.7500`, `E=1.0000`; Unsupported Claim Rate (pooled): `A=0.7778`, `B=0.7949`, `C=0.5556`, `D=0.0000`, `E=0.0000`; Recovery (`E`): `0.6667` (`2/3`); Real LLM Errors caught: `44` hallucinated refs (`0` malformed/timeouts). | [ablation_v2.yaml](file:///d:/VAPT_PAPER/experiments/configs/ablation_v2.yaml), [raw_runs.jsonl](file:///d:/VAPT_PAPER/experiments/v2/results/raw_runs.jsonl), [run_metrics.jsonl](file:///d:/VAPT_PAPER/experiments/v2/results/run_metrics.jsonl), [scenario_summaries.csv](file:///d:/VAPT_PAPER/experiments/v2/results/scenario_summaries.csv), [config_summary.json](file:///d:/VAPT_PAPER/experiments/v2/results/config_summary.json), [statistical_analysis.json](file:///d:/VAPT_PAPER/experiments/v2/results/statistical_analysis.json), [live_llm_telemetry_summary.json](file:///d:/VAPT_PAPER/experiments/v2/results/live_llm_telemetry_summary.json), [fig1](file:///d:/VAPT_PAPER/experiments/v2/figures/fig1_reliability_ablation.png), [fig2](file:///d:/VAPT_PAPER/experiments/v2/figures/fig2_verification_vs_detection.png), [fig3](file:///d:/VAPT_PAPER/experiments/v2/figures/fig3_latency_and_recovery.png) |
| `exp_live_lab_v2` | Single isolated controlled live-lab verification run (`127.0.0.1`) with live `qwen2.5:3b` | `SyntheticLabHttpServer` (state `v1_vulnerable` -> selective patch `v2_partial_patch`, persistent SQLite audit log) | `4` Phase-1 + `3` Phase-3 bounded HTTP `GET` probes under policy; `clm_lab_xss`, `clm_lab_xfo`, `clm_lab_debug` verified `VERIFIED` under `v1`, then `v1 -> v2` invalidated `clm_lab_xss` & `clm_lab_debug` to `STALE` -> `REJECTED` (`clm_lab_xfo` preserved `VERIFIED`); live `qwen2.5:3b` latency `22,769.2 ms` (`summarise`) + `21,113.5 ms` (`hypotheses`). | [run_live_lab_validation.py](file:///d:/VAPT_PAPER/scripts/run_live_lab_validation.py), [live_lab_report.json](file:///d:/VAPT_PAPER/experiments/v2/live_lab/live_lab_report.json), [live_lab_v2.db](file:///d:/VAPT_PAPER/experiments/v2/live_lab/live_lab_v2.db) |

---

## 3. Exact Reproduction Commands

All commands run from `d:\VAPT_PAPER` using the project virtual environment `.\.venv\Scripts\python.exe`.

1. **Start Local Ollama Daemon & Ensure `qwen2.5:3b` (`D:\OllamaModels`):**
   ```powershell
   $env:OLLAMA_MODELS="D:\OllamaModels"
   & "$env:LOCALAPPDATA\Programs\Ollama\ollama.exe" serve
   # In another shell:
   & "$env:LOCALAPPDATA\Programs\Ollama\ollama.exe" pull qwen2.5:3b
   .\.venv\Scripts\python.exe scripts/check_live_ollama.py
   ```
2. **Generate & Validate VERITAS-Bench v2 (`N=24`):**
   ```powershell
   .\.venv\Scripts\python.exe scripts/generate_veritas_bench_v2.py
   ```
3. **Run Controlled Live Lab Validation (`exp_live_lab_v2`):**
   ```powershell
   .\.venv\Scripts\python.exe scripts/run_live_lab_validation.py
   ```
4. **Execute Full Live-LLM Ablation (`veritas_ablation_v2`, 240 Runs + Stats + Figures):**
   ```powershell
   .\.venv\Scripts\python.exe scripts/run_ablation_v2.py --config experiments/configs/ablation_v2.yaml --root .
   ```
5. **Run Full Automated Test Suite (`tests/`):**
   ```powershell
   .\.venv\Scripts\python.exe -m pytest -v
   ```

---

## 4. Remaining Publication Blockers Before Journal Submission

1. **Containerized Docker Execution of `labs/synthetic_vuln_app/`:** `Dockerfile` and `docker-compose.yml` are authored, but live container startup failed because Docker Desktop Linux engine (`//./pipe/dockerDesktopLinuxEngine`) was offline on the workstation. Needs one verified `docker compose up --build` probe run if the manuscript claims containerized target isolation rather than host-local Python HTTP lab isolation.
2. **Stepwise Component Power (`D vs C` and `E vs D` under Holm Correction):** At `N=24` scenarios with `k=6` discordant scenarios each in the state-reconciliation and recovery slices, raw paired sign-flip `p=0.03125` becomes `Holm p=0.0625` (non-significant at `alpha=0.05`). Either retain this strictly as an exploratory directional increment or add `>=1` additional discordant state-drift scenario and `>=1` additional eligible recovery scenario (`k>=7`) in a future benchmark revision before claiming isolated statistical significance for `D vs C` and `E vs D`.
3. **Systematic Multi-Database Literature Export:** Authoritative PRISMA-style systematic review claims require exported citation/screening logs from institutional IEEE Xplore, ACM DL, ScienceDirect, and SpringerLink portals; current records support a documented scoping/related-work survey (`LITERATURE_SEARCH_PROTOCOL.md`), not a formal systematic review.
4. **Multi-Model & Multi-Application External Validity:** Live inference was evaluated on one local 3B quantized model (`qwen2.5:3b`, `Q4_K_M`, 100% CPU runtime) and synthetic manifests + a minimal single-app HTTP server (`SyntheticLabHttpServer`), not real-world multi-host lab networks (e.g., DVWA/OWASP Juice Shop containers) or larger 7B/14B models.
5. **Static Label Cleanup in Next Code Version:** [statistical_analysis.json](file:///d:/VAPT_PAPER/experiments/v2/results/statistical_analysis.json#L3) prints a hardcoded `N=10` label inside `unit_of_independence` (even though `n_scenarios` is accurately `24`), which should be parameterized dynamically before releasing `v0.3.0`.
