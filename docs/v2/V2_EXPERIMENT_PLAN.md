# `veritas_ablation_v2` Experiment Plan (Post-Handover Gap Closure)

**Date:** 2026-12-14  
**Version Preservation Rule:** All `v0.1.0` results under `experiments/results/`, `benchmarks/veritas_bench/`, and `releases/v0.1.0/` remain strictly untouched. All new experiments execute under `veritas_ablation_v2` (`experiments/configs/ablation_v2.yaml`, outputs in `experiments/v2/`).

---

## 1. Gap-Closure Objectives & Status Tracker

| Priority | Objective | Planned Scope | Status |
| --- | --- | --- | --- |
| **1. Live Local LLM** | Replace `seeded_local_ollama_stub` with live `qwen2.5:3b` via Ollama `0.32.13` (`127.0.0.1:11434`). Set `allow_seeded_stub_when_offline: false`. Record real latency, token counts, CPU/GPU usage, and errors. | Configs B–E across 24 scenarios × 2 seeds (`[101, 202]`, `192` live LLM runs / `418` calls). | **COMPLETED** (documented in `LIVE_LLM_VALIDATION.md`) |
| **2. Expanded Benchmark** | Expand `N = 10` (`VB-01`–`VB-10`) to `N = 24` (`benchmarks/veritas_bench_v2/`) covering partial missing evidence, SQLi contradiction, cross-experiment isolation, multi-claim drift, compound dependencies, recovery failure/denial/exhaustion, human approvals, expiry, and state reassessment. | 24 distinct scenarios verified deterministically (`24/24 passed`). | **COMPLETED** |
| **3. Controlled Live Lab** | Implement bounded HTTP GET probe collector (`veritas.lab.BoundedHttpProbeRunner`) targeting an isolated patchable vulnerable web app (`SyntheticLabHttpServer`) + Docker packaging (`labs/synthetic_vuln_app/`). Keep separate from synthetic manifests. | Live local HTTP server validated (`v1 -> patch -> v2`, `4` initial + `3` re-probe HTTP GETs); Docker Desktop Linux Engine daemon offline. | **PARTIALLY COMPLETED** (local HTTP live lab executed; Docker Desktop container daemon offline) |
| **4. Statistical Validation** | Audit numerator/denominator/NA/aggregation rules; separate pooled ratios from scenario-level averages; recalculate CIs and nonparametric tests on `N = 24` data. | Exact metric audit authored; `N = 24` statistics recalculated from `240` raw runs (`RECALC_EXACT_MATCH: True`). | **COMPLETED** (documented in `STATISTICAL_REANALYSIS.md`) |
| **5. Literature Expansion** | Document multi-source search strings, screening criteria, and verify DOIs/venues across USENIX, ACM, IEEE, ICLR, ICML, and arXiv. | 11 verified references (`5` peer-reviewed + `6` preprints). | **PARTIALLY COMPLETED** (broad academic sweep logged via web index; full ScienceDirect/IEEE Xplore manual export screening still partial) |
| **6. Validation Reports** | Produce the 9 `docs/v2/` reports summarizing observed live outcomes without fabricating missing values. | All 9 validation documents authored directly from observed `v2` runs and figures. | **COMPLETED** |
