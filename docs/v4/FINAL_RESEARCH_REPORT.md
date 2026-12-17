# VERITAS-VAPT Final Research Report (`v0.4-final-validation`)

**Research Version:** `v0.4-final-validation` (branched cleanly from commit `9674369784690534cd92276e281ad15b1600a146`; `v0.2.0-research-freeze` at `30b8054` and historical `v0.1`/`v0.2`/`v0.3` raw outputs preserved untouched)  
**Test Suite:** `55 passed in 687.63s (0:11:27)` (`0` failed, `0` skipped — verbatim log in [FINAL_TEST_LOG.txt](file:///d:/VAPT_PAPER/docs/v4/FINAL_TEST_LOG.txt))  
**Master Evidence Index:** [MASTER_EVIDENCE_INDEX.md](file:///d:/VAPT_PAPER/docs/v4/MASTER_EVIDENCE_INDEX.md)

---

## 1. Executive Summary of `v0.4` Findings

1. **Deterministic Verification Drives 100% of Benchmark Reliability (`AI_CONTRIBUTION_AUDIT.md`):** Implementing **Configuration F** (`48` runs across `VB-01..VB-24`, `0` LLM calls, `10.29 ms` mean runtime) achieved identical `Metric 1` (`1.0000`), `Metric 2` (`1.0000`), and `Strict Operational Success` (`1.0000`) to live `qwen2.5:3b` Configuration `E` (`130` LLM calls, `18,914.16 ms` mean runtime), demonstrating a **`0.0000` (`k=0`) causal accuracy difference** alongside **`>1,800x` runtime speedup**. In Configs `C–E`, the local LLM functions strictly as an untrusted advisory channel.
2. **Fair Claim-Status Comparison Preserves Large Core Gains (`table_v4_1`–`table_v4_4`):** Evaluating strictly by final primary/secondary claim status (`Metric 2`, excluding framework reason codes and reassessment/recovery metadata) lifts baselines from `0.0417` -> `0.3750` (Scanner `A`) and `0.2292` (`qwen` `B`), while Configs `D` (`0.9167`) and `E`/`F` (`1.0000`) still outperform Config `B` (`+0.7708`, `Holm p = 0.0003`). Under **Strict Operational Success**, retaining timeout runs penalizes `llama3.2:1b` Config `E` (`47/48 = 0.9792`) relative to Config `F` (`48/48 = 1.0000`).
3. **Held-Out Open-Source Evaluation on OWASP Mutillidae II (`HELDOUT_MUTILLIDAE_VALIDATION.md`):** Running **frozen** VERITAS-VAPT (`15` SHA-256-locked source files) against containerized **OWASP Mutillidae II** (`127.0.0.1:8888`, bounded `GET` probes) achieved **`7 / 8` (`87.5%`)** agreement, confirming cross-target transfer of header checks, cookie flags, selective UI/config invalidation (`MUT-07`), cross-asset isolation (`MUT-06`), and safe abstention (`MUT-08`), while honestly exposing a **`1 / 8` false negative (`MUT-03`)**: plaintext credential leak `/passwords/accounts.txt` (`200 OK`) was rejected because frozen `probe_runner.py#L221` hardcodes `"SYNTHETIC_DEBUG_EXPOSED"`.
4. **Statistical & Literature Discipline (`FINAL_STATISTICAL_ANALYSIS.md`, `LITERATURE_COMPARISON_V4.md`):** Stepwise `D vs C` (`+0.25` Metric 1) and `E vs D` (`+0.25` Metric 1) remain exploratory (`Holm p = 0.0625`, `k=6`), explicitly distinguishing exhaustive `2^k` enumeration (`k <= 16`) from 20,000-draw Monte Carlo randomization (`k > 16`). Updated 2026 citations verify **Barbosa (2026)** (`arXiv:2609.22664`), **Kirk et al. (2026)** (`10.3390/jcp6060218`), and **CSA APAS (2026)**.

---

## 2. Phase-by-Phase Execution Classification (Phases 1–18)

| Phase | Activity | Status | Artifact / Outcome |
|---|---|---|---|
| 1 | Freeze baseline & environment manifest | `COMPLETED` | [ENVIRONMENT_MANIFEST.json](file:///d:/VAPT_PAPER/docs/v4/ENVIRONMENT_MANIFEST.json) |
| 2 | Implement & execute Configuration F (`0` LLM calls) | `COMPLETED` | `48/48` runs, `0` LLM calls, [raw_runs.jsonl](file:///d:/VAPT_PAPER/experiments/v4/config_f/results/raw_runs.jsonl) |
| 3 | AI causal contribution audit | `COMPLETED` | [AI_CONTRIBUTION_AUDIT.md](file:///d:/VAPT_PAPER/docs/v4/AI_CONTRIBUTION_AUDIT.md) |
| 4 | Fair baseline comparison (Metrics 1, 2 & Strict Op) | `COMPLETED` | [table_v4_1..4 CSVs](file:///d:/VAPT_PAPER/experiments/v4/analysis/table_v4_1_fair_baseline_comparison.csv) |
| 5 | Benchmark independence & circularity audit | `COMPLETED` | [BENCHMARK_INDEPENDENCE_AUDIT.md](file:///d:/VAPT_PAPER/docs/v4/BENCHMARK_INDEPENDENCE_AUDIT.md) |
| 6 | Held-out open-source target validation | `COMPLETED` | OWASP Mutillidae II (`7/8`, `MUT-03` FN documented) |
| 7 | State reconciliation verification (`VB-01..24`) | `COMPLETED` | [STATE_RECONCILIATION_RESULTS.csv](file:///d:/VAPT_PAPER/experiments/v4/analysis/STATE_RECONCILIATION_RESULTS.csv) |
| 8 | Recovery validation (`VB-09, 17..21`) | `COMPLETED` | [RECOVERY_VALIDATION_RESULTS.csv](file:///d:/VAPT_PAPER/experiments/v4/analysis/RECOVERY_VALIDATION_RESULTS.csv) |
| 9 | LLM reliability & robustness telemetry | `PARTIALLY_COMPLETED` | Aggregate errors verified (`418` calls/model); raw text strings unavailable in historical logs |
| 10 | Statistical reanalysis (raw -> CIs & Holm tests) | `COMPLETED` | [FINAL_STATISTICAL_ANALYSIS.md](file:///d:/VAPT_PAPER/docs/v4/FINAL_STATISTICAL_ANALYSIS.md) |
| 11 | 15 Publication tables (CSV + LaTeX) | `COMPLETED` | [table_01..15](file:///d:/VAPT_PAPER/experiments/v4/publication/tables/table_catalog_metadata.json) |
| 12 | 17 Publication figures (Vector PDF + 300 DPI PNG) | `COMPLETED` | [fig01..17](file:///d:/VAPT_PAPER/experiments/v4/publication/figures/figure_catalog_metadata.json) |
| 13 | Technical method spec & pseudocode | `COMPLETED` | [TECHNICAL_METHOD_SPECIFICATION.md](file:///d:/VAPT_PAPER/docs/v4/TECHNICAL_METHOD_SPECIFICATION.md) |
| 14 | Literature evidence export (Barbosa/Kirk/CSA 2026) | `PARTIALLY_COMPLETED` | [references_v4.bib](file:///d:/VAPT_PAPER/docs/v4/references_v4.bib) verified; full paywalled portal SLR exports pending |
| 15 | Full test suite (`pytest -v`) & raw traceability | `COMPLETED` | `55 / 55 passed` (`0:11:27`) |
| 16 | Claim-to-evidence CSV matrix | `COMPLETED` | [FINAL_CLAIM_TO_EVIDENCE.csv](file:///d:/VAPT_PAPER/docs/v4/FINAL_CLAIM_TO_EVIDENCE.csv) |
| 17 | Master archive `VERITAS-VAPT-FINAL-PUBLICATION-EVIDENCE.zip` | `COMPLETED` | Verified SHA-256 manifest across all files |
| 18 | Transparent final researcher report | `COMPLETED` | Delivered below |
