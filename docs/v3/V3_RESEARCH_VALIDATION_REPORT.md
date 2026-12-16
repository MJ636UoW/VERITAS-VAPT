# VERITAS-VAPT Stage 16 Consolidated Validation & Publication-Readiness Report (`v0.3.0`)

**Branch:** `v0.3.0-validation` (branched cleanly from `30b8054`, tagged `v0.2.0-research-freeze`)  
**Repository:** `https://github.com/MJ636UoW/VERITAS-VAPT.git`  
**Preservation Verification:** `git diff --stat v0.2.0-research-freeze -- experiments/v2/ benchmarks/veritas_bench_v2/ benchmarks/veritas_bench/ experiments/results/ docs/v2/` confirmed **zero modifications** to `v0.1.0` and `v0.2.0` artifacts.  
**Automated Test Verification (`2026-12-16`):** `.\.venv\Scripts\python.exe -m pytest -v` → **`54 passed in 212.41s (0:03:32)`** (`0` failed, `0` skipped).

---

## 1. Independent Replication Results (`veritas_ablation_v3_replication`)

Full replication across all `240` runs (`N=24` scenarios × `R=2` seeds `[101, 202]` × Configs `A–E`, `allow_seeded_stub_when_offline: false`, `qwen2.5:3b` SHA-256 `357c53fb659c5076de1d65ccb0b397446227b71a42be9d1603d46168015c9e4b`) replicated **zero aggregate differences (`0.0000` delta)** in Configs **A, C, D, and E**, exact raw-to-aggregate recalculation (`V3_RAW_RECALC_EXACT: 240 True`), and identical Holm significance classifications (`E vs A/B: Holm p=0.0003`, `E vs C: 0.001953`, `C vs B: 0.002930`; `D vs C` & `E vs D: 0.0625`).  
**Documented Config B Discrepancies:** Run `[85/240]` (`B`, `VB-13`, seed `202`) timed out during a ~2.8-hour host idle sleep (`10,260,985.9 ms` wall clock), reducing Config B completion to `0.9792` (`-0.0208`) and shifting Config B `unsupported_claim_rate_over_predicted` from `0.7949` (`v2`) to `0.7895` (`v3`, `-0.0054`), `verification_precision` from `0.2051` to `0.2105`, and Config D trapped `1` live malformed JSON response alongside `37` hallucinated ID errors across `418` live calls. Details: [INDEPENDENT_REPLICATION_REPORT.md](file:///d:/VAPT_PAPER/docs/v3/INDEPENDENT_REPLICATION_REPORT.md).

---

## 2. Docker-Based Isolated Lab Status (`exp_docker_lab_v3`)

The `v0.2.0` Docker Desktop blocker was resolved by running `com.docker.backend.exe` (`Docker Desktop 4.83.0`, `Engine 29.6.2`, `linux/amd64` WSL 2 backend) as an explicit background daemon, refactoring [server.py](file:///d:/VAPT_PAPER/labs/synthetic_vuln_app/server.py) to be stdlib self-contained, and remapping host loopback binding in [docker-compose.yml](file:///d:/VAPT_PAPER/labs/synthetic_vuln_app/docker-compose.yml) from Windows-forbidden `8089` (`WinError 10013`) to `127.0.0.1:18089:8089` (`ReadonlyRootfs: true`, `CapDrop: ["ALL"]`, `no-new-privileges: true`).  
Bounded HTTP `GET` probing across `v1_vulnerable -> v2_partial_patch` (`8` SHA-256-hashed `EvidenceItem`s in `docker_lab_v3.db`) verified `clm_dkr_xss` and `clm_dkr_debug` (`VERIFIED -> STALE -> REJECTED`), preserved `clm_dkr_xfo` (`VERIFIED`), verified negative scope blocks (`example.com`, `/etc/passwd`), and exposed an honest registry boundary on `"insecure_session_cookie"` safely abstaining as `INCONCLUSIVE (UNSUPPORTED_CLAIM_TYPE)`. Details: [DOCKER_LAB_VALIDATION.md](file:///d:/VAPT_PAPER/docs/v3/DOCKER_LAB_VALIDATION.md).

---

## 3. Model Diversity Results (`qwen2.5:3b` vs. `llama3.2:1b`)

Hardware inspection (`15.4 GiB` RAM; Ollama `0.32.13` CPU inference with `total_vram="0 B"`; `D:\OllamaModels`) confirmed `llama3.2:1b` (`1.2B`, `llama` family, `Q8_0`, `1.32 GB`, SHA-256 `baf6a787fdffd633537aa2eb51cfd54cb93ff08e28040095462bb63daf552878`) as a feasible cross-family second model. Keeping populations completely separate across `240` runs:
- **Unconstrained LLM Degradation (`B`):** `llama3.2:1b` incurred `123/418` (`29.4%`) total errors (`46` malformed/schema errors, `72` hallucinated refs, `5` timeouts `>120s`, `18` Config B fallbacks vs. `44/418` `10.5%` on `qwen2.5:3b` `v2`), lowering Config B exact match (`0.0417 -> 0.0208`) and raising pooled unsupported claim rate (`0.7949 -> 0.8824`).
- **Verifier Protection (`C–E`):** Configs C, D, and E replicated identical accuracy (`0.5000`, `0.7500`, `1.0000`), `0.0000` unsupported claims in D–E, and confirmatory `E vs B` (`+0.9792`, `Holm p=0.000300`) and `C vs B` (`+0.4792`, `Holm p=0.001953`). Config E completion dropped to `0.9792` due to one idle-window stall (`VB-15` s202). Details: [MODEL_DIVERSITY_VALIDATION.md](file:///d:/VAPT_PAPER/docs/v3/MODEL_DIVERSITY_VALIDATION.md).

---

## 4. External Validation Results (`EXP-EXT-V3`)

Against an unseen 6-route micro-portal application ([external_app.py](file:///d:/VAPT_PAPER/src/veritas/lab/external_app.py)) with `8` pre-specified leakage-isolated scenarios (`EXT-01`–`EXT-08`), VERITAS achieved **`8/8` (`100.0%`)** and **`0` unsupported claims** (`27.28 s` / `17.50 s` advisory live `qwen2.5:3b` latency), whereas the unverified baseline scored **`2/8` (`25.0%`)** with **`6` unsupported `VERIFIED` promotions**. Details: [EXTERNAL_VALIDATION_PROTOCOL.md](file:///d:/VAPT_PAPER/docs/v3/EXTERNAL_VALIDATION_PROTOCOL.md) and [EXTERNAL_VALIDATION_RESULTS.md](file:///d:/VAPT_PAPER/docs/v3/EXTERNAL_VALIDATION_RESULTS.md).

---

## 5. Statistical Integrity Findings

Mathematical audit of [stats.py](file:///d:/VAPT_PAPER/src/veritas/eval/stats.py) and [metrics.py](file:///d:/VAPT_PAPER/src/veritas/eval/metrics.py) verified genuine `N=24` scenario-level clustering (`R=2` seeds collapsed before differencing), separated pooled ratio FDR (`config_summary.json`) from unweighted scenario averages (`statistical_analysis.json`), documented the non-computational `N=10` literal string in `unit_of_independence`, and proved why `D vs C` and `E vs D` (`k=6` discordant pairs each) yield minimum possible two-sided exact `p = 0.03125` and `Holm p = 0.0625` — **strictly exploratory**, never statistically significant at `alpha = 0.05`. Details: [STATISTICAL_INTEGRITY_REPORT.md](file:///d:/VAPT_PAPER/docs/v3/STATISTICAL_INTEGRITY_REPORT.md).

---

## 6. Updated Research-Gap Assessment

Expanded verification (`12` peer-reviewed venues, `1` NIST standard, `6` preprints across IEEE Access, IEEE CSR, IEEE/ACM ICSE, ACM CCS, ACM ARES, ACM ASIA CCS, ACM AIware, ICLR, ICML, EMNLP, USENIX Security, MICRO, NIST SP 800-115, arXiv) surfaced critical overlaps with **`ProveRAG`** (`DOI 10.1109/ACCESS.2025.3638251`) and **`VEX-Bench`** (`EMNLP '26`) in textual/VEX provenance, **`RESTler`** (`DOI 10.1109/ICSE.2019.00083`) in stateful API testing, and **`PentestGPT`/`PentestAgent`/`PenHeal`/`Cybench`/`CVE-Bench`** in LLM offensive pipelines. VERITAS narrows its contribution to runtime HTTP evidence-envelope integrity, property-level selective invalidation, and deterministic abstention (`INCONCLUSIVE`/`REJECTED`). Details: [UPDATED_RELATED_WORK.md](file:///d:/VAPT_PAPER/docs/v3/UPDATED_RELATED_WORK.md), [RESEARCH_GAP_VALIDATION.md](file:///d:/VAPT_PAPER/docs/v3/RESEARCH_GAP_VALIDATION.md), [REFERENCES_AUDIT.md](file:///d:/VAPT_PAPER/docs/v3/REFERENCES_AUDIT.md).

---

## 7. Manuscript Claim-to-Evidence Summary

From [MANUSCRIPT_READINESS_AUDIT.md](file:///d:/VAPT_PAPER/docs/v3/MANUSCRIPT_READINESS_AUDIT.md):
- **Fully supported (3 claims):** Confirmatory verification (`C vs B`) and complete-pipeline (`E vs A/B/C`) gains (`C1`, `C2`), and cross-model error resilience (`qwen2.5:3b` vs. `llama3.2:1b`, `C3`).
- **Exploratory (1 claim):** Isolated `D vs C` and `E vs D` step gains (`+0.2500`, `6/0`, `Holm p=0.0625`, `C4`).
- **Partially supported (1 claim):** Generalization across containerized and unseen local synthetic HTTP apps (`C5`).
- **Requires additional validation / Unsupported (2 claims):** Real-world enterprise / public CVE benchmark efficacy (`C6`), and claiming a finished PRISMA systematic literature review (`C7`).

---

## 8. Remaining Limitations

1. **Synthetic Target Boundary:** All HTTP targets (`SyntheticLabHttpServer`, Docker `veritas-synthetic-lab`, `ExternalPortalAppServer`) and `VB-01`–`VB-24` remain local deliberately vulnerable synthetic targets, not real multi-host CVEs (e.g., `CVE-Bench` / OWASP Juice Shop).
2. **CPU-Only Small Quantized Models:** Ollama `0.32.13` evaluated `qwen2.5:3b` and `llama3.2:1b` on CPU (`total_vram="0 B"`); larger models (`7B+`, frontier open-weight models) on GPU were not run.
3. **Exploratory Power on Isolated `D vs C` and `E vs D`:** Limited by `k=6` discordant scenarios (`Holm p=0.0625`).
4. **Incomplete Formal SLR Screening Exports:** Institutional IEEE Xplore / ScienceDirect / SpringerLink bulk CSV/RIS exports remain pending.
5. **Cosmetic Metadata Label:** `stats.py#L110` / `unit_of_independence` prints `"N=10"` text inside `statistical_analysis.json` alongside actual `n_scenarios: 24`.

---

## 9. Exact Reproduction Commands (`v0.3.0-validation`)

```powershell
# A. Start local Ollama daemon & verify pulled models (D:\OllamaModels)
$env:OLLAMA_MODELS="D:\OllamaModels"
& "$env:LOCALAPPDATA\Programs\Ollama\ollama.exe" serve

# B. Run Section 2 Independent Replication (qwen2.5:3b, 240 runs -> experiments/v3/replication/)
$env:OPENBLAS_NUM_THREADS="1"
.\.venv\Scripts\python.exe scripts/run_ablation_v2.py --config experiments/configs/ablation_v3_replication.yaml --root .

# C. Run Section 3 Isolated Docker Compose Validation (after Docker Desktop backend is running)
.\.venv\Scripts\python.exe scripts/run_docker_lab_validation.py

# D. Pull & Run Section 4 Second Model (llama3.2:1b, 240 runs -> experiments/v3/model_llama32_1b/)
& "$env:LOCALAPPDATA\Programs\Ollama\ollama.exe" pull llama3.2:1b
$env:OPENBLAS_NUM_THREADS="1"
.\.venv\Scripts\python.exe scripts/run_ablation_v2.py --config experiments/configs/ablation_v3_llama32_1b.yaml --root .

# E. Generate & Run Section 5 External Validation (EXT-01..EXT-08 on ExternalPortalAppServer)
.\.venv\Scripts\python.exe scripts/generate_external_validation_v3.py
.\.venv\Scripts\python.exe scripts/run_external_validation.py

# F. Run Complete Automated Test Suite (54 tests)
$env:OPENBLAS_NUM_THREADS="1"
.\.venv\Scripts\python.exe -m pytest -v
```

---

## 10. Final Stage 16 Task Disposition Matrix

| Task | Disposition | Notes / Verification Reference |
|---|---|---|
| 1. Freeze & preserve `v0.2.0` (`v0.2.0-research-freeze` + `v0.3.0-validation`) | **Completed** | Zero diff vs `v0.2.0-research-freeze` verified via `git diff`. |
| 2. Independent experimental replication (`240` runs) | **Completed** | `A/C/D/E` identical (`0.0000` delta); `B` minor timeout discrepancy documented honestly. |
| 3. Docker-based isolated lab validation | **Completed** | Container `veritas-synthetic-lab` (`127.0.0.1:18089`, `read_only`, `CapDrop=ALL`) validated `v1 -> v2`. |
| 4. Second local open-weight model (`llama3.2:1b`) | **Completed** | Separate 240-run sweep verified robustness against `123` errors / `46` malformed / `5` timeouts. |
| 5. Pre-specified external validation (`EXP-EXT-V3`) | **Completed** | `8/8` passed vs `2/8` baseline (`0` vs `6` unsupported claims); `3/3` pytest tests pass. |
| 6. Statistical integrity audit | **Completed** | Confirmatory vs exploratory (`D vs C`, `E vs D` `Holm p=0.0625`) & pooled vs scenario means proved. |
| 7. Literature & reference verification | **Partially completed** | Targeted multi-venue DOI audit finished (`19` verified refs); bulk ScienceDirect/IEEE Xplore PRISMA CSV export remains **Pending**. |
| 8. Manuscript readiness claim-to-evidence audit | **Completed** | Every claim categorized (`3` Fully supported, `1` Exploratory, `1` Partially supported, `1` Requires validation, `1` Unsupported). |
| 9. Real-world CVE benchmark & 7B+ GPU evaluation | **Pending / Out of Scope for v0.3.0** | Explicitly identified as future work in `MANUSCRIPT_READINESS_AUDIT.md`. |
