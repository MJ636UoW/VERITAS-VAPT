# Research Limitations and Threats to Validity (`v0.1.0`)

This document consolidates the verified technical, experimental, statistical, and operational limitations identified during pre-publication auditing of VERITAS-VAPT.

---

## 1. Internal Validity & Experimental Limitations

1. **Simulated LLM Loopback Execution Instead of Live `qwen2.5:3b` Weights:**  
   During both unit tests and the 250-run ablation (`veritas_ablation_v1`), `http://127.0.0.1:11434/api/tags` returned `ConnectionRefusedError [WinError 10061]`. All LLM-enabled configurations (`B`–`E`) therefore executed against `SeededLocalOllamaServer` (`inference_mode = seeded_local_ollama_stub`). Although requests exercised real loopback HTTP serialization, Pydantic validation, hallucination guards, and `nvidia-smi` polling, they **do not** empirically establish `qwen2.5:3b` hallucination rates, malformed-JSON frequency, neural latency (`222.92 ms` reflects stub sleep + subprocess telemetry overhead), or GPU VRAM footprint (`0.0 MiB` delta).
2. **Threshold & Heuristic Sensitivity in Baselines A and B:**  
   Config A uses a deterministic single-observation rule matcher and Config B promotes LLM hypotheses when `model_confidence >= 0.75` under stubbed `temperature = 0.3` Gaussian confidence perturbation. Different baseline thresholds or prompt formulations could alter Config B's false-positive and seed-variance rates.
3. **Recovery Coverage Inside Benchmark vs. Unit Suite:**  
   In VERITAS-Bench `VB-01`–`VB-10`, `VB-09` exercises an eligible transient failure (`TRANSIENT_PROBE_ERROR`) that recovers successfully (`5/5` in Config E). Policy-denied failures, scope-expansion rejections, unsafe command blocking, retry exhaustion, and human approval denials are verified in `tests/test_recovery_engine.py`, not yet inside benchmark manifest sweeps.

---

## 2. External Validity & Construct Scope

1. **Synthetic Scenario Manifests Only (No Live Probe Execution):**  
   Observations in `VB-01`–`VB-10` replay controlled JSON manifests on synthetic `.lab` identifiers (`search.lab`, `auth.lab`, etc.). Bounded HTTP probe runners, FastAPI REST endpoints, and live Docker vulnerable lab environments (comparable to AutoPenBench or PentestEval containers) are unimplemented.
2. **Closed Proof-Obligation Registry:**  
   The deterministic verifier supports 6 registered vulnerability classes (`missing_security_header`, `reflected_xss`, `exposed_debug_endpoint`, `sql_injection`, `insecure_cookie`, `auth_bypass`). Novel or unregistered claim classes (e.g., `timing_side_channel` in `VB-10`) intentionally yield `INCONCLUSIVE (UNSUPPORTED_CLAIM_TYPE)` until a deterministic obligation is authored.
3. **Rule-Based Dependency Authoring Assumption:**  
   Selective state reconciliation (`StateReconciliationEngine`) relies on explicit `PropertyDependency` annotations (`EXACT`, `PREFIX`, `ANY_PROPERTY`). Incorrectly omitting or over-broadening property dependencies at observation registration time degrades either precision (false preservation) or selectivity (over-invalidation).

---

## 3. Statistical Power & Benchmark Size

1. **Small Scenario Sample Size ($N = 10$):**  
   Respecting strict statistical independence (aggregating the $R = 5$ repeated seeds per scenario rather than treating $50$ `(scenario, seed)` pairs as independent samples), pairwise tests have $N = 10$ independent observations. While Config E significantly outperforms Configs A and B on Benchmark Exact Match (`Holm p = 0.0234`) and Config B on per-scenario Unsupported Claim Rate (`Holm p = 0.0469`), intermediate ablations targeting narrow scenario subsets (`D vs C` on 3 state-transition scenarios, Holm `p = 0.50`; `E vs D` on 1 recovery scenario, `p = 1.00`) lack statistical power at $\alpha = 0.05$.

---

## 4. Security, Privacy & Documentation Audit Observations

1. **Residual Prompt Injection Surface:**  
   As documented in [docs/THREAT_MODEL.md](THREAT_MODEL.md), untrusted target strings in `raw_payload` are serialized into `GROUNDED_CONTEXT` for the local LLM. While post-output Pydantic guards prevent command execution, scope expansion, ID fabrication, and self-verification, adversarial prompt text inside HTTP banners could degrade non-authoritative summaries/hypotheses when using live LLMs.
2. **Minor Test & Documentation Drift:**  
   - Four secondary utility functions (`configure_logging`, `outcome_to_claim_status`, `get_schema_version`, `list_invalidation_events`) are exercised indirectly rather than by isolated unit tests.
   - Early design diagram labels in [docs/ARCHITECTURE.md](ARCHITECTURE.md) still label Components 8–10 `(Partial)`/`(Proposed)` despite later implementation of `src/veritas/recovery/`, `src/veritas/bench/`, and `src/veritas/eval/` (while Component 3's live probe runner and REST API remain unimplemented).
   - Git commit history retains the local repository author email metadata (`MJ636UoW <mandarj2412@gmail.com>`), whereas all staged release artifacts in `releases/v0.1.0/`, `CITATION.cff`, and `.zenodo.json` scrub emails and local paths (`0` PII findings).
