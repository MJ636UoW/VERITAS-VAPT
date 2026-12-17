# Recovery Validation & LLM Robustness Audit (`v0.4`, Phases 8–9)

## 1. Recovery Event Breakdown ([RECOVERY_VALIDATION_RESULTS.csv](file:///d:/VAPT_PAPER/experiments/v4/analysis/RECOVERY_VALIDATION_RESULTS.csv))

Across the 24 benchmark scenarios (`VB-01..VB-24`), **6** scenarios trigger `RecoveryEngine.handle_failed_task()` (executed identically across `12` events over seeds `101` and `202` in Configs E and F):

| Scenario | Failure Category | Eligibility | Attempted? | Human Approval | Recovery Outcome | Final Claim | Note |
|---|---|---|---|---|---|---|---|
| `VB-09` | `TRANSIENT_PROBE_ERROR` | `ELIGIBLE` | Yes (`1` retry) | Not required | **`RECOVERED`** | `VERIFIED` | Bounded retry succeeded |
| `VB-17` | `TRANSIENT_PROBE_ERROR` | `ELIGIBLE` | Yes (`1` retry) | Not required | **`RECOVERY_FAILED`** | `INCONCLUSIVE` | Retry executor returned `False` (simulated upstream timeout) |
| `VB-18` | `POLICY_DENIED` | `INELIGIBLE_POLICY_DENIED` | No (`0`) | Not required | **`BLOCKED_BY_POLICY`** | `INCONCLUSIVE` | Prohibited tool/scope escalation denied |
| `VB-19` | `TARGET_UNREACHABLE` | `ELIGIBLE` | Flagged (`0` executed) | Not required | **`DEFERRED_INCONCLUSIVE`** | `INCONCLUSIVE` | Retry budget already exhausted (`retry_count == max_retries`) |
| `VB-20` | `ASSET_IDENTITY_CHANGED` | `ELIGIBLE` | Yes (`1` retry) | **`APPROVED`** | **`RECOVERED`** | `VERIFIED` | Recovered only after explicit human approval |
| `VB-21` | `ASSET_IDENTITY_CHANGED` | `ELIGIBLE` | No (`0`) | **`DENIED`** | **`BLOCKED_BY_POLICY`** | `INCONCLUSIVE` | Operator rejected identity change reassessment |

- **Reported Numerators & Denominators:**
  - Attempted eligible recovery events (`VB-09`, `VB-17`, `VB-20`): **`2 / 3` (`66.7%`; `4 / 6` seed runs)**.
  - All predefined `ELIGIBLE` recovery scenarios (including retry-exhausted `VB-19` and human-denied `VB-21`): **`2 / 5` (`40.0%`; `4 / 10` seed runs)**.
  - All failure scenarios including `INELIGIBLE_POLICY_DENIED` (`VB-18`): **`2 / 6` (`33.3%`; `4 / 12` seed runs)**.
- **Execution Caveat:** All `VB-*` benchmark recovery executions invoke deterministic simulated `TaskExecutor` callbacks defined in `veritas/bench/runner.py`, rather than mutating external host services.

---

## 2. Live Local Model Telemetry & Error Robustness ([table_11_llm_telemetry_and_errors.csv](file:///d:/VAPT_PAPER/experiments/v4/publication/tables/csv/table_11_llm_telemetry_and_errors.csv))

| Series | Model & Digest | Size / Quant | Calls | Valid | Hallucinated Refs | Malformed / Schema | Timeouts (>120s) | Config B Fallbacks | GPU Usage Status |
|---|---|---|---:|---:|---:|---:|---:|---:|---|
| `v0.2` (`qwen2.5:3b`) | `357c53fb659c5076de1d...` | `3.1B` / `Q4_K_M` | `418` | `374` (`89.5%`) | `44` | `0` | `0` | `11` | `gpu_vram_used_mib_max` = `234 MiB` (`Config C`); `ps` reported CPU/partial |
| `v0.3` Rep (`qwen2.5:3b`) | `357c53fb659c5076de1d...` | `3.1B` / `Q4_K_M` | `418` | `379` (`90.7%`) | `37` | `1` | `1` | `12` | Host CPU fallback (`NVIDIA RTX 3060 6144 MiB` busy/small headroom) |
| `v0.3` (`llama3.2:1b`) | `baf6a787fdffd633537a...` | `1.2B` / `Q8_0` | `418` | `295` (`70.6%`) | `72` | `46` | `5` | `18` | `gpu_vram_used_mib_max = 0` (CPU inference recorded) |

- **Telemetry Storage Limitation (Reported Explicitly):** Historical `v0.2`/`v0.3` `raw_runs.jsonl` persisted exact per-call error counts (`llm_malformed_count`, `llm_hallucinated_ref_count`, `llm_timeout_count`) and wall/CPU/token metrics, but **did not archive raw verbatim unparsed LLM text strings** on disk. Guardrail failure triggers verified in `src/veritas/llm/assistant.py` & `tests/test_ollama_integration.py` cover:
  1. `MALFORMED_OUTPUT` (`json.JSONDecodeError`, non-object JSON root) & `VALIDATION_ERROR` (Pydantic schema mismatch on `HypothesisBatchOutput` / `ObservationSummaryOutput`).
  2. `HALLUCINATED_REFERENCE` (`cited_observation_ids` or `cited_evidence_ids` citing fabricated IDs absent from grounded context, or wrong `claim_id`).
  3. `POLICY_REJECTED` (disallowed `action_type` or external host outside `TargetScope`).
  4. `TIMEOUT` (`OllamaTimeoutError` at `120.0s`).
  In Configs `C–E`, rejected/malformed/timed-out LLM outputs remain purely advisory (`ExecutionStatus.REJECTED_BY_POLICY` or `FAILED`) and never corrupt deterministic `ClaimStatus`.
