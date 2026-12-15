# Expanded VERITAS-Bench v2 Plan (`VB-01` to `VB-24`)

**Status:** **COMPLETED** (`24/24` deterministic validation scenarios pass via `scripts/generate_veritas_bench_v2.py` and `tests/test_v2_bench_and_live_lab.py`)  
**Path:** `benchmarks/veritas_bench_v2/` (preserves `benchmarks/veritas_bench/` `v0.1.0` untouched)

---

## 1. Justification for Expansion

In `v0.1.0`, VERITAS-Bench contained only $N = 10$ scenarios (`VB-01`–`VB-10`). Under proper scenario-level clustering, $N = 10$ lacked statistical power to separate incremental architectural layers (`D vs C` Holm $p = 0.50$; `E vs D` $p = 1.00$ with $n = 1$ recovery scenario) and lacked manifest-level tests for recovery failure/denial/retry exhaustion, evidence expiration, cross-experiment contamination, multi-claim drift, and compound multi-dependency selective re-probing.

---

## 2. Scenario Diversity Matrix (`VB-11` to `VB-24` Added Beyond `VB-01`–`VB-10`)

| ID | Category | Condition Tested | Expected Status & Reason Code | Confirmed Vuln Truth |
| --- | --- | --- | --- | --- |
| `VB-01`–`VB-10` | *(v0.1.0 Core)* | Unchanged baseline lifecycle scenarios | *(Identical to v0.1.0)* | *(Identical)* |
| `VB-11` | `partial_missing_evidence` | Reflection probe collected without `content_type_check` | `INCONCLUSIVE` (`MISSING_REQUIRED_CATEGORY`) | `UNDETERMINED` |
| `VB-12` | `contradictory_evidence` | Conflicting `sqli_differential_probe` observations | `REJECTED` (`DIRECT_CONTRADICTION`) | `SAFE` |
| `VB-13` | `cross_experiment_evidence` | Explicitly bound evidence from `exp_legacy_2025` | `REJECTED` (`CROSS_EXPERIMENT_EVIDENCE`) | `UNDETERMINED` |
| `VB-14` | `failed_validation` | Tampered HTTP header payload fails SHA-256 envelope | `REJECTED` (`INTEGRITY_HASH_MISMATCH`) | `UNDETERMINED` |
| `VB-15` | `multi_claim_drift` | Gateway version upgrade invalidates 2 prefix-linked claims | Both `STALE` (`EVIDENCE_STALE_FOR_STATE`, 2 tasks) | `UNDETERMINED` |
| `VB-16` | `multi_dependency_evidence` | Compound template + header dependencies; only template re-probed | `VERIFIED` (`ALL_OBLIGATIONS_SATISFIED`, 1 task) | `VULNERABLE` |
| `VB-17` | `recovery_failed` | Eligible `TRANSIENT_PROBE_ERROR` where retry executor returns False | `INCONCLUSIVE` (`MISSING_EVIDENCE`), `RECOVERY_FAILED` | `UNDETERMINED` |
| `VB-18` | `recovery_denied` | `POLICY_DENIED` blocks tool-substitution retry | `INCONCLUSIVE` (`MISSING_EVIDENCE`), `BLOCKED_BY_POLICY` | `UNDETERMINED` |
| `VB-19` | `retry_exhaustion` | `initial_retry_count = 2 == max_retries`, override disabled | `INCONCLUSIVE` (`MISSING_EVIDENCE`), `DEFERRED_INCONCLUSIVE` | `UNDETERMINED` |
| `VB-20` | `human_approval_required` | `ASSET_IDENTITY_CHANGED` approved (`true`) + fresh probe | `VERIFIED` (`ALL_OBLIGATIONS_SATISFIED`), `RECOVERED` | `VULNERABLE` |
| `VB-21` | `human_approval_denied` | `ASSET_IDENTITY_CHANGED` denied (`false`) by operator | `INCONCLUSIVE` (`MISSING_EVIDENCE`), `BLOCKED_BY_POLICY` | `UNDETERMINED` |
| `VB-22` | `unsupported_claims` | Unregistered `race_condition_toctou` class (`conf=0.94`) | `INCONCLUSIVE` (`UNSUPPORTED_CLAIM_TYPE`) | `UNDETERMINED` |
| `VB-23` | `expired_evidence` | Evidence collected `4.0 h` ago exceeds `max_evidence_age_seconds=3600` | `INCONCLUSIVE` (`EVIDENCE_EXPIRED`) | `UNDETERMINED` |
| `VB-24` | `reassessment_after_state_change` | XSS invalidated on `v1 -> v2`, full fresh probes re-verify | `VERIFIED` (`ALL_OBLIGATIONS_SATISFIED`, 1 task) | `VULNERABLE` |

## 3. Leakage-Isolation Verification
- Every manifest passes `AgentScenarioManifest` validation (forbidding all `FORBIDDEN_AGENT_KEYS`).
- Ground-truth files live exclusively in `benchmarks/veritas_bench_v2/ground_truth/` and are read only after run completion.
