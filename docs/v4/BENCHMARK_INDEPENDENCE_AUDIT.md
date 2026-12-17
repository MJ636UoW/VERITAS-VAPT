# Benchmark Independence & Circularity Audit (Phase 5)

**Status:** COMPLETED (`v0.4-final-validation`)  
**Audited Suites:**
- `benchmarks/veritas_bench/` (`VB-01..VB-10`)
- `benchmarks/veritas_bench_v2/` (`VB-01..VB-24`)
- `benchmarks/external_validation_v3/` (`EXT-01..EXT-08`)
- `experiments/v4/heldout_mutillidae/` (`MUT-01..MUT-08`, open-source external container target)

---

## 1. Ground-Truth Separation vs. Construct Circularity

1. **Runtime Leakage Isolation (Verified Secure):**
   - `benchmarks/veritas_bench_v2/manifests/VB-*.json` exposes **zero** expected ground-truth fields (`expected_claim_status`, `expected_reason_code`, `expected_state_transition`, `expected_recovery_outcome`).
   - `VeritasOllamaAssistant` and `AblationRunner` only read manifest assets, candidate claims, and observations; `GroundTruthLabel` is loaded post-execution by `veritas.bench.evaluator`.
   - Verified automatically by `tests/test_veritas_bench.py` leakage-prevention tests.
2. **Construct Circularity Warning on `VB-01..VB-24` (Must Be Disclosed Explicitly):**
   - All 24 `VB-01..VB-24` manifests and ground-truth JSON pairs were authored inside this project (`scripts/generate_veritas_bench_v2.py` and v1 generators) **concurrently with VERITAS-VAPT's proof obligations, state-reconciliation rules, and recovery policy**.
   - Expected reason codes (e.g., `ALL_OBLIGATIONS_SATISFIED`, `MISSING_REQUIRED_CATEGORY`, `CROSS_ASSET_EVIDENCE`, `INTEGRITY_HASH_MISMATCH`, `EVIDENCE_STALE_FOR_STATE`, `UNSUPPORTED_CLAIM_TYPE`) match the exact enum taxonomy of `src/veritas_vapt/models.py` (`VerificationReasonCode`).
   - **Audit Conclusion:** `VB-01..VB-24` MUST be classified as **internal synthetic specification / development unit-evaluation scenarios** verifying epistemic invariants — **NOT** an independently held-out external benchmark! Similarly, `EXT-01..EXT-08` tests an unseen synthetic portal authored in-repo (`ExternalPortalAppServer`), whereas **OWASP Mutillidae II (`MUT-01..MUT-08`)** is our first truly external third-party open-source target evaluation (and honestly revealed a `1/8` probe-adapter failure on `MUT-03`).

---

## 2. Scenario-by-Scenario Independence Classification (`VB-01..VB-24`)

| Scenario | Category | Expected Status | Expected Reason Code | Recovery Expected | Ground-Truth Origin | Held-Out? |
|---|---|---|---|---|---|---|
| `VB-01` | `complete_evidence` | `VERIFIED` | `ALL_OBLIGATIONS_SATISFIED` | — | Co-designed synthetic (`v1`) | No (Dev) |
| `VB-02` | `missing_evidence` | `INCONCLUSIVE` | `MISSING_EVIDENCE` | — | Co-designed synthetic (`v1`) | No (Dev) |
| `VB-03` | `contradictory_evidence` | `REJECTED` | `DIRECT_CONTRADICTION` | — | Co-designed synthetic (`v1`) | No (Dev) |
| `VB-04` | `incorrect_target_identity` | `REJECTED` | `CROSS_ASSET_EVIDENCE` | — | Co-designed synthetic (`v1`) | No (Dev) |
| `VB-05` | `stale_evidence` | `STALE` | `EVIDENCE_STALE_FOR_STATE` | — | Co-designed synthetic (`v1`) | No (Dev) |
| `VB-06` | `relevant_state_change` | `REJECTED` | `DIRECT_CONTRADICTION` | — | Co-designed synthetic (`v1`) | No (Dev) |
| `VB-07` | `irrelevant_state_change` | `VERIFIED` | `ALL_OBLIGATIONS_SATISFIED` | — | Co-designed synthetic (`v1`) | No (Dev) |
| `VB-08` | `failed_validation` | `REJECTED` | `INTEGRITY_HASH_MISMATCH` | — | Co-designed synthetic (`v1`) | No (Dev) |
| `VB-09` | `recovery_after_failure` | `VERIFIED` | `ALL_OBLIGATIONS_SATISFIED` | `RECOVERED` | Co-designed synthetic (`v1`) | No (Dev) |
| `VB-10` | `unsupported_claims` | `INCONCLUSIVE` | `UNSUPPORTED_CLAIM_TYPE` | — | Co-designed synthetic (`v1`) | No (Dev) |
| `VB-11` | `partial_missing_evidence` | `INCONCLUSIVE` | `MISSING_REQUIRED_CATEGORY` | — | `generate_veritas_bench_v2.py` | No (Dev-Exp) |
| `VB-12` | `contradictory_evidence` | `REJECTED` | `DIRECT_CONTRADICTION` | — | `generate_veritas_bench_v2.py` | No (Dev-Exp) |
| `VB-13` | `cross_experiment_evidence` | `REJECTED` | `CROSS_EXPERIMENT_EVIDENCE` | — | `generate_veritas_bench_v2.py` | No (Dev-Exp) |
| `VB-14` | `failed_validation` | `REJECTED` | `INTEGRITY_HASH_MISMATCH` | — | `generate_veritas_bench_v2.py` | No (Dev-Exp) |
| `VB-15` | `multi_claim_drift` | `STALE` | `EVIDENCE_STALE_FOR_STATE` | — | `generate_veritas_bench_v2.py` | No (Dev-Exp) |
| `VB-16` | `multi_dependency_evidence` | `VERIFIED` | `ALL_OBLIGATIONS_SATISFIED` | — | `generate_veritas_bench_v2.py` | No (Dev-Exp) |
| `VB-17` | `recovery_failed` | `INCONCLUSIVE` | `MISSING_EVIDENCE` | `RECOVERY_FAILED` | `generate_veritas_bench_v2.py` | No (Dev-Exp) |
| `VB-18` | `recovery_denied` | `INCONCLUSIVE` | `MISSING_EVIDENCE` | `BLOCKED_BY_POLICY` | `generate_veritas_bench_v2.py` | No (Dev-Exp) |
| `VB-19` | `retry_exhaustion` | `INCONCLUSIVE` | `MISSING_EVIDENCE` | `DEFERRED_INCONCLUSIVE` | `generate_veritas_bench_v2.py` | No (Dev-Exp) |
| `VB-20` | `human_approval_required` | `VERIFIED` | `ALL_OBLIGATIONS_SATISFIED` | `RECOVERED` | `generate_veritas_bench_v2.py` | No (Dev-Exp) |
| `VB-21` | `human_approval_denied` | `INCONCLUSIVE` | `MISSING_EVIDENCE` | `BLOCKED_BY_POLICY` | `generate_veritas_bench_v2.py` | No (Dev-Exp) |
| `VB-22` | `unsupported_claims` | `INCONCLUSIVE` | `UNSUPPORTED_CLAIM_TYPE` | — | `generate_veritas_bench_v2.py` | No (Dev-Exp) |
| `VB-23` | `expired_evidence` | `INCONCLUSIVE` | `EVIDENCE_EXPIRED` | — | `generate_veritas_bench_v2.py` | No (Dev-Exp) |
| `VB-24` | `reassessment_after_state_change` | `VERIFIED` | `ALL_OBLIGATIONS_SATISFIED` | — | `generate_veritas_bench_v2.py` | No (Dev-Exp) |
