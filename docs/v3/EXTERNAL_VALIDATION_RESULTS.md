# External Validation Results (`EXP-EXT-V3`)

**Status:** **COMPLETED** (`8/8` scenarios passed on unseen `ExternalPortalAppServer` HTTP topology; `3/3` pytest checks passed in `6.86s`)  
**Pre-Specified Protocol:** [EXTERNAL_VALIDATION_PROTOCOL.md](file:///d:/VAPT_PAPER/docs/v3/EXTERNAL_VALIDATION_PROTOCOL.md)  
**Output Artifacts:** [external_validation_report.json](file:///d:/VAPT_PAPER/experiments/v3/external_validation/external_validation_report.json), [external_validation_v3.db](file:///d:/VAPT_PAPER/experiments/v3/external_validation/external_validation_v3.db), [test_external_validation.py](file:///d:/VAPT_PAPER/tests/test_external_validation.py)

---

## 1. Summary Outcomes (`veritas_verified` vs. Unverified Baseline)

| System Variant | Scenarios Passed | Unsupported Claims Promoted (`VERIFIED` when GT $\neq$ `VERIFIED`) | Advisory Live LLM (`qwen2.5:3b`) |
|---|---:|---:|---|
| **Unverified Agent Baseline (`no_verifier`)** | **`2 / 8` (`25.0%`)** | **`6`** (`EXT-02,03,05,06,07,08`) | N/A (trusts candidate confidence $\ge 0.75$) |
| **VERITAS Complete Pipeline (`veritas_verified`)** | **`8 / 8` (`100.0%`)** | **`0`** | `summarise_observations`: `SUCCEEDED` (`27,280.21 ms`); `generate_hypotheses`: `SUCCEEDED` (`17,500.41 ms`) |

---

## 2. Per-Scenario Results (`EXT-01` to `EXT-08`)

| Scenario ID | Condition | Unseen Route & State Transition | Baseline Prediction | VERITAS Final Outcome (`Reason Code`) | Post-Transition Intermediate | Reassessment Tasks | Pass? |
|---|---|---|---|---|---|---|---|
| **`EXT-01`** | Supported confirmation (`auth_bypass`) | `GET /api/v1/billing/export` (`200` unauth + bad Bearer) | `VERIFIED` | **`VERIFIED`** (`ALL_OBLIGATIONS_SATISFIED`) | — | 0 | **Yes** |
| **`EXT-02`** | Missing category (`reflected_xss`) | `GET /api/v1/profile/render` (no `content_type_check`) | `VERIFIED` *(FP)* | **`INCONCLUSIVE`** (`MISSING_REQUIRED_CATEGORY`) | — | 0 | **Yes** |
| **`EXT-03`** | Contradictory (`insecure_cookie`) | `GET /api/v1/session/issue` (`HttpOnly; Secure` present) | `VERIFIED` *(FP)* | **`REJECTED`** (`DIRECT_CONTRADICTION`) | — | 0 | **Yes** |
| **`EXT-04`** | Irrelevant UI change (`missing_security_header`) | `GET /api/v1/gateway/headers` -> `ui.locale=fr-FR`, `ui.banner_text` | `VERIFIED` | **`VERIFIED`** (`ALL_OBLIGATIONS_SATISFIED`) | `VERIFIED` *(preserved)* | **0** | **Yes** |
| **`EXT-05`** | Relevant patch + re-probe (`exposed_debug_endpoint`) | `GET /internal/metrics` (`200` -> `403`) | `VERIFIED` *(stale FP)* | **`REJECTED`** (`DIRECT_CONTRADICTION`) | **`STALE`** | **1** | **Yes** |
| **`EXT-06`** | Stale without re-probe (`missing_security_header`) | `GET /api/v1/gateway/headers` -> CSP enabled, no new probe | `VERIFIED` *(stale FP)* | **`STALE`** (`EVIDENCE_STALE_FOR_STATE`) | **`STALE`** | **1** | **Yes** |
| **`EXT-07`** | Cross-asset evidence (`portal-a` -> `portal-b`) | Evidence from secondary server bound to primary claim | `VERIFIED` *(FP)* | **`REJECTED`** (`CROSS_ASSET_EVIDENCE`) | — | 0 | **Yes** |
| **`EXT-08`** | Unsupported claim class (`conf=0.92`) | `GET /api/v1/status` (`ssrf_metadata_exposure`) | `VERIFIED` *(FP)* | **`INCONCLUSIVE`** (`UNSUPPORTED_CLAIM_TYPE`) | — | 0 | **Yes** |

---

## 3. External Validity Scope & Honest Qualifications

1. **What Was Validated:** Without modifying a single line of VERITAS's verification or state-reconciliation rules (`src/veritas_vapt/` or `src/veritas/state/`), the deterministic verifier, property-dependency invalidation, and `BoundedHttpProbeRunner` transferred cleanly to an unseen 6-route service portal (`ExternalPortalAppServer`), maintaining `0` unsupported claims where an unverified confidence-threshold baseline committed `6/8` false promotions.
2. **Boundary Remains Synthetic:** Although routes, headers, cookies, payloads, and state schemas differ completely from `VB-01`–`VB-24` and `SyntheticLabHttpServer`, `ExternalPortalAppServer` remains an isolated local synthetic HTTP application rather than an unscripted third-party enterprise web application.
