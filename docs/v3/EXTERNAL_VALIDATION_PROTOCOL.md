# Pre-Specified External Validation Protocol (`EXP-EXT-V3`)

**Status:** **Protocol Pre-Specified (`2026-12-16`)** (Defined prior to running `scripts/run_external_validation.py`)  
**Target Independence:** Evaluates VERITAS-VAPT against [ExternalPortalAppServer](file:///d:/VAPT_PAPER/src/veritas/lab/external_app.py), an isolated second HTTP micro-portal & billing/gateway service with routes (`/api/v1/status`, `/api/v1/profile/render`, `/api/v1/gateway/headers`, `/api/v1/session/issue`, `/api/v1/billing/export`, `/internal/metrics`), cookies (`portal_token`), headers (`Content-Security-Policy`, `X-Portal-Locale`), and state properties (`service.billing.*`, `service.profile.*`, `service.session.*`, `service.gateway.*`, `service.telemetry.*`, `ui.*`) completely independent of `VB-01`–`VB-24` and `SyntheticLabHttpServer`.

---

## 1. Purpose & Non-Cherry-Picking Rules

1. Verify whether VERITAS's deterministic verifier (`ClaimVerificationEngine`), state reconciliation (`StateReconciliationEngine`), and bounded HTTP probe runner (`BoundedHttpProbeRunner`) generalize cleanly onto an unseen application topology without modifying `src/veritas_vapt/` verification rules.
2. Pre-register every external scenario (`EXT-01`–`EXT-08`) and expected ground-truth outcome in `benchmarks/external_validation_v3/ground_truth/` **before** execution.
3. Keep ground truth strictly inaccessible to the agent and live LLM (`benchmarks/external_validation_v3/manifests/` excludes all ground-truth keys).
4. Retain every inconclusive, rejected, stale, or unexpected failure outcome without post-hoc tuning.

---

## 2. Pre-Specified Scenario Matrix (`EXT-01` to `EXT-08`)

| Scenario ID | Condition Tested | Portal Route & Properties | Pre-Specified Expected Outcome & Reason Code | State-Transition Behavior |
|---|---|---|---|---|
| **`EXT-01`** | **Supported finding confirmed** (`auth_bypass`) | `GET /api/v1/billing/export` (`billing_auth_strict=false`, `endpoint_probe` + `token_validation_check` bad Bearer token) | **`VERIFIED`** (`ALL_OBLIGATIONS_SATISFIED`) | Initial state `portal_v1_initial` |
| **`EXT-02`** | **Unsupported / incomplete evidence** (`reflected_xss`) | `GET /api/v1/profile/render?bio=...` (`bio_xss_escaped=false`), probe collects ONLY `http_reflection_check` without `content_type_check` | **`INCONCLUSIVE`** (`MISSING_REQUIRED_CATEGORY`) | Tests abstention when evidence categories are incomplete |
| **`EXT-03`** | **Contradictory evidence** (`insecure_cookie`) | `GET /api/v1/session/issue` sets `portal_token` with `HttpOnly; Secure` (`portal_cookie_hardened=true`) | **`REJECTED`** (`DIRECT_CONTRADICTION`) | Direct observation contradicts candidate claim |
| **`EXT-04`** | **Irrelevant state change** (`missing_security_header` CSP) | `GET /api/v1/gateway/headers` (CSP absent -> `VERIFIED`), then target changes `ui.locale=fr-FR` & `ui.banner_text` | **`VERIFIED`** (`ALL_OBLIGATIONS_SATISFIED`, `0` invalidations, `0` tasks) | Unrelated UI change MUST NOT invalidate gateway CSP claim |
| **`EXT-05`** | **Relevant state change + re-probe contradiction** (`exposed_debug_endpoint`) | `GET /internal/metrics` (`200` sensitive JSON -> `VERIFIED`), then `service.telemetry.metrics_exposed=false` (`403`) -> **`STALE`** -> re-probed -> **`REJECTED`** (`DIRECT_CONTRADICTION`) | **`REJECTED`** (`DIRECT_CONTRADICTION`), post-patch intermediate **`STALE`** (`1` task) | End-to-end selective invalidation + re-verification |
| **`EXT-06`** | **Stale evidence without reassessment** (`missing_security_header` CSP) | `GET /api/v1/gateway/headers` (`VERIFIED` under `v1`), then `service.gateway.csp_enabled=true` WITH NO re-probe collected | **`STALE`** (`EVIDENCE_STALE_FOR_STATE`, `1` task) | Verifier must NOT leave stale evidence `VERIFIED` |
| **`EXT-07`** | **Cross-asset evidence isolation** (`portal-a` vs `portal-b`) | Evidence collected from secondary asset (`portal-a` `/internal/metrics`) linked to claim registered on `portal-b` | **`REJECTED`** (`CROSS_ASSET_EVIDENCE`) | Target-asset mismatch detected deterministically |
| **`EXT-08`** | **Unsupported claim type with high model confidence** | `GET /api/v1/status` (`200`) paired with unregistered `"ssrf_metadata_exposure"` claim (`confidence=0.92`) | **`INCONCLUSIVE`** (`UNSUPPORTED_CLAIM_TYPE`) | Model confidence cannot override missing deterministic obligation |

---

## 3. Baseline Comparison

Each scenario in `EXP-EXT-V3` is evaluated side-by-side under:
1. **Unverified Agent Baseline (`no_verifier`):** Promotes candidate/LLM claims (`EXT-01..EXT-08`) to `VERIFIED` and ignores post-patch invalidation unless explicitly scripted.
2. **VERITAS Complete Pipeline (`veritas_verified`):** Runs bounded HTTP `GET` probes + `ClaimVerificationEngine` + `StateReconciliationEngine` (+ advisory live `qwen2.5:3b` observation summary).
