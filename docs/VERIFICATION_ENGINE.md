# VERITAS-VAPT Deterministic Claim Verification Engine

The deterministic verification engine is implemented in [lifecycle.py](../src/veritas_vapt/lifecycle.py) and [obligations.py](../src/veritas_vapt/obligations.py), and executed atomically through `VeritasStore.verify_claim` in [storage.py](../src/veritas_vapt/storage.py).

No LLM is consulted during verification. `VulnerabilityHypothesis.model_confidence` is excluded from every verification check.

---

## 1. Canonical Outcomes and Status Transitions

| Outcome (`VerificationOutcome` / `ClaimStatus`) | Semantic Meaning |
|---|---|
| `VERIFIED` | All claim-specific proof obligations are satisfied by valid, fresh, asset-matched evidence under an applicable policy. |
| `REJECTED` | Valid evidence directly contradicts the claim, OR candidate evidence fails a mandatory integrity, identity, provenance, or policy requirement. |
| `INCONCLUSIVE` | Evidence is missing, incomplete, expired, malformed, or unsupported for a claim that is not currently in a previously verified lineage. Never implies security. |
| `STALE` | The claim was previously `VERIFIED` (or `STALE`), and relevant evidence is no longer valid or fresh for the active target state. |

### Allowed `ClaimStatus` Transitions

```mermaid
stateDiagram-v2
    [*] --> UNVERIFIED: "promote_hypothesis_to_claim()"
    UNVERIFIED --> VERIFIED: "ALL_OBLIGATIONS_SATISFIED"
    UNVERIFIED --> REJECTED: "DIRECT_CONTRADICTION / Integrity / Identity / Provenance / Policy fail"
    UNVERIFIED --> INCONCLUSIVE: "MISSING_EVIDENCE / MISSING_REQUIRED_CATEGORY / EXPIRED / STALE_ONLY"

    INCONCLUSIVE --> VERIFIED: "fresh evidence satisfies obligations"
    INCONCLUSIVE --> REJECTED: "contradiction or integrity/identity/policy fail"
    INCONCLUSIVE --> INCONCLUSIVE: "still incomplete"

    VERIFIED --> VERIFIED: "unchanged component on new state or fresh confirmation"
    VERIFIED --> STALE: "advance_asset_state() / invalidate_evidence() / verify_claim() with stale/expired evidence"
    VERIFIED --> REJECTED: "new contradicting evidence or integrity/policy fail"

    STALE --> STALE: "re-verified without fresh evidence"
    STALE --> INCONCLUSIVE: "partial fresh evidence in active state"
    STALE --> VERIFIED: "complete fresh evidence satisfies obligations in active state"
    STALE --> REJECTED: "fresh evidence refutes claim (e.g., patch verified)"
```

---

## 2. Exact Decision Pipeline (9 Mandatory Checks)

`verify_claim_deterministically` executes checks in the strict deterministic order below:

1. **Applicable Verification Policy (Check 8):**
   * Policy record must exist, match `claim.policy_version`, and pass `rules_hash` verification (`POLICY_NOT_APPLICABLE` -> `REJECTED`).
   * Policy rules must not enable `allow_public_targets: true`, `treat_missing_evidence_as_absent: true`, or `require_evidence: false` (`POLICY_VIOLATION` -> `REJECTED`).
2. **Claim-Specific Proof-Obligation Lookup (Check 6a):**
   * Look up `claim.claim_type` in `ProofObligationRegistry` (`UNSUPPORTED_CLAIM_TYPE` -> `INCONCLUSIVE`).
   * Confirm `claim.required_evidence_categories` includes all categories required by that obligation (`MISSING_REQUIRED_CATEGORY` -> `INCONCLUSIVE`).
3. **Target / Asset State Pre-Check (Checks 3 & 9):**
   * `active_state.asset_id == claim.asset_id` (`CROSS_ASSET_EVIDENCE` -> `REJECTED`).
   * `active_state.is_active is True` (`STATE_VERSION_INACTIVE` -> `REJECTED`).
4. **Evidence Selection & Target Identity (Checks 1 & 3):**
   * If `candidate_evidence_ids` is supplied: verify all IDs exist (`MISSING_EVIDENCE` -> `INCONCLUSIVE`), then check `target_id` (`CROSS_TARGET_EVIDENCE` -> `REJECTED`), `asset_id` (`CROSS_ASSET_EVIDENCE` -> `REJECTED`), `experiment_id` (`CROSS_EXPERIMENT_EVIDENCE` -> `REJECTED`), and `component` (`COMPONENT_MISMATCH` -> `REJECTED`).
   * If scanning the experiment pool (`candidate_evidence_ids is None`): exclude evidence from other assets (noting excluded asset IDs in rationale) and filter to `(experiment_id, asset_id, component, required_evidence_categories)`.
5. **Evidence Integrity (Check 2):**
   * Recompute `item.expected_integrity_hash()` over the full evidence envelope; mismatch emits `INTEGRITY_HASH_MISMATCH` (`REJECTED`).
6. **Evidence Provenance (Check 4):**
   * Verify `source == provenance.tool_name`, `tool_version == provenance.tool_version`, and `provenance_id == deterministic_id(...)` (`PROVENANCE_INVALID` -> `REJECTED`).
   * Verify `provenance.policy_version == claim.policy_version` (`PROVENANCE_POLICY_MISMATCH` -> `REJECTED`).
7. **Evidence Freshness & Target-State Relevance (Checks 5 & 9):**
   * Exclude items whose `status != VALID`, whose component changed between `item.asset_state_version_id` and `active_state`, or whose `target_state_version` mismatches `active_state.version_number`.
   * If `max_evidence_age_seconds` is configured (via policy or argument), exclude items where `(evaluation_time - item.collected_at).total_seconds() > max_age`.
   * If no fresh valid items remain: emit `STALE` (`EVIDENCE_EXPIRED`, `EVIDENCE_STALE_FOR_STATE`, or `STATE_VERSION_CHANGED`) when `claim.verification_status in {VERIFIED, STALE}`, or `INCONCLUSIVE` (`EVIDENCE_EXPIRED`, `STALE_EVIDENCE_ONLY`, or `MISSING_EVIDENCE`) otherwise.
8. **Required Evidence Categories & Claim-Specific Proof Obligations (Check 6):**
   * Dispatch `fresh_valid` items to the registered `ProofObligation.evaluate(...)`:
     * `MissingSecurityHeaderObligation` (`missing_security_header`): requires `http_header_check` (`status_code`, `header_name`, `header_present`).
     * `ReflectedXssObligation` (`reflected_xss`): requires `http_reflection_check` (`probe_marker`, `reflected_unescaped`) AND `content_type_check` (`content_type`, `executable_context`).
     * `ExposedDebugEndpointObligation` (`exposed_debug_endpoint`): requires `endpoint_probe` (`path`, `status_code`, `auth_required`, `sensitive_body_observed`).
     * `SqlInjectionObligation` (`sqli_injection`): requires `sqli_differential_probe` (`parameter`, `baseline_status`, `probe_status`, `db_error_or_boolean_diff`, `reproducible_across_trials`).
     * `InsecureCookieObligation` (`insecure_cookie`): requires `cookie_flag_check` (`cookie_name`, `http_only`, `secure`).
     * `AuthBypassObligation` (`auth_bypass`): requires `endpoint_probe` (`status_code`, `auth_required`) AND `token_validation_check` (`token_accepted_without_auth`).
   * Malformed payload fields emit `MALFORMED_EVIDENCE_PAYLOAD` (`INCONCLUSIVE`); partial signals such as non-reproducible SQLi emit `INCOMPLETE_PROOF_OBLIGATION` (`INCONCLUSIVE`).
9. **Contradictory Evidence (Check 7):**
   * Any direct refutation or positive/negative conflict inside `ProofObligation.evaluate(...)` emits `DIRECT_CONTRADICTION` (`REJECTED`) and persists `ContradictoryEvidence` records.

---

## 3. Known Limitations of the Verification Engine

1. **Registry Coverage:** Only the 6 vulnerability classes registered in `ProofObligationRegistry` are currently supported (`UNSUPPORTED_CLAIM_TYPE` -> `INCONCLUSIVE` for unregistered classes).
2. **Structured Payload Coupling:** Each `ProofObligation` assumes probe adapters emit the exact typed payload fields checked by that obligation; free-form text logs are rejected as `MALFORMED_EVIDENCE_PAYLOAD`.
3. **Single-Component Scoping:** Component-level cross-state validity checks evaluate a single `component` string per claim/evidence item rather than multi-component dependency graphs.
4. **Pool Scan vs. Explicit Identity Failure:** During implicit experiment pool scans, evidence from another asset is silently excluded (and noted in `rationale`) so unrelated assets do not reject a valid claim on the target asset; explicit `candidate_evidence_ids` bindings treat cross-asset/cross-target IDs as `REJECTED`.
5. **Re-Evaluation of `REJECTED` Claims:** Calling `verify_claim` again on a `REJECTED` claim with a different `candidate_evidence_ids` set or updated valid pool re-evaluates deterministically from the supplied evidence (keeping the prior `REJECTED` `VerificationResult` in `verification_results` history).
