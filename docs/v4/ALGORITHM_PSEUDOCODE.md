# VERITAS-VAPT Algorithm Pseudocode (Phase 13)

Strictly derived from implemented source files without inventing unimplemented guarantees.

## Algorithm 1: Deterministic 9-Check Claim Verification
Source: `verify_claim_deterministically()` in `src/veritas_vapt/lifecycle.py#L109-L520` and `ProofObligationRegistry` in `src/veritas_vapt/obligations.py#L479-L505`.

```text
Input: claim C, active_state S_act, evidence E, policy_record P, registry R, eval_time T
1. POLICY CHECK (Check 8):
   If P is None or P.policy_version != C.policy_version or P.rules_hash != sha256(P.rules):
       return REJECTED (POLICY_NOT_APPLICABLE)
   If P.rules.allow_public_targets or P.rules.treat_missing_evidence_as_absent or not P.rules.require_evidence:
       return REJECTED (POLICY_VIOLATION)
2. OBLIGATION LOOKUP (Check 6a):
   O <- R.get(C.claim_type)
   If O is None: return INCONCLUSIVE (UNSUPPORTED_CLAIM_TYPE)
   If exists cat in O.required_categories not in C.required_evidence_categories:
       return INCONCLUSIVE (MISSING_REQUIRED_CATEGORY)
3. TARGET & STATE IDENTITY (Checks 3, 9):
   If S_act.asset_id != C.asset_id: return REJECTED (CROSS_ASSET_EVIDENCE)
   If not S_act.is_active: return REJECTED (STATE_VERSION_INACTIVE)
4. CANDIDATE SCOPING (Checks 1, 3):
   If candidate_evidence_ids specified:
       Verify all requested IDs exist in E (else INCONCLUSIVE: MISSING_EVIDENCE)
       For each item e in selected:
           If e.target_id != S_act.target_id: return REJECTED (CROSS_TARGET_EVIDENCE)
           If e.asset_id != C.asset_id: return REJECTED (CROSS_ASSET_EVIDENCE)
           If e.experiment_id != C.experiment_id: return REJECTED (CROSS_EXPERIMENT_EVIDENCE)
           If C.component and e.component != C.component: return REJECTED (COMPONENT_MISMATCH)
   Else retain items matching C.experiment_id, C.asset_id, C.component, C.required_evidence_categories
5. INTEGRITY & PROVENANCE (Checks 2, 4):
   For each e in scoped_items:
       If e.integrity_hash != e.expected_integrity_hash(): return REJECTED (INTEGRITY_HASH_MISMATCH)
       If provenance tool/version/ID invalid: return REJECTED (PROVENANCE_INVALID)
       If e.provenance.policy_version != C.policy_version: return REJECTED (PROVENANCE_POLICY_MISMATCH)
6. FRESHNESS & STATE INVARIANCE (Checks 5, 9):
   Filter e into fresh_valid iff:
       e.status == VALID AND component_unchanged(e.component, e.state, S_act) AND age(e) <= max_age
   If fresh_valid is empty:
       If C previously VERIFIED or STALE: return STALE (reason from expired/state_changed)
       Else: return INCONCLUSIVE (MISSING_EVIDENCE / STALE_EVIDENCE_ONLY / EVIDENCE_EXPIRED)
7. CLAIM-SPECIFIC PROOF OBLIGATION & CONTRADICTION CHECK (Checks 6, 7):
   return O.evaluate(C, fresh_valid, S_act.state_version_id)
```

**Complexity:** $O(|E| + |S|)$ per claim for linear evidence filtering, canonical SHA-256 verification, and obligation aggregation.

---

## Algorithm 2: Property-Dependency Selective State Reconciliation
Source: `StateReconciliationEngine.reconcile_state_change()` (`src/veritas/state/engine.py`) and `src/veritas/state/rules.py#L35-L180`.

```text
Input: asset_id, new_components map, reason
1. diffs <- compute_property_diffs(prev_state.components, new_components)
2. change_kind <- classify_state_change(diffs)   # NO_CHANGE | ASSET_IDENTITY | SERVICE_VERSION | CONFIGURATION | MIXED
3. Create new active AssetStateVersion S_new (prev_state.is_active <- False)
4. For each VALID evidence item e of asset_id:
       deps <- load_evidence_dependencies(e.evidence_id)  # EXACT, PREFIX, or ASSET_IDENTITY
       If any diff d in diffs matches any dep in deps:
           Mark e.status <- STALE; add e.evidence_id to affected_evidence
5. Identify affected claims C_aff linked via supporting/required dependencies to affected_evidence (or component prefix)
6. For each claim c in C_aff currently VERIFIED:
       Transition c.verification_status <- STALE
       Spawn ReassessmentTask(c, priority, reason)
7. Unrelated claims whose dependencies did not match diffs remain VERIFIED with 0 tasks spawned.
```

---

## Algorithm 3: Dependency-Aware Policy-Preserving Recovery
Source: `RecoveryEngine.handle_failed_task()` & `execute_recovery_attempt()` (`src/veritas/recovery/engine.py` & `rules.py`).

```text
Input: failed task T, failure_category F, target_scope, policy P
1. dependent_tasks <- find_transitive_dependent_tasks(T, graph)   # BFS over DAG
2. eligibility <- classify_eligibility(F)  # INELIGIBLE for POLICY_DENIED, SCOPE_VIOLATION, UNSAFE_COMMAND_BLOCKED
3. (permitted, action, decision) <- evaluate_recovery_policy(T, F, target_scope, P, active_state)
   If not permitted: return BLOCKED_BY_POLICY (no fallback to alternate tools or public hosts)
   If T.retry_count >= T.max_retries: return DEFERRED_INCONCLUSIVE (no hidden retries)
4. If decision.requires_human_approval: wait for submit_human_approval(approved=True/False)
5. Execute bounded TaskExecutor on SAME allowlisted tool & authorized scope:
   Record RecoveryAttempt (SUCCEEDED -> RECOVERED, else RECOVERY_FAILED)
   Never mark claim VERIFIED on failure; trigger reassessment if recovered.
```

---

## Algorithm 4: Local LLM Advisory Guardrail Wrapper
Source: `VeritasOllamaAssistant._run_structured_task()` (`src/veritas/llm/assistant.py#L320-L428`).

```text
1. Render versioned PromptTemplate (prompt-v0.5.0, SHA-256 tracked)
2. Call Ollama /api/chat (local loopback 127.0.0.1:11434, format='json', timeout=120s)
3. Catch Unavailable / Timeout / JSONDecodeError / Pydantic ValidationError -> explicit LlmOutcomeStatus
4. Run task-specific guard_fn:
   - Reject cited observation/evidence IDs absent from grounded input context (HALLUCINATED_REFERENCE)
   - Reject non-bounded action_type or hosts outside TargetScope (POLICY_REJECTED)
5. Log immutable ExecutionRecord + telemetry; NEVER invoke verifier or claim promotion inside LLM wrapper.
```
