# VERITAS-VAPT Verification Policy and Reproducibility Contract

This policy defines the formal epistemic and operational rules governing claim verification, state reconciliation, recovery, and experimental reproducibility in VERITAS-VAPT.

---

## 1. Epistemic Axioms

1. **Non-Promotion of Hypotheses:** An LLM-generated `Hypothesis` is never a finding. Promotion creates an `UNVERIFIED` `Claim`. Only `PROPOSED` hypotheses may be promoted, and each hypothesis may be promoted at most once (**Implemented**).
2. **Non-Evidential Confidence:** `Hypothesis.model_confidence` is excluded from all verification predicates and state-transition decisions (**Implemented**).
3. **Closed-Scope Refutation vs. Open-World Absence:**
   * `VERIFIED_PRESENT` requires at least one valid, integrity-verified, asset- and component-matched observation with `finding_observed == true` and zero conflicting observations (**Implemented**).
   * `REFUTED` requires at least one valid, integrity-verified, asset- and component-matched observation with `finding_observed == false` and zero conflicting observations. It falsifies the specific claim predicate within the tested scope and epoch only (**Implemented**).
   * `INDETERMINATE_MISSING_EVIDENCE` is returned whenever valid matching evidence is absent, stale, invalidated, malformed (lacking boolean `finding_observed`), or conflicting (`true` and `false` within the active scope) (**Implemented**).
4. **Audit Preservation:** Refuted claims, failed/indeterminate `VerificationRecord` entries, `STALE`/`INVALIDATED` evidence, and `InvalidationEvent` entries are never deleted (**Implemented**).

---

## 2. Asset, Component, and Epoch Alignment Rules

Let a `Claim` $C$ have `(target_id, asset_id, component, state_epoch_id, expected_observation_type)` and let `active_epoch` be the unique active `TargetStateSnapshot` for `C.target_id`.

1. **Target Match:** `active_epoch.target_id == C.target_id` and `active_epoch.is_active == True`; otherwise `ClaimVerificationError` (**Implemented**).
2. **Explicit Candidate Guard:** When `candidate_evidence_ids` is supplied:
   * Every ID must exist; otherwise `EvidenceIntegrityError` (**Implemented**).
   * Every referenced record must match `C.target_id`, `C.asset_id`, and (if `C.component` is not `None`) `C.component`; mismatches raise `EvidenceIntegrityError` (**Implemented**).
3. **Pool Filtering:** Each candidate `EvidenceRecord` $E$ is eligible if and only if:
   * `E.target_id == C.target_id`
   * `E.asset_id == C.asset_id` (unrelated assets are excluded and noted in the verification rationale)
   * `C.component is None` or `E.component == C.component`
   * `E.observation_type == C.expected_observation_type`
   * `E.status == EvidenceStatus.VALID`
   * `E.state_epoch_id` equals `active_epoch.epoch_id`, OR (`E.component is not None` and `epochs_by_id[E.state_epoch_id].components[E.component] == active_epoch.components[C.component]`)
   * `compute_canonical_sha256(E.payload) == E.payload_sha256` (otherwise `EvidenceIntegrityError`) (**Implemented**).

---

## 3. Selective State-Aware Invalidation and Reconciliation

When `advance_state_epoch(target_id, new_components, reason)` executes:

1. `reason` must be non-empty and `compute_canonical_sha256(new_components) != previous_epoch.state_hash` (**Implemented**).
2. Compute `changed_components = {k | previous_epoch.components.get(k) != new_components.get(k)}` (**Implemented**).
3. Mark `VALID` evidence $E$ for `target_id` as `STALE` if and only if `E.component is None` (conservative unscoped fallback) or `E.component in changed_components` (**Implemented**).
4. Downgrade `VERIFIED_PRESENT` or `REFUTED` claims $C$ for `target_id` to `INVALIDATED_STALE` if and only if `C.supporting_evidence_ids` intersects the newly staled evidence IDs, OR `C.component is None`, OR `C.component in changed_components` (**Implemented**).
5. Unrelated claims bound to unchanged components remain `VERIFIED_PRESENT` / `REFUTED`, and their supporting evidence remains `VALID` (**Implemented**).
6. **Proposed Reconciliation Extension:** Automatically enqueue `INVALIDATED_STALE` claims for re-probing and re-verification in `new_epoch` while preserving prior-epoch `VerificationRecord` rows (**Proposed**).

---

## 4. Controlled Recovery Rules

1. **Atomic Transitions:** `register_target`, `advance_state_epoch`, `invalidate_evidence`, `promote_hypothesis_to_claim`, and `verify_claim` execute inside single SQLite transactions (`ROLLBACK` on any exception) (**Implemented**).
2. **Explicit Evidence Invalidation:** Calling `invalidate_evidence(evidence_id, reason)` marks the record `INVALIDATED` (rejecting already-`INVALIDATED` records), downgrades dependent `VERIFIED_PRESENT`/`REFUTED` claims to `INVALIDATED_STALE`, and appends an `InvalidationEvent` (**Implemented**).
3. **Probe / LLM Failure Fallback (Proposed):** Transient Ollama or probe failures must never synthesize placeholder evidence or elevate confidence; failed attempts leave claims in `UNVERIFIED` or `INDETERMINATE_MISSING_EVIDENCE` and record structured error logs (**Proposed**).

---

## 5. Reproducibility Requirements

To support rigorous empirical comparison in academic evaluation:

1. **Version Manifests:** Every `EvidenceRecord`, `Hypothesis`, and `Claim` stores an immutable `ProvenanceManifest` recording `model_id`, `model_version`, `prompt_version`, `tool_name`, `tool_version`, and `policy_version` (**Implemented**).
2. **Verifier Versioning:** Every `VerificationRecord` records `verifier_name`, `verifier_version`, and `state_epoch_id` (**Implemented**).
3. **External Configuration:** Policy, storage paths, and local Ollama parameters live in external YAML (`config/default.yaml`) rather than hard-coded constants (**Implemented**).
4. **Experiment Isolation (Proposed):** Each benchmark/ablation run should record an `ExperimentRun` manifest (target snapshot hash, model digest, prompt version, ablation flags, random/generation parameters if supported by Ollama) and write to an isolated SQLite database file (**Proposed**).
5. **Reporting Separation (Proposed):** Evaluation scripts must report `VERIFIED_PRESENT`, `REFUTED`, `INDETERMINATE_MISSING_EVIDENCE`, `INVALIDATED_STALE`, and unverified `Hypothesis` counts as distinct categories (**Proposed**).
