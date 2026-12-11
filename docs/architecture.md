# VERITAS-VAPT Architecture (Milestone 1)

## 1. Design Objective

VERITAS-VAPT investigates whether a machine-checkable evidence lifecycle, deterministic claim verification, and state-aware evidence invalidation improve the reliability of AI-assisted vulnerability assessment and penetration testing (VAPT).

In Milestone 1, the framework establishes its domain schemas, epistemic invariants, and SQLite persistence layer.

## 2. Core Epistemic Invariants

Our design enforces four structural separations in code and storage:

1. **Hypotheses Are Not Findings.**
   An LLM-generated `Hypothesis` is stored separately from a `Claim` and carries `status = PROPOSED`. Promoting a hypothesis creates a `Claim` in `status = UNVERIFIED`.
2. **Model Confidence Is Not Evidence.**
   `Hypothesis.model_confidence` is stored only as optional metadata (`0.0 <= x <= 1.0`). The deterministic verifier (`verify_claim_deterministically`) never reads or weights `model_confidence`.
3. **Missing Evidence Does Not Prove Absence.**
   When no valid active-epoch evidence matches a claim's `expected_observation_type`, or when observations conflict, verification returns `INDETERMINATE_MISSING_EVIDENCE`. A `REFUTED` outcome is emitted only when valid active-epoch evidence explicitly records `finding_observed: false` for the tested predicate within the target's active state epoch.
4. **Negative and Stale Records Are Preserved.**
   Failed verification runs, refuted claims, stale evidence, and invalidation events remain persisted for auditability and experiment analysis.

## 3. Implemented Modules (Milestone 1)

- [config.py](../src/veritas_vapt/config.py): Loads external YAML configuration (`config/default.yaml`) and validates safety policy constraints (`allow_public_targets = false`, `allow_llm_shell_execution = false`, `treat_missing_evidence_as_absent = false`).
- [errors.py](../src/veritas_vapt/errors.py): Explicit domain exceptions (`ConfigError`, `ScopePolicyError`, `EvidenceIntegrityError`, `ClaimVerificationError`, `StorageError`, `NotFoundError`).
- [logging_setup.py](../src/veritas_vapt/logging_setup.py): Single-line structured JSON log formatter (`JsonLogFormatter`).
- [models.py](../src/veritas_vapt/models.py): Pydantic models for `ProvenanceManifest`, `TargetScope`, `TargetStateSnapshot`, `EvidenceRecord`, `Hypothesis`, `Claim`, `VerificationRecord`, and `InvalidationEvent`, with SHA-256 integrity digests and isolated/synthetic host enforcement.
- [lifecycle.py](../src/veritas_vapt/lifecycle.py): Deterministic claim verification (`verify_claim_deterministically`) checking target, asset, component, and state-epoch alignment, evidence status (`VALID`), observation type, and SHA-256 payload integrity.
- [storage.py](../src/veritas_vapt/storage.py): SQLite persistence (`VeritasStore`) with foreign-key enforcement, atomic verification transactions, and `advance_state_epoch`, which computes changed components and selectively marks affected `VALID` evidence as `STALE` and downgrades dependent `VERIFIED_PRESENT` or `REFUTED` claims to `INVALIDATED_STALE`.

## 4. State-Aware Evidence Invalidation Flow

```text
[Target Registered] -> Epoch v1 (active)
        |
        +--> Record EvidenceRecord (status = VALID, bound to asset_id, component, Epoch v1)
        +--> Promote Hypothesis -> Claim (UNVERIFIED, bound to asset_id, component, Epoch v1)
        +--> Deterministic Verifier -> Claim (VERIFIED_PRESENT or REFUTED)
        |
[advance_state_epoch(new_components, reason)]
        |
        +--> Compute changed_components = keys modified/added/removed vs previous epoch
        +--> Epoch v1 marked inactive; Epoch v2 created (active)
        +--> Affected VALID evidence (component in changed_components or unscoped) -> STALE
        +--> Unaffected component evidence -> remains VALID
        +--> Dependent VERIFIED_PRESENT / REFUTED claims -> INVALIDATED_STALE
        +--> Unrelated claims on unchanged components -> remain VERIFIED_PRESENT / REFUTED
        +--> InvalidationEvent appended to audit log
```
