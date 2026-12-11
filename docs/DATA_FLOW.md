# VERITAS-VAPT Data Flow and State Transitions

This document defines end-to-end data movement, trust boundaries, sequence flows, and entity state machines. Layers marked **(Implemented)** exist in `src/veritas_vapt/`; layers marked **(Proposed)** represent planned Milestone 2+ components.

---

## 1. Trust Boundaries

1. **Boundary A — Configuration & Operator Input (`Trusted with Validation`):** YAML configuration (`config/default.yaml`) and target registration requests pass through `load_config` and `TargetScope` validation before touching storage.
2. **Boundary B — Local Ollama LLM (`Untrusted Reasoning Zone`):** Model outputs are untrusted text/JSON. They may enter storage only as `Hypothesis` records (`status = PROPOSED`) and can never directly mutate `EvidenceRecord`, `Claim.status`, or execute shell commands.
3. **Boundary C — Synthetic / Isolated Lab Target (`Untrusted External System`):** HTTP/probe responses from the target may contain adversarial strings or prompt-injection payloads. Only deterministic parsers convert bounded probe responses into `EvidenceRecord.payload` JSON.
4. **Boundary D — Deterministic Verifier & SQLite Store (`Trusted Verification Core`):** `verify_claim_deterministically` and `VeritasStore` enforce SHA-256 payload integrity, asset/target matching, component-level state consistency, and transactional audit logging.

---

## 2. Sequence Diagram: Hypothesis, Evidence, and Claim Verification

```mermaid
sequenceDiagram
    actor Operator
    participant Policy as "Scope & Policy Gate (Partial)"
    participant LLM as "Local Ollama Adapter (Proposed)"
    participant Probe as "Deterministic Probe (Proposed)"
    participant Store as "VeritasStore / SQLite (Implemented)"
    participant Verifier as "Deterministic Verifier (Implemented)"

    Operator->>Policy: Register TargetScope + initial components
    Policy->>Store: register_target(scope, initial_components)
    Store-->>Operator: TargetScope + Epoch v1 (active)

    Operator->>LLM: Request candidate hypotheses (target context)
    LLM-->>Store: record_hypothesis(Hypothesis, confidence=0.95, status=PROPOSED)
    Note over Store: Confidence stored as non-evidential metadata only

    Operator->>Store: promote_hypothesis_to_claim(hypothesis_id, asset_id, component)
    Store-->>Operator: Claim (status=UNVERIFIED, epoch=v1)

    alt Attempt verification before evidence exists
        Operator->>Store: verify_claim(claim_id)
        Store->>Verifier: verify_claim_deterministically(claim, epoch_v1, [])
        Verifier-->>Store: VerificationOutcome.INDETERMINATE_MISSING_EVIDENCE
        Store-->>Operator: Claim remains unverified (missing != absent)
    end

    Operator->>Policy: Dispatch bounded probe for asset_id
    Policy->>Probe: Allow if host in TargetScope.allowed_hosts
    Probe-->>Store: record_evidence(EvidenceRecord, asset_id, component, sha256)

    Operator->>Store: verify_claim(claim_id)
    Store->>Verifier: verify_claim_deterministically(claim, epoch_v1, evidence)
    Verifier-->>Store: VERIFIED_PRESENT or REFUTED + checked_evidence_ids
    Store-->>Operator: Updated Claim + persisted VerificationRecord
```

---

## 3. Sequence Diagram: State Change and Selective Invalidation

```mermaid
sequenceDiagram
    actor Operator
    participant Store as "VeritasStore (Implemented)"
    participant Verifier as "Deterministic Verifier (Implemented)"

    Note over Store: Epoch v1 active: auth_service=1.0.0, billing_service=1.0.0
    Note over Store: Claim A (auth_service) = VERIFIED_PRESENT<br/>Claim B (billing_service) = VERIFIED_PRESENT

    Operator->>Store: advance_state_epoch(target_id, {auth_service: 1.0.0, billing_service: 1.0.1}, reason)
    Store->>Store: Diff components -> changed = [billing_service]
    Store->>Store: Deactivate Epoch v1, insert Epoch v2 (active)
    Store->>Store: Mark VALID evidence in [billing_service] or unscoped -> STALE
    Store->>Store: Keep VALID evidence in [auth_service] -> VALID
    Store->>Store: Downgrade Claim B -> INVALIDATED_STALE<br/>Keep Claim A -> VERIFIED_PRESENT
    Store->>Store: Append InvalidationEvent
    Store-->>Operator: Epoch v2 + InvalidationEvent

    Operator->>Store: verify_claim(Claim A)
    Store->>Verifier: verify_claim_deterministically(Claim A, Epoch v2, epochs_by_id)
    Verifier-->>Store: VERIFIED_PRESENT (auth_service unchanged across v1->v2)

    Operator->>Store: verify_claim(Claim B)
    Store->>Verifier: verify_claim_deterministically(Claim B, Epoch v2, epochs_by_id)
    Verifier-->>Store: INDETERMINATE_MISSING_EVIDENCE (v1 billing evidence is STALE)
```

---

## 4. Entity State Machines

### 4.1 Hypothesis Lifecycle (`HypothesisStatus`)

```mermaid
stateDiagram-v2
    [*] --> PROPOSED: "record_hypothesis()"
    PROPOSED --> PROMOTED_TO_CLAIM: "promote_hypothesis_to_claim()"
    PROPOSED --> DISCARDED: "discard (proposed workflow)"
```

### 4.2 Evidence Lifecycle (`EvidenceStatus`)

```mermaid
stateDiagram-v2
    [*] --> VALID: "record_evidence() into active epoch"
    VALID --> STALE: "advance_state_epoch() affects evidence component or unscoped"
    VALID --> INVALIDATED: "invalidate_evidence(reason)"
    STALE --> INVALIDATED: "invalidate_evidence(reason)"
```

### 4.3 Claim Epistemic Lifecycle (`ClaimStatus`)

```mermaid
stateDiagram-v2
    [*] --> UNVERIFIED: "promote_hypothesis_to_claim()"
    UNVERIFIED --> VERIFIED_PRESENT: "all valid asset-matched evidence has finding_observed=true"
    UNVERIFIED --> REFUTED: "all valid asset-matched evidence has finding_observed=false"
    UNVERIFIED --> INDETERMINATE_MISSING_EVIDENCE: "no valid matching evidence or conflicting evidence"

    INDETERMINATE_MISSING_EVIDENCE --> VERIFIED_PRESENT: "valid positive evidence recorded & verified"
    INDETERMINATE_MISSING_EVIDENCE --> REFUTED: "valid negative evidence recorded & verified"

    VERIFIED_PRESENT --> INVALIDATED_STALE: "advance_state_epoch() or invalidate_evidence()"
    REFUTED --> INVALIDATED_STALE: "advance_state_epoch() or invalidate_evidence()"

    INVALIDATED_STALE --> INDETERMINATE_MISSING_EVIDENCE: "verify_claim() without new epoch evidence"
    INVALIDATED_STALE --> VERIFIED_PRESENT: "re-scoped / re-collected valid evidence (proposed rebinding)"
```

---

## 5. Data Ownership Summary

| Artifact / Table | Owner Component | Mutability Policy |
|---|---|---|
| `targets`, `state_epochs` | Asset & Target-State Management | `targets` append-only; `state_epochs` only flips `is_active` from `1` to `0` on epoch advance. |
| `evidence_records` | Evidence Storage & Provenance | Payload and digest immutable; only `status` and `invalidation_reason` transition (`VALID -> STALE -> INVALIDATED`). |
| `hypotheses` | LLM Hypothesis Generation / Store | Status transitions `PROPOSED -> PROMOTED_TO_CLAIM` (or `DISCARDED`). Confidence never triggers claim verification. |
| `claims` | Deterministic Claim Verification / Reconciliation | Status updated atomically by `verify_claim`, `advance_state_epoch`, or `invalidate_evidence`. |
| `verification_records` | Deterministic Claim Verification | Strictly append-only audit history (preserves failed/indeterminate/refuted runs). |
| `invalidation_events` | State Reconciliation / Controlled Recovery | Strictly append-only audit log of state transitions and explicit invalidations. |
