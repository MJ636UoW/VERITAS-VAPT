# VERITAS-VAPT State Reconciliation Engine

The state reconciliation engine is implemented in `src/veritas/state/` ([models.py](../src/veritas/state/models.py), [rules.py](../src/veritas/state/rules.py), [engine.py](../src/veritas/state/engine.py)) and backed by SQLite schema v3 ([migrations.py](../src/veritas_vapt/migrations.py)).

No LLM is consulted for invalidation, dependency matching, or reassessment decisions.

---

## 1. Research Objective

Determine how changes in an assessed target affect the validity of previously collected evidence and dependent vulnerability claims, avoiding both stale-claim leakage and unnecessary invalidation of unrelated claims.

---

## 2. Core Components and Responsibilities

1. **Asset State Version Tracking (`AssetStateVersion`):**
   * Stores monotonically numbered property snapshots (`components: dict[str, str]`) and canonical `state_hash` values per `asset_id`.
   * Enforces at most one active state version per asset (`idx_one_active_asset_state`).
2. **Property-Level Dependency Mapping (`evidence_property_dependencies`, `claim_evidence_dependencies`):**
   * Observations (`EvidenceItem`) declare `PropertyDependency` entries (`EXACT`, `PREFIX`, or `ASSET_IDENTITY`) specifying which target state properties they depend on (for example, `service.auth.config_hash` or prefix `service.auth.`).
   * Claims map explicitly to supporting/contradictory evidence items and property patterns via `claim_evidence_dependencies`.
3. **Deterministic State Change Classification (`rules.py`):**
   * `compute_property_diffs` produces sorted `(property_key, old_value, new_value, ADDED | MODIFIED | REMOVED)` diffs.
   * `classify_state_change` assigns `NO_CHANGE`, `CONFIGURATION_CHANGE`, `SERVICE_VERSION_CHANGE`, `ASSET_IDENTITY_CHANGE`, or `MIXED_CHANGE`.
4. **Selective Evidence & Claim Invalidation:**
   * `NO_CHANGE`: Records an auditable `StateChangeEvent` (`change_kind = NO_CHANGE`) without incrementing `version_number` or marking any evidence/claim stale.
   * `ASSET_IDENTITY_CHANGE` (`asset.*`, `host`, `port`, `service_name`, `asset_identity`): Invalidates all active observations bound to the previous endpoint identity.
   * `CONFIGURATION_CHANGE` / `SERVICE_VERSION_CHANGE`: Marks `VALID` evidence `STALE` **only** when its declared `PropertyDependency` matches a changed property (or when it is unscoped with neither property dependencies nor `component`).
   * Downgrades `VERIFIED` claims to `ClaimStatus.STALE` **only** when linked evidence became `STALE` or a directly declared claim property/component changed. Unrelated claims remain `VERIFIED`.
5. **Historical Preservation & Auditability:**
   * `state_change_events` and `evidence_items` are protected by SQLite immutability triggers; stale evidence remains persisted with `invalidation_reason`.
6. **Reassessment Task Generation & Re-Verification (`ReassessmentTask`):**
   * Every invalidated claim receives a deterministic `ReassessmentTask` (`PENDING`) recording `target_state_version_id`, `affected_property_keys`, and `required_evidence_categories`.
   * `reverify_after_reassessment` evaluates new post-change evidence (while preserving validity of unchanged-dependency evidence across unrelated state updates) and transitions open tasks to `IN_PROGRESS` (`INCONCLUSIVE`) or `COMPLETED` (`VERIFIED` / `REJECTED`) linked to `resulting_verification_id`.

---

## 3. Reconciliation Sequence

```mermaid
flowchart TD
    Snapshot["New Target Property Snapshot"] --> Diff["compute_property_diffs()"]
    Diff -->|"No diffs"| NoOp["Emit StateChangeEvent(NO_CHANGE); keep versions & claims intact"]
    Diff -->|"Non-empty diffs"| Advance["Deactivate old AssetStateVersion; create version N+1"]
    Advance --> EvMatch["identify_affected_evidence() via PropertyDependency rules"]
    EvMatch -->|"Affected VALID items"| MarkStale["Mark affected items STALE (preserve payload & history)"]
    EvMatch -->|"Unaffected items"| KeepValid["Keep VALID"]
    MarkStale --> ClaimMatch["identify_affected_claims() via claim_evidence_dependencies"]
    ClaimMatch -->|"Dependent VERIFIED claims"| Downgrade["Set ClaimStatus = STALE + create ReassessmentTask(PENDING)"]
    ClaimMatch -->|"Unrelated VERIFIED claims"| KeepVerified["Keep VERIFIED"]
    Downgrade --> NewEv["Collect post-change EvidenceItem(s) in version N+1"]
    NewEv --> Reverify["reverify_after_reassessment() -> VERIFIED / REJECTED + Task COMPLETED"]
```

---

## 4. Assumptions and Limitations

1. **Flat Key-Value Property Model:** Target state properties are modeled as `dict[str, str]` keys (such as `service.auth.config_hash`, `service.auth.version`, `ui.theme`). Nested JSON configuration trees must be flattened or hashed into deterministic property keys by the caller or probe adapter.
2. **Naming Conventions for Change Classification:** Service version detection matches `version`, `*.version`, `version.*`, or `*.version.*`, and asset identity detection matches `asset.*`, `host`, `port`, `service_name`, or `asset_identity`. Keys outside these conventions default to `CONFIGURATION_CHANGE`.
3. **Conservative Unscoped Fallback:** Evidence with neither `evidence_property_dependencies` nor `component` is conservatively marked `STALE` on any property change.
4. **Synchronous Re-Verification Trigger:** `StateReconciliationEngine` generates persisted `ReassessmentTask` records, but does not automatically invoke probes or LLMs in the background; an operator, scheduler, or API orchestrator must collect new evidence and invoke `reverify_after_reassessment`.
5. **Single-Asset Scope per Reconciliation Call:** `reconcile_state_change` evaluates one `asset_id` at a time; cross-asset cascading dependencies (e.g., an upstream auth server change invalidating a downstream client asset) are not automatically propagated across distinct `asset_id`s yet.
