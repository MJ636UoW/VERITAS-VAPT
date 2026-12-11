# VERITAS-VAPT Database Schema and Migration Strategy

The SQLite persistence layer is defined in [migrations.py](../src/veritas_vapt/migrations.py) and accessed through `VeritasStore` in [storage.py](../src/veritas_vapt/storage.py). Foreign-key enforcement (`PRAGMA foreign_keys = ON;`) is enabled on every connection.

---

## 1. Schema Versioning and Migration Strategy

1. **Version Table (`schema_migrations`):** Records `(version, name, checksum, applied_at)` for every applied `MigrationStep`.
2. **Checksum Verification:** Each migration computes a canonical SHA-256 checksum over `(version, name, sql)`. On startup, `apply_migrations` verifies that previously applied versions match their recorded checksums and fails fast with `MigrationError` if a migration was altered.
3. **Legacy Unversioned Guard:** If an unversioned Milestone 1 database (`state_epochs` present without `schema_migrations`) is opened, `apply_migrations` raises `MigrationError` rather than silently overwriting or dropping legacy data.
4. **Current Version:** `CURRENT_SCHEMA_VERSION = 4` (`001_initial_v2_evidence_model`, `002_verification_reason_codes`, `003_state_reconciliation`, `004_dependency_recovery`).

---

## 2. Entity-Relationship Diagram

```mermaid
erDiagram
    policy_versions ||--o{ experiments : "governs"
    model_configurations ||--o{ experiments : "configures"
    targets ||--o{ assets : "contains"
    assets ||--o{ asset_state_versions : "tracks"
    experiments ||--o{ execution_records : "runs"
    assets ||--o{ execution_records : "targets"
    execution_records ||--o{ observations : "captures"
    observations ||--o{ evidence_items : "normalizes_to"
    experiments ||--o{ evidence_items : "scopes"
    assets ||--o{ evidence_items : "binds"
    asset_state_versions ||--o{ evidence_items : "versions"
    provenance_records ||--o{ evidence_items : "traces"
    experiments ||--o{ hypotheses : "generates"
    assets ||--o{ hypotheses : "concerns"
    hypotheses ||--o{ claims : "promotes_to"
    claims ||--o{ claim_evidence_links : "links"
    evidence_items ||--o{ claim_evidence_links : "supports_or_contradicts"
    claims ||--o{ contradictory_evidence : "records"
    claims ||--o{ verification_results : "evaluates"
    assets ||--o{ invalidation_events : "invalidates"
    experiments ||--o{ audit_events : "audits"
```

---

## 3. Tables, Constraints, and Indexes

| Table | Primary Key | Key Constraints and Indexes |
|---|---|---|
| `schema_migrations` | `version` | Tracks applied migration version, name, checksum, timestamp. |
| `policy_versions` | `policy_version` | Stores policy rules JSON and canonical `rules_hash`. |
| `model_configurations` | `model_config_id` | Deterministic content-addressed ID over local Ollama settings. |
| `experiments` | `experiment_id` | FKs to `policy_versions` and `model_configurations`. |
| `targets` | `target_id` | Authorized lab perimeter and deduplicated `allowed_hosts_json`. |
| `assets` | `asset_id` | FK to `targets`; deterministic ID over `(target_id, host, port, service_name, asset_type)`. |
| `asset_state_versions` | `state_version_id` | FKs to `assets` and `targets`; `UNIQUE (asset_id, version_number)`; partial unique index `idx_one_active_asset_state` (`WHERE is_active = 1`). |
| `provenance_records` | `provenance_id` | Deterministic ID; FK to `policy_versions`. |
| `execution_records` | `execution_id` | FKs to `experiments`, `assets`, `asset_state_versions`, `policy_versions`, `model_configurations`. |
| `observations` | `observation_id` | FKs to `experiments`, `execution_records`, `assets`, `asset_state_versions`. Append-only. |
| `evidence_items` | `evidence_id` | FKs to `experiments`, `assets`, `asset_state_versions`, `observations`, `provenance_records`. Core columns immutable. |
| `hypotheses` | `hypothesis_id` | FKs to `experiments`, `assets`, `asset_state_versions`, `execution_records`, `provenance_records`. |
| `claims` | `claim_id` | FKs to `experiments`, `hypotheses`, `assets`, `asset_state_versions`, `policy_versions`, `provenance_records`. |
| `claim_evidence_links` | `(claim_id, evidence_id, link_role)` | `CHECK (link_role IN ('SUPPORTING', 'CONTRADICTORY'))`; FKs to `claims` and `evidence_items`. |
| `contradictory_evidence` | `contradiction_id` | Deterministic ID; FKs to `claims`, `evidence_items`, `assets`, `asset_state_versions`. |
| `verification_results` | `verification_id` | FKs to `claims`, `experiments`, `assets`, `asset_state_versions`, `policy_versions`. Append-only. |
| `invalidation_events` | `event_id` | FKs to `assets`, `previous_state_version_id`, `new_state_version_id`. |
| `audit_events` | `event_id` | FKs to `experiments`, `assets`, `policy_versions`. Append-only. |
| `evidence_property_dependencies` | `(evidence_id, property_pattern, match_mode)` | `CHECK (match_mode IN ('EXACT', 'PREFIX', 'ASSET_IDENTITY'))`; FK to `evidence_items`. |
| `claim_evidence_dependencies` | `(claim_id, evidence_id)` | Explicit evidence-to-claim dependency map; FKs to `claims`, `evidence_items`. |
| `state_change_events` | `change_event_id` | FKs to `assets`, `previous_state_version_id`, `new_state_version_id`. Append-only. |
| `reassessment_tasks` | `task_id` | FKs to `claims`, `assets`, `asset_state_versions`, `state_change_events`, `verification_results`. |
| `assessment_tasks` | `task_id` | Task nodes for recovery DAG; FKs to `experiments`, `assets`, `asset_state_versions`, `claims`, `policy_versions`. |
| `task_dependencies` | `(task_id, depends_on_task_id)` | Directed acyclic task dependency edges (`CHECK (task_id != depends_on_task_id)`). |
| `recovery_events` | `recovery_event_id` | Recovery analysis and outcome records; FKs to `assessment_tasks`, `experiments`, `assets`, `asset_state_versions`, `claims`, `policy_versions`. Cannot be deleted. |
| `recovery_attempts` | `attempt_id` | Immutable recovery attempt log; FK to `recovery_events`. Append-only. |

---

## 4. Database-Enforced Immutability Triggers

To guarantee that historical records are preserved and evidence cannot be silently overwritten:

* `trg_evidence_immutable_fields` (`BEFORE UPDATE ON evidence_items`): Aborts any update modifying `evidence_id`, `experiment_id`, `asset_id`, `asset_state_version_id`, `target_state_version`, `observation_id`, `source`, `tool_version`, `collected_at`, `evidence_type`, `component`, `payload_json`, `integrity_hash`, or `provenance_id`, and forbids reverting `status` (`STALE -> VALID` or `INVALIDATED -> VALID/STALE`).
* `trg_evidence_no_delete` (`BEFORE DELETE ON evidence_items`): Aborts row deletion.
* `trg_observations_append_only_update` / `trg_observations_append_only_delete`: Enforce append-only `observations`.
* `trg_verification_results_append_only_update` / `trg_verification_results_append_only_delete`: Enforce append-only `verification_results`.
* `trg_audit_events_append_only_update` / `trg_audit_events_append_only_delete`: Enforce append-only `audit_events`.
* `trg_state_change_events_no_update` / `trg_state_change_events_no_delete`: Enforce append-only `state_change_events`.
* `trg_recovery_events_no_delete`: Prevents deleting `recovery_events`.
* `trg_recovery_attempts_no_update` / `trg_recovery_attempts_no_delete`: Enforce append-only `recovery_attempts`.
