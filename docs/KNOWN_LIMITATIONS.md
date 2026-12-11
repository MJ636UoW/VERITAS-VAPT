# Known Limitations (Milestone 1 Prototype)

This document records verified technical limitations and unimplemented components in the current VERITAS-VAPT prototype as of 2026-12-11.

## 1. Unimplemented Architectural Layers

1. **No FastAPI REST API:** No HTTP service, request schemas, or endpoint handlers exist yet (`src/veritas_vapt/` contains only the domain, verification, configuration, logging, and SQLite persistence modules).
2. **No Ollama LLM Integration:** `config/default.yaml` and `config.py` define and validate local `ollama` settings, but no client, prompt runner, or hypothesis-generation adapter is implemented yet.
3. **No Tool Execution or Synthetic Target Harness:** No deterministic probe runners or synthetic vulnerable lab targets exist in the repository yet.
4. **No Formal Research Protocol Document:** Experimental datasets, evaluation baselines, and statistical metrics are not yet documented in a research protocol file.

## 2. Domain Model and Verification Limitations

1. **Single-Component Dependency Granularity:** `EvidenceRecord.component` and `Claim.component` currently model at most one component key (`str | None`) per record. Claims that depend on interactions across multiple components (e.g., `auth_service` + `reverse_proxy`) must currently use `component=None` (causing conservative invalidation on any state change) until multi-component dependency sets are introduced.
2. **Boolean Predicate Simplification (`finding_observed`):** `verify_claim_deterministically` currently requires each matching `EvidenceRecord.payload` to contain a boolean `"finding_observed"` field rather than evaluating structured, tool-specific assertion schemas (such as HTTP status codes, header diffs, or response body matchers).
3. **Opaque `asset_id` Naming:** `asset_id` is enforced as a non-empty string and checked for exact equality between `Claim` and `EvidenceRecord`, but it is not yet parsed or validated against `TargetScope.allowed_hosts` (for example, `asset_id="service-a"` vs `asset_id="auth.lab"`).
4. **Payload-Only SHA-256 Digest:** `EvidenceRecord.payload_sha256` hashes only `payload`. It does not bind `target_id`, `asset_id`, `state_epoch_id`, `observation_type`, or `provenance` into a full envelope digest, and `EvidenceRecord` instances are not frozen in memory.

## 3. Persistence and Concurrency Limitations

1. **Denormalized `supporting_evidence_ids_json`:** `claims.supporting_evidence_ids_json` stores evidence IDs as a JSON list rather than a foreign-key-enforced join table.
2. **SQLite Schema Evolution:** `VeritasStore._init_schema` uses `CREATE TABLE IF NOT EXISTS` without schema migrations; opening a pre-existing SQLite file created before the audit additions (`asset_id`, `component`, `changed_components_json`) requires recreating the database file.
3. **Thread-Safety Scope:** `:memory:` stores retain a single `sqlite3.Connection` without cross-thread locking, intended only for single-threaded tests; file-backed SQLite opens a connection per transaction.
4. **Policy Enforcement Optional on `VeritasStore`:** Passing `policy=None` to `VeritasStore` skips `allowed_lab_types` checking at `register_target` time.
