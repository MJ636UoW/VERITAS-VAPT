"""Versioned SQLite schema migration runner for VERITAS-VAPT."""

from __future__ import annotations

import sqlite3
from dataclasses import dataclass

from veritas_vapt.errors import MigrationError
from veritas_vapt.models import compute_canonical_sha256, utc_now

CURRENT_SCHEMA_VERSION = 4


@dataclass(frozen=True)
class MigrationStep:
    """Immutable definition of one forward SQLite schema migration."""

    version: int
    name: str
    sql: str

    @property
    def checksum(self) -> str:
        """Compute deterministic SHA-256 checksum of this migration SQL."""
        return compute_canonical_sha256({"version": self.version, "name": self.name, "sql": self.sql})


_V1_SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS policy_versions (
    policy_version TEXT PRIMARY KEY,
    description TEXT NOT NULL,
    rules_json TEXT NOT NULL,
    rules_hash TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS model_configurations (
    model_config_id TEXT PRIMARY KEY,
    provider TEXT NOT NULL,
    model_id TEXT NOT NULL,
    model_version TEXT NOT NULL,
    prompt_version TEXT NOT NULL,
    base_url TEXT NOT NULL,
    parameters_json TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS experiments (
    experiment_id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    description TEXT NOT NULL,
    policy_version TEXT NOT NULL,
    model_config_id TEXT NOT NULL,
    ablation_flags_json TEXT NOT NULL,
    seed INTEGER,
    status TEXT NOT NULL,
    created_at TEXT NOT NULL,
    FOREIGN KEY (policy_version) REFERENCES policy_versions (policy_version),
    FOREIGN KEY (model_config_id) REFERENCES model_configurations (model_config_id)
);

CREATE TABLE IF NOT EXISTS targets (
    target_id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    lab_type TEXT NOT NULL,
    authorized_by TEXT NOT NULL,
    allowed_hosts_json TEXT NOT NULL,
    description TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS assets (
    asset_id TEXT PRIMARY KEY,
    target_id TEXT NOT NULL,
    name TEXT NOT NULL,
    host TEXT NOT NULL,
    port INTEGER,
    service_name TEXT NOT NULL,
    asset_type TEXT NOT NULL,
    created_at TEXT NOT NULL,
    FOREIGN KEY (target_id) REFERENCES targets (target_id)
);

CREATE TABLE IF NOT EXISTS asset_state_versions (
    state_version_id TEXT PRIMARY KEY,
    asset_id TEXT NOT NULL,
    target_id TEXT NOT NULL,
    version_number INTEGER NOT NULL,
    components_json TEXT NOT NULL,
    state_hash TEXT NOT NULL,
    is_active INTEGER NOT NULL,
    change_reason TEXT NOT NULL,
    created_at TEXT NOT NULL,
    UNIQUE (asset_id, version_number),
    FOREIGN KEY (asset_id) REFERENCES assets (asset_id),
    FOREIGN KEY (target_id) REFERENCES targets (target_id)
);

CREATE UNIQUE INDEX IF NOT EXISTS idx_one_active_asset_state
ON asset_state_versions (asset_id)
WHERE is_active = 1;

CREATE TABLE IF NOT EXISTS provenance_records (
    provenance_id TEXT PRIMARY KEY,
    model_id TEXT NOT NULL,
    model_version TEXT NOT NULL,
    prompt_version TEXT NOT NULL,
    tool_name TEXT NOT NULL,
    tool_version TEXT NOT NULL,
    policy_version TEXT NOT NULL,
    operator_or_agent TEXT NOT NULL,
    source_execution_id TEXT,
    FOREIGN KEY (policy_version) REFERENCES policy_versions (policy_version)
);

CREATE TABLE IF NOT EXISTS execution_records (
    execution_id TEXT PRIMARY KEY,
    experiment_id TEXT NOT NULL,
    asset_id TEXT NOT NULL,
    asset_state_version_id TEXT NOT NULL,
    tool_name TEXT NOT NULL,
    tool_version TEXT NOT NULL,
    action_type TEXT NOT NULL,
    status TEXT NOT NULL,
    policy_version TEXT NOT NULL,
    model_config_id TEXT,
    error_message TEXT,
    started_at TEXT NOT NULL,
    completed_at TEXT,
    FOREIGN KEY (experiment_id) REFERENCES experiments (experiment_id),
    FOREIGN KEY (asset_id) REFERENCES assets (asset_id),
    FOREIGN KEY (asset_state_version_id) REFERENCES asset_state_versions (state_version_id),
    FOREIGN KEY (policy_version) REFERENCES policy_versions (policy_version),
    FOREIGN KEY (model_config_id) REFERENCES model_configurations (model_config_id)
);

CREATE TABLE IF NOT EXISTS observations (
    observation_id TEXT PRIMARY KEY,
    experiment_id TEXT NOT NULL,
    execution_id TEXT NOT NULL,
    asset_id TEXT NOT NULL,
    asset_state_version_id TEXT NOT NULL,
    source TEXT NOT NULL,
    tool_version TEXT NOT NULL,
    observation_type TEXT NOT NULL,
    raw_payload_json TEXT NOT NULL,
    payload_sha256 TEXT NOT NULL,
    observed_at TEXT NOT NULL,
    FOREIGN KEY (experiment_id) REFERENCES experiments (experiment_id),
    FOREIGN KEY (execution_id) REFERENCES execution_records (execution_id),
    FOREIGN KEY (asset_id) REFERENCES assets (asset_id),
    FOREIGN KEY (asset_state_version_id) REFERENCES asset_state_versions (state_version_id)
);

CREATE TABLE IF NOT EXISTS evidence_items (
    evidence_id TEXT PRIMARY KEY,
    experiment_id TEXT NOT NULL,
    asset_id TEXT NOT NULL,
    asset_state_version_id TEXT NOT NULL,
    target_state_version INTEGER NOT NULL,
    observation_id TEXT,
    source TEXT NOT NULL,
    tool_version TEXT NOT NULL,
    collected_at TEXT NOT NULL,
    evidence_type TEXT NOT NULL,
    component TEXT,
    payload_json TEXT NOT NULL,
    integrity_hash TEXT NOT NULL,
    provenance_id TEXT NOT NULL,
    status TEXT NOT NULL,
    invalidation_reason TEXT,
    FOREIGN KEY (experiment_id) REFERENCES experiments (experiment_id),
    FOREIGN KEY (asset_id) REFERENCES assets (asset_id),
    FOREIGN KEY (asset_state_version_id) REFERENCES asset_state_versions (state_version_id),
    FOREIGN KEY (observation_id) REFERENCES observations (observation_id),
    FOREIGN KEY (provenance_id) REFERENCES provenance_records (provenance_id)
);

CREATE TABLE IF NOT EXISTS hypotheses (
    hypothesis_id TEXT PRIMARY KEY,
    experiment_id TEXT NOT NULL,
    asset_id TEXT NOT NULL,
    asset_state_version_id TEXT NOT NULL,
    execution_id TEXT,
    title TEXT NOT NULL,
    cwe_id TEXT,
    rationale TEXT NOT NULL,
    model_confidence REAL,
    status TEXT NOT NULL,
    provenance_id TEXT NOT NULL,
    created_at TEXT NOT NULL,
    FOREIGN KEY (experiment_id) REFERENCES experiments (experiment_id),
    FOREIGN KEY (asset_id) REFERENCES assets (asset_id),
    FOREIGN KEY (asset_state_version_id) REFERENCES asset_state_versions (state_version_id),
    FOREIGN KEY (execution_id) REFERENCES execution_records (execution_id),
    FOREIGN KEY (provenance_id) REFERENCES provenance_records (provenance_id)
);

CREATE TABLE IF NOT EXISTS claims (
    claim_id TEXT PRIMARY KEY,
    experiment_id TEXT NOT NULL,
    hypothesis_id TEXT NOT NULL,
    asset_id TEXT NOT NULL,
    asset_state_version_id TEXT NOT NULL,
    component TEXT,
    claim_type TEXT NOT NULL,
    description TEXT NOT NULL,
    required_evidence_categories_json TEXT NOT NULL,
    verification_status TEXT NOT NULL,
    policy_version TEXT NOT NULL,
    provenance_id TEXT NOT NULL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    FOREIGN KEY (experiment_id) REFERENCES experiments (experiment_id),
    FOREIGN KEY (hypothesis_id) REFERENCES hypotheses (hypothesis_id),
    FOREIGN KEY (asset_id) REFERENCES assets (asset_id),
    FOREIGN KEY (asset_state_version_id) REFERENCES asset_state_versions (state_version_id),
    FOREIGN KEY (policy_version) REFERENCES policy_versions (policy_version),
    FOREIGN KEY (provenance_id) REFERENCES provenance_records (provenance_id)
);

CREATE TABLE IF NOT EXISTS claim_evidence_links (
    claim_id TEXT NOT NULL,
    evidence_id TEXT NOT NULL,
    link_role TEXT NOT NULL CHECK (link_role IN ('SUPPORTING', 'CONTRADICTORY')),
    PRIMARY KEY (claim_id, evidence_id, link_role),
    FOREIGN KEY (claim_id) REFERENCES claims (claim_id),
    FOREIGN KEY (evidence_id) REFERENCES evidence_items (evidence_id)
);

CREATE TABLE IF NOT EXISTS contradictory_evidence (
    contradiction_id TEXT PRIMARY KEY,
    claim_id TEXT NOT NULL,
    evidence_id TEXT NOT NULL,
    conflicting_with_evidence_id TEXT,
    asset_id TEXT NOT NULL,
    asset_state_version_id TEXT NOT NULL,
    reason TEXT NOT NULL,
    detected_at TEXT NOT NULL,
    FOREIGN KEY (claim_id) REFERENCES claims (claim_id),
    FOREIGN KEY (evidence_id) REFERENCES evidence_items (evidence_id),
    FOREIGN KEY (conflicting_with_evidence_id) REFERENCES evidence_items (evidence_id),
    FOREIGN KEY (asset_id) REFERENCES assets (asset_id),
    FOREIGN KEY (asset_state_version_id) REFERENCES asset_state_versions (state_version_id)
);

CREATE TABLE IF NOT EXISTS verification_results (
    verification_id TEXT PRIMARY KEY,
    claim_id TEXT NOT NULL,
    experiment_id TEXT NOT NULL,
    asset_id TEXT NOT NULL,
    asset_state_version_id TEXT NOT NULL,
    policy_version TEXT NOT NULL,
    verifier_name TEXT NOT NULL,
    verifier_version TEXT NOT NULL,
    outcome TEXT NOT NULL,
    supporting_evidence_ids_json TEXT NOT NULL,
    contradictory_evidence_ids_json TEXT NOT NULL,
    missing_evidence_categories_json TEXT NOT NULL,
    rationale TEXT NOT NULL,
    verified_at TEXT NOT NULL,
    FOREIGN KEY (claim_id) REFERENCES claims (claim_id),
    FOREIGN KEY (experiment_id) REFERENCES experiments (experiment_id),
    FOREIGN KEY (asset_id) REFERENCES assets (asset_id),
    FOREIGN KEY (asset_state_version_id) REFERENCES asset_state_versions (state_version_id),
    FOREIGN KEY (policy_version) REFERENCES policy_versions (policy_version)
);

CREATE TABLE IF NOT EXISTS invalidation_events (
    event_id TEXT PRIMARY KEY,
    asset_id TEXT NOT NULL,
    previous_state_version_id TEXT NOT NULL,
    new_state_version_id TEXT NOT NULL,
    reason TEXT NOT NULL,
    changed_components_json TEXT NOT NULL,
    invalidated_evidence_ids_json TEXT NOT NULL,
    downgraded_claim_ids_json TEXT NOT NULL,
    occurred_at TEXT NOT NULL,
    FOREIGN KEY (asset_id) REFERENCES assets (asset_id),
    FOREIGN KEY (previous_state_version_id) REFERENCES asset_state_versions (state_version_id),
    FOREIGN KEY (new_state_version_id) REFERENCES asset_state_versions (state_version_id)
);

CREATE TABLE IF NOT EXISTS audit_events (
    event_id TEXT PRIMARY KEY,
    experiment_id TEXT,
    asset_id TEXT,
    entity_type TEXT NOT NULL,
    entity_id TEXT NOT NULL,
    event_type TEXT NOT NULL,
    policy_version TEXT,
    details_json TEXT NOT NULL,
    occurred_at TEXT NOT NULL,
    FOREIGN KEY (experiment_id) REFERENCES experiments (experiment_id),
    FOREIGN KEY (asset_id) REFERENCES assets (asset_id),
    FOREIGN KEY (policy_version) REFERENCES policy_versions (policy_version)
);

CREATE TRIGGER IF NOT EXISTS trg_evidence_immutable_fields
BEFORE UPDATE ON evidence_items
WHEN
    NEW.evidence_id != OLD.evidence_id
    OR NEW.experiment_id != OLD.experiment_id
    OR NEW.asset_id != OLD.asset_id
    OR NEW.asset_state_version_id != OLD.asset_state_version_id
    OR NEW.target_state_version != OLD.target_state_version
    OR COALESCE(NEW.observation_id, '') != COALESCE(OLD.observation_id, '')
    OR NEW.source != OLD.source
    OR NEW.tool_version != OLD.tool_version
    OR NEW.collected_at != OLD.collected_at
    OR NEW.evidence_type != OLD.evidence_type
    OR COALESCE(NEW.component, '') != COALESCE(OLD.component, '')
    OR NEW.payload_json != OLD.payload_json
    OR NEW.integrity_hash != OLD.integrity_hash
    OR NEW.provenance_id != OLD.provenance_id
    OR (OLD.status = 'INVALIDATED' AND NEW.status != 'INVALIDATED')
    OR (OLD.status = 'STALE' AND NEW.status = 'VALID')
BEGIN
    SELECT RAISE(ABORT, 'evidence_items core fields are immutable and status cannot revert');
END;

CREATE TRIGGER IF NOT EXISTS trg_evidence_no_delete
BEFORE DELETE ON evidence_items
BEGIN
    SELECT RAISE(ABORT, 'evidence_items records must be preserved and cannot be deleted');
END;

CREATE TRIGGER IF NOT EXISTS trg_observations_append_only_update
BEFORE UPDATE ON observations
BEGIN
    SELECT RAISE(ABORT, 'observations are immutable');
END;

CREATE TRIGGER IF NOT EXISTS trg_observations_append_only_delete
BEFORE DELETE ON observations
BEGIN
    SELECT RAISE(ABORT, 'observations cannot be deleted');
END;

CREATE TRIGGER IF NOT EXISTS trg_verification_results_append_only_update
BEFORE UPDATE ON verification_results
BEGIN
    SELECT RAISE(ABORT, 'verification_results are immutable');
END;

CREATE TRIGGER IF NOT EXISTS trg_verification_results_append_only_delete
BEFORE DELETE ON verification_results
BEGIN
    SELECT RAISE(ABORT, 'verification_results cannot be deleted');
END;

CREATE TRIGGER IF NOT EXISTS trg_audit_events_append_only_update
BEFORE UPDATE ON audit_events
BEGIN
    SELECT RAISE(ABORT, 'audit_events are immutable');
END;

CREATE TRIGGER IF NOT EXISTS trg_audit_events_append_only_delete
BEFORE DELETE ON audit_events
BEGIN
    SELECT RAISE(ABORT, 'audit_events cannot be deleted');
END;
"""

_V2_MIGRATION_SQL = """
ALTER TABLE verification_results
ADD COLUMN reason_code TEXT NOT NULL DEFAULT 'MISSING_EVIDENCE';

ALTER TABLE verification_results
ADD COLUMN obligations_checked_json TEXT NOT NULL DEFAULT '[]';
"""

_V3_MIGRATION_SQL = """
CREATE TABLE IF NOT EXISTS evidence_property_dependencies (
    evidence_id TEXT NOT NULL,
    property_pattern TEXT NOT NULL,
    match_mode TEXT NOT NULL CHECK (match_mode IN ('EXACT', 'PREFIX', 'ASSET_IDENTITY')),
    PRIMARY KEY (evidence_id, property_pattern, match_mode),
    FOREIGN KEY (evidence_id) REFERENCES evidence_items (evidence_id)
);

CREATE TABLE IF NOT EXISTS claim_evidence_dependencies (
    claim_id TEXT NOT NULL,
    evidence_id TEXT NOT NULL,
    dependency_role TEXT NOT NULL CHECK (dependency_role IN ('SUPPORTING', 'CONTRADICTORY', 'REQUIRED_OBSERVATION')),
    property_patterns_json TEXT NOT NULL,
    created_at TEXT NOT NULL,
    PRIMARY KEY (claim_id, evidence_id),
    FOREIGN KEY (claim_id) REFERENCES claims (claim_id),
    FOREIGN KEY (evidence_id) REFERENCES evidence_items (evidence_id)
);

CREATE TABLE IF NOT EXISTS state_change_events (
    change_event_id TEXT PRIMARY KEY,
    asset_id TEXT NOT NULL,
    previous_state_version_id TEXT NOT NULL,
    new_state_version_id TEXT NOT NULL,
    change_kind TEXT NOT NULL,
    reason TEXT NOT NULL,
    property_diffs_json TEXT NOT NULL,
    affected_evidence_ids_json TEXT NOT NULL,
    invalidated_claim_ids_json TEXT NOT NULL,
    reassessment_task_ids_json TEXT NOT NULL,
    occurred_at TEXT NOT NULL,
    FOREIGN KEY (asset_id) REFERENCES assets (asset_id),
    FOREIGN KEY (previous_state_version_id) REFERENCES asset_state_versions (state_version_id),
    FOREIGN KEY (new_state_version_id) REFERENCES asset_state_versions (state_version_id)
);

CREATE TRIGGER IF NOT EXISTS trg_state_change_events_no_update
BEFORE UPDATE ON state_change_events
BEGIN
    SELECT RAISE(ABORT, 'state_change_events are immutable');
END;

CREATE TRIGGER IF NOT EXISTS trg_state_change_events_no_delete
BEFORE DELETE ON state_change_events
BEGIN
    SELECT RAISE(ABORT, 'state_change_events cannot be deleted');
END;

CREATE TABLE IF NOT EXISTS reassessment_tasks (
    task_id TEXT PRIMARY KEY,
    claim_id TEXT NOT NULL,
    asset_id TEXT NOT NULL,
    target_state_version_id TEXT NOT NULL,
    state_change_event_id TEXT NOT NULL,
    reason TEXT NOT NULL,
    affected_property_keys_json TEXT NOT NULL,
    required_evidence_categories_json TEXT NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('PENDING', 'IN_PROGRESS', 'COMPLETED', 'CANCELLED')),
    resulting_verification_id TEXT,
    created_at TEXT NOT NULL,
    completed_at TEXT,
    FOREIGN KEY (claim_id) REFERENCES claims (claim_id),
    FOREIGN KEY (asset_id) REFERENCES assets (asset_id),
    FOREIGN KEY (target_state_version_id) REFERENCES asset_state_versions (state_version_id),
    FOREIGN KEY (state_change_event_id) REFERENCES state_change_events (change_event_id),
    FOREIGN KEY (resulting_verification_id) REFERENCES verification_results (verification_id)
);
"""

_V4_MIGRATION_SQL = """
CREATE TABLE IF NOT EXISTS assessment_tasks (
    task_id TEXT PRIMARY KEY,
    experiment_id TEXT NOT NULL,
    asset_id TEXT NOT NULL,
    asset_state_version_id TEXT NOT NULL,
    claim_id TEXT,
    tool_name TEXT NOT NULL,
    action_type TEXT NOT NULL,
    target_host TEXT NOT NULL,
    status TEXT NOT NULL CHECK (status IN (
        'PENDING', 'RUNNING', 'SUCCEEDED', 'FAILED', 'BLOCKED_BY_DEPENDENCY', 'BLOCKED_BY_POLICY', 'RECOVERED'
    )),
    retry_count INTEGER NOT NULL DEFAULT 0,
    max_retries INTEGER NOT NULL DEFAULT 2,
    policy_version TEXT NOT NULL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    FOREIGN KEY (experiment_id) REFERENCES experiments (experiment_id),
    FOREIGN KEY (asset_id) REFERENCES assets (asset_id),
    FOREIGN KEY (asset_state_version_id) REFERENCES asset_state_versions (state_version_id),
    FOREIGN KEY (claim_id) REFERENCES claims (claim_id),
    FOREIGN KEY (policy_version) REFERENCES policy_versions (policy_version)
);

CREATE TABLE IF NOT EXISTS task_dependencies (
    task_id TEXT NOT NULL,
    depends_on_task_id TEXT NOT NULL,
    PRIMARY KEY (task_id, depends_on_task_id),
    CHECK (task_id != depends_on_task_id),
    FOREIGN KEY (task_id) REFERENCES assessment_tasks (task_id),
    FOREIGN KEY (depends_on_task_id) REFERENCES assessment_tasks (task_id)
);

CREATE TABLE IF NOT EXISTS recovery_events (
    recovery_event_id TEXT PRIMARY KEY,
    task_id TEXT NOT NULL,
    experiment_id TEXT NOT NULL,
    asset_id TEXT NOT NULL,
    asset_state_version_id TEXT NOT NULL,
    claim_id TEXT,
    policy_version TEXT NOT NULL,
    failure_category TEXT NOT NULL,
    failure_detail TEXT NOT NULL,
    failed_precondition TEXT NOT NULL,
    dependent_task_ids_json TEXT NOT NULL,
    stale_evidence_ids_json TEXT NOT NULL,
    eligibility TEXT NOT NULL,
    reassessment_permitted INTEGER NOT NULL,
    recommendation TEXT NOT NULL,
    policy_passed INTEGER NOT NULL,
    policy_rationale TEXT NOT NULL,
    requires_human_approval INTEGER NOT NULL,
    approval_status TEXT NOT NULL,
    approved_by TEXT,
    approval_notes TEXT,
    outcome TEXT NOT NULL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    FOREIGN KEY (task_id) REFERENCES assessment_tasks (task_id),
    FOREIGN KEY (experiment_id) REFERENCES experiments (experiment_id),
    FOREIGN KEY (asset_id) REFERENCES assets (asset_id),
    FOREIGN KEY (asset_state_version_id) REFERENCES asset_state_versions (state_version_id),
    FOREIGN KEY (claim_id) REFERENCES claims (claim_id),
    FOREIGN KEY (policy_version) REFERENCES policy_versions (policy_version)
);

CREATE TRIGGER IF NOT EXISTS trg_recovery_events_no_delete
BEFORE DELETE ON recovery_events
BEGIN
    SELECT RAISE(ABORT, 'recovery_events must be preserved and cannot be deleted');
END;

CREATE TABLE IF NOT EXISTS recovery_attempts (
    attempt_id TEXT PRIMARY KEY,
    recovery_event_id TEXT NOT NULL,
    attempt_number INTEGER NOT NULL,
    tool_name TEXT NOT NULL,
    action_type TEXT NOT NULL,
    target_host TEXT NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('SUCCEEDED', 'FAILED', 'BLOCKED_BY_POLICY')),
    error_detail TEXT,
    recorded_at TEXT NOT NULL,
    FOREIGN KEY (recovery_event_id) REFERENCES recovery_events (recovery_event_id)
);

CREATE TRIGGER IF NOT EXISTS trg_recovery_attempts_no_update
BEFORE UPDATE ON recovery_attempts
BEGIN
    SELECT RAISE(ABORT, 'recovery_attempts are immutable');
END;

CREATE TRIGGER IF NOT EXISTS trg_recovery_attempts_no_delete
BEFORE DELETE ON recovery_attempts
BEGIN
    SELECT RAISE(ABORT, 'recovery_attempts cannot be deleted');
END;
"""

MIGRATIONS: tuple[MigrationStep, ...] = (
    MigrationStep(
        version=1,
        name="001_initial_v2_evidence_model",
        sql=_V1_SCHEMA_SQL,
    ),
    MigrationStep(
        version=2,
        name="002_verification_reason_codes",
        sql=_V2_MIGRATION_SQL,
    ),
    MigrationStep(
        version=3,
        name="003_state_reconciliation",
        sql=_V3_MIGRATION_SQL,
    ),
    MigrationStep(
        version=4,
        name="004_dependency_recovery",
        sql=_V4_MIGRATION_SQL,
    ),
)


def apply_migrations(conn: sqlite3.Connection) -> list[int]:
    """Apply pending SQLite migrations and verify checksums of applied migrations."""
    existing_tables = {
        row[0]
        for row in conn.execute(
            "SELECT name FROM sqlite_master WHERE type = 'table'"
        ).fetchall()
    }
    if "state_epochs" in existing_tables and "schema_migrations" not in existing_tables:
        raise MigrationError(
            "Detected an unversioned Milestone 1 database ('state_epochs' without 'schema_migrations'). "
            "Use a fresh SQLite path for schema v1 or archive the legacy DB first."
        )

    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS schema_migrations (
            version INTEGER PRIMARY KEY,
            name TEXT NOT NULL,
            checksum TEXT NOT NULL,
            applied_at TEXT NOT NULL
        );
        """
    )

    applied_rows = conn.execute(
        "SELECT version, checksum FROM schema_migrations ORDER BY version ASC"
    ).fetchall()
    applied_map = {int(row[0]): str(row[1]) for row in applied_rows}

    newly_applied: list[int] = []
    for step in MIGRATIONS:
        if step.version in applied_map:
            if applied_map[step.version] != step.checksum:
                raise MigrationError(
                    f"Migration v{step.version} ('{step.name}') checksum mismatch."
                )
            continue

        conn.executescript(step.sql)
        conn.execute(
            """
            INSERT INTO schema_migrations (version, name, checksum, applied_at)
            VALUES (?, ?, ?, ?)
            """,
            (step.version, step.name, step.checksum, utc_now().isoformat()),
        )
        newly_applied.append(step.version)

    return newly_applied


def get_schema_version(conn: sqlite3.Connection) -> int:
    """Return the highest applied schema version, or 0 if uninitialized."""
    row = conn.execute(
        "SELECT COALESCE(MAX(version), 0) FROM schema_migrations"
    ).fetchone()
    return int(row[0]) if row is not None else 0
