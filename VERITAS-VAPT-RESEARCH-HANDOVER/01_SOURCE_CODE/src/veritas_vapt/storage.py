"""SQLite persistence layer for the VERITAS-VAPT evidence data model."""

from __future__ import annotations

import json
import logging
import sqlite3
from collections.abc import Iterator, Sequence
from collections.abc import Set as AbstractSet
from contextlib import contextmanager
from datetime import datetime
from pathlib import Path
from typing import Any

from veritas_vapt.config import PolicySettings
from veritas_vapt.errors import (
    DuplicateIdentifierError,
    EvidenceIntegrityError,
    NotFoundError,
    ScopePolicyError,
    StorageError,
)
from veritas_vapt.lifecycle import outcome_to_claim_status, verify_claim_deterministically
from veritas_vapt.migrations import apply_migrations, get_schema_version
from veritas_vapt.models import (
    Asset,
    AssetStateVersion,
    AuditEvent,
    Claim,
    ClaimStatus,
    ContradictoryEvidence,
    EvidenceItem,
    EvidenceStatus,
    ExecutionRecord,
    ExecutionStatus,
    Experiment,
    ExperimentStatus,
    HypothesisStatus,
    InvalidationEvent,
    ModelConfiguration,
    Observation,
    PolicyVersionRecord,
    ProvenanceRecord,
    TargetScope,
    VerificationOutcome,
    VerificationReasonCode,
    VerificationResult,
    VulnerabilityHypothesis,
    compute_canonical_sha256,
    utc_now,
)
from veritas_vapt.obligations import ProofObligationRegistry

logger = logging.getLogger("veritas_vapt.storage")


class VeritasStore:
    """SQLite-backed store with versioned migrations, immutability guards, and audit logs."""

    def __init__(self, db_path: str | Path, policy: PolicySettings | None = None) -> None:
        self._db_path = str(db_path)
        self._policy = policy
        self._mem_conn: sqlite3.Connection | None = None
        if self._db_path == ":memory:":
            self._mem_conn = sqlite3.connect(":memory:")
            self._mem_conn.row_factory = sqlite3.Row
        else:
            Path(self._db_path).parent.mkdir(parents=True, exist_ok=True)
        self._init_schema()

    def close(self) -> None:
        """Close the persistent in-memory connection if open."""
        if self._mem_conn is not None:
            self._mem_conn.close()
            self._mem_conn = None

    @contextmanager
    def _connect(self) -> Iterator[sqlite3.Connection]:
        if self._mem_conn is not None:
            conn = self._mem_conn
            close_on_exit = False
        else:
            conn = sqlite3.connect(self._db_path)
            conn.row_factory = sqlite3.Row
            close_on_exit = True

        try:
            conn.execute("PRAGMA foreign_keys = ON;")
            yield conn
            conn.commit()
        except sqlite3.IntegrityError as exc:
            conn.rollback()
            msg = str(exc)
            if "UNIQUE constraint failed" in msg or "PRIMARY KEY constraint failed" in msg:
                raise DuplicateIdentifierError(f"Duplicate identifier: {msg}") from exc
            raise StorageError(f"SQLite integrity error: {msg}") from exc
        except sqlite3.Error as exc:
            conn.rollback()
            raise StorageError(f"SQLite error: {exc}") from exc
        except Exception:
            conn.rollback()
            raise
        finally:
            if close_on_exit:
                conn.close()

    def _init_schema(self) -> None:
        with self._connect() as conn:
            applied = apply_migrations(conn)
            if applied:
                logger.info(
                    "Applied database schema migrations",
                    extra={"versions": applied},
                )

    def schema_version(self) -> int:
        """Return the current applied SQLite schema version."""
        with self._connect() as conn:
            return get_schema_version(conn)

    def register_policy_version(
        self, policy_record: PolicyVersionRecord
    ) -> PolicyVersionRecord:
        """Persist a versioned policy snapshot."""
        with self._connect() as conn:
            self._ensure_unique_pk(
                conn, "policy_versions", "policy_version", policy_record.policy_version
            )
            conn.execute(
                """
                INSERT INTO policy_versions (
                    policy_version, description, rules_json, rules_hash, created_at
                ) VALUES (?, ?, ?, ?, ?)
                """,
                (
                    policy_record.policy_version,
                    policy_record.description,
                    json.dumps(policy_record.rules, sort_keys=True, allow_nan=False),
                    policy_record.rules_hash,
                    policy_record.created_at.isoformat(),
                ),
            )
            self._append_audit_event(
                conn,
                AuditEvent(
                    entity_type="policy_version",
                    entity_id=policy_record.policy_version,
                    event_type="POLICY_VERSION_REGISTERED",
                    policy_version=policy_record.policy_version,
                    details={"rules_hash": policy_record.rules_hash},
                ),
            )
        return policy_record

    def register_model_configuration(
        self, model_config: ModelConfiguration
    ) -> ModelConfiguration:
        """Persist a local model configuration."""
        with self._connect() as conn:
            self._ensure_unique_pk(
                conn, "model_configurations", "model_config_id", model_config.model_config_id
            )
            conn.execute(
                """
                INSERT INTO model_configurations (
                    model_config_id, provider, model_id, model_version,
                    prompt_version, base_url, parameters_json, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    model_config.model_config_id,
                    model_config.provider,
                    model_config.model_id,
                    model_config.model_version,
                    model_config.prompt_version,
                    model_config.base_url,
                    json.dumps(model_config.parameters, sort_keys=True, allow_nan=False),
                    model_config.created_at.isoformat(),
                ),
            )
        return model_config

    def create_experiment(self, experiment: Experiment) -> Experiment:
        """Register a controlled research experiment."""
        with self._connect() as conn:
            self._require_row(
                conn, "policy_versions", "policy_version", experiment.policy_version
            )
            self._require_row(
                conn, "model_configurations", "model_config_id", experiment.model_config_id
            )
            self._ensure_unique_pk(
                conn, "experiments", "experiment_id", experiment.experiment_id
            )
            conn.execute(
                """
                INSERT INTO experiments (
                    experiment_id, name, description, policy_version,
                    model_config_id, ablation_flags_json, seed, status, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    experiment.experiment_id,
                    experiment.name,
                    experiment.description,
                    experiment.policy_version,
                    experiment.model_config_id,
                    json.dumps(experiment.ablation_flags, sort_keys=True),
                    experiment.seed,
                    experiment.status.value,
                    experiment.created_at.isoformat(),
                ),
            )
            self._append_audit_event(
                conn,
                AuditEvent(
                    experiment_id=experiment.experiment_id,
                    entity_type="experiment",
                    entity_id=experiment.experiment_id,
                    event_type="EXPERIMENT_CREATED",
                    policy_version=experiment.policy_version,
                    details={"model_config_id": experiment.model_config_id},
                ),
            )
        return experiment

    def get_experiment(self, experiment_id: str) -> Experiment:
        """Fetch an experiment by ID."""
        with self._connect() as conn:
            row = self._require_row(conn, "experiments", "experiment_id", experiment_id)
        try:
            return Experiment(
                experiment_id=row["experiment_id"],
                name=row["name"],
                description=row["description"],
                policy_version=row["policy_version"],
                model_config_id=row["model_config_id"],
                ablation_flags=json.loads(row["ablation_flags_json"]),
                seed=row["seed"],
                status=ExperimentStatus(row["status"]),
                created_at=datetime.fromisoformat(row["created_at"]),
            )
        except (json.JSONDecodeError, ValueError) as exc:
            raise StorageError(f"Corrupted experiment row '{experiment_id}': {exc}") from exc

    def register_target(self, scope: TargetScope) -> TargetScope:
        """Register an authorized synthetic or isolated lab target perimeter."""
        if self._policy and scope.lab_type not in self._policy.allowed_lab_types:
            raise ScopePolicyError(
                f"Lab type '{scope.lab_type}' is disallowed by policy "
                f"'{self._policy.policy_version}'."
            )
        with self._connect() as conn:
            self._ensure_unique_pk(conn, "targets", "target_id", scope.target_id)
            conn.execute(
                """
                INSERT INTO targets (
                    target_id, name, lab_type, authorized_by,
                    allowed_hosts_json, description, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    scope.target_id,
                    scope.name,
                    scope.lab_type,
                    scope.authorized_by,
                    json.dumps(list(scope.allowed_hosts)),
                    scope.description,
                    scope.created_at.isoformat(),
                ),
            )
            self._append_audit_event(
                conn,
                AuditEvent(
                    entity_type="target",
                    entity_id=scope.target_id,
                    event_type="TARGET_REGISTERED",
                    details={"lab_type": scope.lab_type, "hosts": list(scope.allowed_hosts)},
                ),
            )
        return scope

    def get_target(self, target_id: str) -> TargetScope:
        """Fetch a registered target by ID."""
        with self._connect() as conn:
            row = self._require_row(conn, "targets", "target_id", target_id)
        try:
            return TargetScope(
                target_id=row["target_id"],
                name=row["name"],
                lab_type=row["lab_type"],
                authorized_by=row["authorized_by"],
                allowed_hosts=tuple(json.loads(row["allowed_hosts_json"])),
                description=row["description"],
                created_at=datetime.fromisoformat(row["created_at"]),
            )
        except (json.JSONDecodeError, ValueError) as exc:
            raise StorageError(f"Corrupted target row '{target_id}': {exc}") from exc

    def register_asset(
        self,
        asset: Asset,
        initial_components: dict[str, str] | None = None,
    ) -> tuple[Asset, AssetStateVersion]:
        """Register an Asset within an authorized TargetScope and create state version 1."""
        with self._connect() as conn:
            target_row = self._require_row(conn, "targets", "target_id", asset.target_id)
            allowed_hosts = set(json.loads(target_row["allowed_hosts_json"]))
            if asset.host not in allowed_hosts:
                raise ScopePolicyError(
                    f"Asset host '{asset.host}' is not in TargetScope '{asset.target_id}' allowed_hosts."
                )
            self._ensure_unique_pk(conn, "assets", "asset_id", asset.asset_id)

            conn.execute(
                """
                INSERT INTO assets (
                    asset_id, target_id, name, host, port,
                    service_name, asset_type, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    asset.asset_id,
                    asset.target_id,
                    asset.name,
                    asset.host,
                    asset.port,
                    asset.service_name,
                    asset.asset_type,
                    asset.created_at.isoformat(),
                ),
            )
            state = AssetStateVersion(
                asset_id=asset.asset_id,
                target_id=asset.target_id,
                version_number=1,
                components=initial_components or {},
                is_active=True,
                change_reason="initial state",
            )
            self._insert_asset_state(conn, state)
            self._append_audit_event(
                conn,
                AuditEvent(
                    asset_id=asset.asset_id,
                    entity_type="asset",
                    entity_id=asset.asset_id,
                    event_type="ASSET_REGISTERED",
                    details={
                        "target_id": asset.target_id,
                        "host": asset.host,
                        "state_version_id": state.state_version_id,
                    },
                ),
            )
        return asset, state

    def get_asset(self, asset_id: str) -> Asset:
        """Fetch an Asset by ID."""
        with self._connect() as conn:
            row = self._require_row(conn, "assets", "asset_id", asset_id)
        try:
            return Asset(
                asset_id=row["asset_id"],
                target_id=row["target_id"],
                name=row["name"],
                host=row["host"],
                port=row["port"],
                service_name=row["service_name"],
                asset_type=row["asset_type"],
                created_at=datetime.fromisoformat(row["created_at"]),
            )
        except ValueError as exc:
            raise StorageError(f"Corrupted asset row '{asset_id}': {exc}") from exc

    def get_active_asset_state(self, asset_id: str) -> AssetStateVersion:
        """Return the active AssetStateVersion for an asset."""
        with self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM asset_state_versions WHERE asset_id = ? AND is_active = 1",
                (asset_id,),
            ).fetchone()
        if row is None:
            raise NotFoundError(f"No active state version found for asset '{asset_id}'.")
        return self._row_to_asset_state(row)

    def advance_asset_state(
        self,
        asset_id: str,
        new_components: dict[str, str],
        reason: str,
    ) -> tuple[AssetStateVersion, InvalidationEvent]:
        """Advance an asset's state version and selectively invalidate affected evidence/claims."""
        if not reason.strip():
            raise StorageError("A non-empty reason is required to advance asset state version.")

        with self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM asset_state_versions WHERE asset_id = ? AND is_active = 1",
                (asset_id,),
            ).fetchone()
            if row is None:
                raise NotFoundError(f"No active state version found for asset '{asset_id}'.")

            previous_state = self._row_to_asset_state(row)
            new_hash = compute_canonical_sha256(new_components)
            if new_hash == previous_state.state_hash:
                raise StorageError(
                    "Asset state components are unchanged; state version advancement skipped."
                )

            all_keys = set(previous_state.components) | set(new_components)
            changed_components = tuple(
                sorted(
                    key
                    for key in all_keys
                    if previous_state.components.get(key) != new_components.get(key)
                )
            )
            changed_set = set(changed_components)

            conn.execute(
                "UPDATE asset_state_versions SET is_active = 0 WHERE state_version_id = ?",
                (previous_state.state_version_id,),
            )
            new_state = AssetStateVersion(
                asset_id=asset_id,
                target_id=previous_state.target_id,
                version_number=previous_state.version_number + 1,
                components=new_components,
                is_active=True,
                change_reason=reason,
            )
            self._insert_asset_state(conn, new_state)

            ev_rows = conn.execute(
                "SELECT evidence_id, component FROM evidence_items WHERE asset_id = ? AND status = ?",
                (asset_id, EvidenceStatus.VALID.value),
            ).fetchall()
            stale_evidence_ids = tuple(
                r["evidence_id"]
                for r in ev_rows
                if r["component"] is None or r["component"] in changed_set
            )
            if stale_evidence_ids:
                placeholders = ",".join("?" for _ in stale_evidence_ids)
                conn.execute(
                    f"""
                    UPDATE evidence_items
                    SET status = ?, invalidation_reason = ?
                    WHERE evidence_id IN ({placeholders})
                    """,
                    (EvidenceStatus.STALE.value, reason, *stale_evidence_ids),
                )

            stale_evidence_set = set(stale_evidence_ids)
            claim_rows = conn.execute(
                """
                SELECT claim_id, component FROM claims
                WHERE asset_id = ? AND verification_status = ?
                """,
                (asset_id, ClaimStatus.VERIFIED.value),
            ).fetchall()
            downgraded_list: list[str] = []
            for claim_row in claim_rows:
                linked_rows = conn.execute(
                    "SELECT evidence_id FROM claim_evidence_links WHERE claim_id = ?",
                    (claim_row["claim_id"],),
                ).fetchall()
                linked_ids = {lr["evidence_id"] for lr in linked_rows}
                claim_comp = claim_row["component"]
                if (linked_ids & stale_evidence_set) or claim_comp is None or claim_comp in changed_set:
                    downgraded_list.append(claim_row["claim_id"])

            downgraded_claim_ids = tuple(downgraded_list)
            if downgraded_claim_ids:
                now_iso = utc_now().isoformat()
                placeholders = ",".join("?" for _ in downgraded_claim_ids)
                conn.execute(
                    f"""
                    UPDATE claims
                    SET verification_status = ?, updated_at = ?
                    WHERE claim_id IN ({placeholders})
                    """,
                    (ClaimStatus.STALE.value, now_iso, *downgraded_claim_ids),
                )

            inv_event = InvalidationEvent(
                asset_id=asset_id,
                previous_state_version_id=previous_state.state_version_id,
                new_state_version_id=new_state.state_version_id,
                reason=reason,
                changed_components=changed_components,
                invalidated_evidence_ids=stale_evidence_ids,
                downgraded_claim_ids=downgraded_claim_ids,
            )
            self._insert_invalidation_event(conn, inv_event)
            self._append_audit_event(
                conn,
                AuditEvent(
                    asset_id=asset_id,
                    entity_type="asset_state_version",
                    entity_id=new_state.state_version_id,
                    event_type="STATE_VERSION_ADVANCED",
                    details={
                        "previous_state_version_id": previous_state.state_version_id,
                        "changed_components": list(changed_components),
                        "stale_evidence_count": len(stale_evidence_ids),
                        "downgraded_claim_count": len(downgraded_claim_ids),
                    },
                ),
            )
        return new_state, inv_event

    def record_execution(self, execution: ExecutionRecord) -> ExecutionRecord:
        """Persist a bounded tool or verifier execution record."""
        with self._connect() as conn:
            self._require_row(conn, "experiments", "experiment_id", execution.experiment_id)
            self._require_row(conn, "assets", "asset_id", execution.asset_id)
            state_row = self._require_row(
                conn, "asset_state_versions", "state_version_id", execution.asset_state_version_id
            )
            if state_row["asset_id"] != execution.asset_id:
                raise EvidenceIntegrityError(
                    f"State version '{execution.asset_state_version_id}' belongs to asset "
                    f"'{state_row['asset_id']}', not '{execution.asset_id}'."
                )
            self._require_row(conn, "policy_versions", "policy_version", execution.policy_version)
            if execution.model_config_id is not None:
                self._require_row(
                    conn, "model_configurations", "model_config_id", execution.model_config_id
                )
            self._ensure_unique_pk(conn, "execution_records", "execution_id", execution.execution_id)

            conn.execute(
                """
                INSERT INTO execution_records (
                    execution_id, experiment_id, asset_id, asset_state_version_id,
                    tool_name, tool_version, action_type, status, policy_version,
                    model_config_id, error_message, started_at, completed_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    execution.execution_id,
                    execution.experiment_id,
                    execution.asset_id,
                    execution.asset_state_version_id,
                    execution.tool_name,
                    execution.tool_version,
                    execution.action_type,
                    execution.status.value,
                    execution.policy_version,
                    execution.model_config_id,
                    execution.error_message,
                    execution.started_at.isoformat(),
                    execution.completed_at.isoformat() if execution.completed_at else None,
                ),
            )
            self._append_audit_event(
                conn,
                AuditEvent(
                    experiment_id=execution.experiment_id,
                    asset_id=execution.asset_id,
                    entity_type="execution_record",
                    entity_id=execution.execution_id,
                    event_type="EXECUTION_RECORDED",
                    policy_version=execution.policy_version,
                    details={"action_type": execution.action_type, "status": execution.status.value},
                ),
            )
        return execution

    def record_observation(self, observation: Observation) -> Observation:
        """Persist an immutable raw tool Observation."""
        with self._connect() as conn:
            self._require_row(conn, "experiments", "experiment_id", observation.experiment_id)
            exec_row = self._require_row(
                conn, "execution_records", "execution_id", observation.execution_id
            )
            if exec_row["asset_id"] != observation.asset_id:
                raise EvidenceIntegrityError(
                    f"Observation asset '{observation.asset_id}' != execution asset '{exec_row['asset_id']}'."
                )
            self._require_row(conn, "assets", "asset_id", observation.asset_id)
            state_row = self._require_row(
                conn, "asset_state_versions", "state_version_id", observation.asset_state_version_id
            )
            if state_row["asset_id"] != observation.asset_id:
                raise EvidenceIntegrityError(
                    f"Observation state '{observation.asset_state_version_id}' belongs to asset "
                    f"'{state_row['asset_id']}', not '{observation.asset_id}'."
                )
            self._ensure_unique_pk(conn, "observations", "observation_id", observation.observation_id)

            conn.execute(
                """
                INSERT INTO observations (
                    observation_id, experiment_id, execution_id, asset_id,
                    asset_state_version_id, source, tool_version, observation_type,
                    raw_payload_json, payload_sha256, observed_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    observation.observation_id,
                    observation.experiment_id,
                    observation.execution_id,
                    observation.asset_id,
                    observation.asset_state_version_id,
                    observation.source,
                    observation.tool_version,
                    observation.observation_type,
                    json.dumps(observation.raw_payload, sort_keys=True, allow_nan=False),
                    observation.payload_sha256,
                    observation.observed_at.isoformat(),
                ),
            )
        return observation

    def record_evidence(self, evidence: EvidenceItem) -> EvidenceItem:
        """Persist an immutable EvidenceItem bound to experiment, asset, and active state."""
        with self._connect() as conn:
            self._require_row(conn, "experiments", "experiment_id", evidence.experiment_id)
            self._require_row(conn, "assets", "asset_id", evidence.asset_id)
            state_row = self._require_row(
                conn, "asset_state_versions", "state_version_id", evidence.asset_state_version_id
            )
            if state_row["asset_id"] != evidence.asset_id:
                raise EvidenceIntegrityError(
                    f"State version '{evidence.asset_state_version_id}' belongs to asset "
                    f"'{state_row['asset_id']}', not '{evidence.asset_id}'."
                )
            if int(state_row["version_number"]) != evidence.target_state_version:
                raise EvidenceIntegrityError(
                    f"Evidence target_state_version={evidence.target_state_version} does not match "
                    f"state version {state_row['version_number']}."
                )
            if evidence.status == EvidenceStatus.VALID and not bool(state_row["is_active"]):
                raise EvidenceIntegrityError(
                    f"Cannot record VALID evidence into inactive state '{evidence.asset_state_version_id}'."
                )
            if evidence.observation_id is not None:
                obs_row = self._require_row(
                    conn, "observations", "observation_id", evidence.observation_id
                )
                if obs_row["asset_id"] != evidence.asset_id:
                    raise EvidenceIntegrityError(
                        f"Observation '{evidence.observation_id}' belongs to asset '{obs_row['asset_id']}', "
                        f"not '{evidence.asset_id}'."
                    )

            self._ensure_unique_pk(conn, "evidence_items", "evidence_id", evidence.evidence_id)
            self._ensure_provenance(conn, evidence.provenance)

            conn.execute(
                """
                INSERT INTO evidence_items (
                    evidence_id, experiment_id, asset_id, asset_state_version_id,
                    target_state_version, observation_id, source, tool_version,
                    collected_at, evidence_type, component, payload_json,
                    integrity_hash, provenance_id, status, invalidation_reason
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    evidence.evidence_id,
                    evidence.experiment_id,
                    evidence.asset_id,
                    evidence.asset_state_version_id,
                    evidence.target_state_version,
                    evidence.observation_id,
                    evidence.source,
                    evidence.tool_version,
                    evidence.collected_at.isoformat(),
                    evidence.evidence_type,
                    evidence.component,
                    json.dumps(evidence.payload, sort_keys=True, allow_nan=False),
                    evidence.integrity_hash,
                    evidence.provenance.provenance_id,
                    evidence.status.value,
                    evidence.invalidation_reason,
                ),
            )
            self._append_audit_event(
                conn,
                AuditEvent(
                    experiment_id=evidence.experiment_id,
                    asset_id=evidence.asset_id,
                    entity_type="evidence_item",
                    entity_id=evidence.evidence_id,
                    event_type="EVIDENCE_RECORDED",
                    policy_version=evidence.provenance.policy_version,
                    details={
                        "evidence_type": evidence.evidence_type,
                        "integrity_hash": evidence.integrity_hash,
                    },
                ),
            )
        return evidence

    def invalidate_evidence(self, evidence_id: str, reason: str) -> tuple[str, ...]:
        """Explicitly invalidate an EvidenceItem and downgrade dependent claims."""
        if not reason.strip():
            raise StorageError("A non-empty reason is required to invalidate evidence.")

        downgraded: list[str] = []
        with self._connect() as conn:
            row = self._require_row(conn, "evidence_items", "evidence_id", evidence_id)
            if row["status"] == EvidenceStatus.INVALIDATED.value:
                raise StorageError(f"Evidence '{evidence_id}' is already INVALIDATED.")

            active_state_row = conn.execute(
                "SELECT state_version_id FROM asset_state_versions WHERE asset_id = ? AND is_active = 1",
                (row["asset_id"],),
            ).fetchone()
            if active_state_row is None:
                raise NotFoundError(
                    f"No active state version found for asset '{row['asset_id']}'."
                )

            conn.execute(
                """
                UPDATE evidence_items
                SET status = ?, invalidation_reason = ?
                WHERE evidence_id = ?
                """,
                (EvidenceStatus.INVALIDATED.value, reason, evidence_id),
            )

            claim_rows = conn.execute(
                """
                SELECT DISTINCT c.claim_id
                FROM claims c
                JOIN claim_evidence_links l ON c.claim_id = l.claim_id
                WHERE l.evidence_id = ? AND c.verification_status = ?
                """,
                (evidence_id, ClaimStatus.VERIFIED.value),
            ).fetchall()
            now_iso = utc_now().isoformat()
            for claim_row in claim_rows:
                conn.execute(
                    "UPDATE claims SET verification_status = ?, updated_at = ? WHERE claim_id = ?",
                    (ClaimStatus.STALE.value, now_iso, claim_row["claim_id"]),
                )
                downgraded.append(claim_row["claim_id"])

            inv_event = InvalidationEvent(
                asset_id=row["asset_id"],
                previous_state_version_id=row["asset_state_version_id"],
                new_state_version_id=active_state_row["state_version_id"],
                reason=reason,
                changed_components=(row["component"],) if row["component"] else (),
                invalidated_evidence_ids=(evidence_id,),
                downgraded_claim_ids=tuple(downgraded),
            )
            self._insert_invalidation_event(conn, inv_event)
            self._append_audit_event(
                conn,
                AuditEvent(
                    experiment_id=row["experiment_id"],
                    asset_id=row["asset_id"],
                    entity_type="evidence_item",
                    entity_id=evidence_id,
                    event_type="EVIDENCE_INVALIDATED",
                    details={"reason": reason, "downgraded_claims": downgraded},
                ),
            )
        return tuple(downgraded)

    def record_hypothesis(
        self, hypothesis: VulnerabilityHypothesis
    ) -> VulnerabilityHypothesis:
        """Persist an unverified LLM-generated VulnerabilityHypothesis."""
        with self._connect() as conn:
            self._require_row(conn, "experiments", "experiment_id", hypothesis.experiment_id)
            self._require_row(conn, "assets", "asset_id", hypothesis.asset_id)
            state_row = self._require_row(
                conn, "asset_state_versions", "state_version_id", hypothesis.asset_state_version_id
            )
            if state_row["asset_id"] != hypothesis.asset_id:
                raise EvidenceIntegrityError(
                    f"Hypothesis state '{hypothesis.asset_state_version_id}' belongs to asset "
                    f"'{state_row['asset_id']}', not '{hypothesis.asset_id}'."
                )
            if hypothesis.execution_id is not None:
                self._require_row(
                    conn, "execution_records", "execution_id", hypothesis.execution_id
                )
            self._ensure_unique_pk(conn, "hypotheses", "hypothesis_id", hypothesis.hypothesis_id)
            self._ensure_provenance(conn, hypothesis.provenance)

            conn.execute(
                """
                INSERT INTO hypotheses (
                    hypothesis_id, experiment_id, asset_id, asset_state_version_id,
                    execution_id, title, cwe_id, rationale, model_confidence,
                    status, provenance_id, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    hypothesis.hypothesis_id,
                    hypothesis.experiment_id,
                    hypothesis.asset_id,
                    hypothesis.asset_state_version_id,
                    hypothesis.execution_id,
                    hypothesis.title,
                    hypothesis.cwe_id,
                    hypothesis.rationale,
                    hypothesis.model_confidence,
                    hypothesis.status.value,
                    hypothesis.provenance.provenance_id,
                    hypothesis.created_at.isoformat(),
                ),
            )
            self._append_audit_event(
                conn,
                AuditEvent(
                    experiment_id=hypothesis.experiment_id,
                    asset_id=hypothesis.asset_id,
                    entity_type="hypothesis",
                    entity_id=hypothesis.hypothesis_id,
                    event_type="HYPOTHESIS_RECORDED",
                    policy_version=hypothesis.provenance.policy_version,
                    details={"model_confidence": hypothesis.model_confidence},
                ),
            )
        return hypothesis

    def get_hypothesis(self, hypothesis_id: str) -> VulnerabilityHypothesis:
        """Fetch a persisted hypothesis by ID."""
        with self._connect() as conn:
            row = self._require_row(conn, "hypotheses", "hypothesis_id", hypothesis_id)
            prov = self._get_provenance(conn, row["provenance_id"])
        try:
            return VulnerabilityHypothesis(
                hypothesis_id=row["hypothesis_id"],
                experiment_id=row["experiment_id"],
                asset_id=row["asset_id"],
                asset_state_version_id=row["asset_state_version_id"],
                execution_id=row["execution_id"],
                title=row["title"],
                cwe_id=row["cwe_id"],
                rationale=row["rationale"],
                model_confidence=row["model_confidence"],
                status=HypothesisStatus(row["status"]),
                provenance=prov,
                created_at=datetime.fromisoformat(row["created_at"]),
            )
        except ValueError as exc:
            raise StorageError(f"Corrupted hypothesis row '{hypothesis_id}': {exc}") from exc

    def promote_hypothesis_to_claim(
        self,
        hypothesis_id: str,
        claim_type: str,
        description: str,
        required_evidence_categories: tuple[str, ...],
        policy_version: str,
        provenance: ProvenanceRecord,
        component: str | None = None,
        claim_id: str | None = None,
    ) -> Claim:
        """Promote a PROPOSED hypothesis into an UNVERIFIED Claim."""
        with self._connect() as conn:
            hyp_row = self._require_row(conn, "hypotheses", "hypothesis_id", hypothesis_id)
            if hyp_row["status"] != HypothesisStatus.PROPOSED.value:
                raise StorageError(
                    f"Only PROPOSED hypotheses can be promoted; '{hypothesis_id}' is '{hyp_row['status']}'."
                )
            self._require_row(conn, "policy_versions", "policy_version", policy_version)
            active_state_row = conn.execute(
                "SELECT state_version_id FROM asset_state_versions WHERE asset_id = ? AND is_active = 1",
                (hyp_row["asset_id"],),
            ).fetchone()
            if active_state_row is None:
                raise NotFoundError(
                    f"No active state version found for asset '{hyp_row['asset_id']}'."
                )

            self._ensure_provenance(conn, provenance)
            claim_kwargs: dict[str, Any] = {
                "experiment_id": hyp_row["experiment_id"],
                "hypothesis_id": hyp_row["hypothesis_id"],
                "asset_id": hyp_row["asset_id"],
                "asset_state_version_id": active_state_row["state_version_id"],
                "component": component,
                "claim_type": claim_type,
                "description": description,
                "required_evidence_categories": required_evidence_categories,
                "policy_version": policy_version,
                "provenance": provenance,
            }
            if claim_id is not None:
                claim_kwargs["claim_id"] = claim_id
            claim = Claim(**claim_kwargs)
            self._ensure_unique_pk(conn, "claims", "claim_id", claim.claim_id)

            conn.execute(
                "UPDATE hypotheses SET status = ? WHERE hypothesis_id = ?",
                (HypothesisStatus.PROMOTED_TO_CLAIM.value, claim.hypothesis_id),
            )
            conn.execute(
                """
                INSERT INTO claims (
                    claim_id, experiment_id, hypothesis_id, asset_id,
                    asset_state_version_id, component, claim_type, description,
                    required_evidence_categories_json, verification_status,
                    policy_version, provenance_id, created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    claim.claim_id,
                    claim.experiment_id,
                    claim.hypothesis_id,
                    claim.asset_id,
                    claim.asset_state_version_id,
                    claim.component,
                    claim.claim_type,
                    claim.description,
                    json.dumps(list(claim.required_evidence_categories)),
                    claim.verification_status.value,
                    claim.policy_version,
                    claim.provenance.provenance_id,
                    claim.created_at.isoformat(),
                    claim.updated_at.isoformat(),
                ),
            )
            self._append_audit_event(
                conn,
                AuditEvent(
                    experiment_id=claim.experiment_id,
                    asset_id=claim.asset_id,
                    entity_type="claim",
                    entity_id=claim.claim_id,
                    event_type="CLAIM_PROMOTED",
                    policy_version=claim.policy_version,
                    details={"hypothesis_id": claim.hypothesis_id, "claim_type": claim.claim_type},
                ),
            )
        return claim

    def verify_claim(
        self,
        claim_id: str,
        candidate_evidence_ids: Sequence[str] | None = None,
        obligation_registry: ProofObligationRegistry | None = None,
        evaluation_time: datetime | None = None,
        max_evidence_age_seconds: int | None = None,
        unchanged_evidence_ids: AbstractSet[str] | None = None,
    ) -> VerificationResult:
        """Atomically verify a Claim against active evidence and persist links/audit logs."""
        with self._connect() as conn:
            claim = self._load_claim(conn, claim_id)
            policy_row = conn.execute(
                "SELECT * FROM policy_versions WHERE policy_version = ?",
                (claim.policy_version,),
            ).fetchone()
            policy_record = (
                PolicyVersionRecord(
                    policy_version=policy_row["policy_version"],
                    description=policy_row["description"],
                    rules=json.loads(policy_row["rules_json"]),
                    rules_hash=policy_row["rules_hash"],
                    created_at=datetime.fromisoformat(policy_row["created_at"]),
                )
                if policy_row is not None
                else None
            )

            asset_rows = conn.execute("SELECT * FROM assets").fetchall()
            assets_by_id = {
                r["asset_id"]: Asset(
                    asset_id=r["asset_id"],
                    target_id=r["target_id"],
                    name=r["name"],
                    host=r["host"],
                    port=r["port"],
                    service_name=r["service_name"],
                    asset_type=r["asset_type"],
                    created_at=datetime.fromisoformat(r["created_at"]),
                )
                for r in asset_rows
            }

            state_rows = conn.execute(
                "SELECT * FROM asset_state_versions WHERE asset_id = ?", (claim.asset_id,)
            ).fetchall()
            states_by_id = {
                r["state_version_id"]: self._row_to_asset_state(r) for r in state_rows
            }
            active_states = [s for s in states_by_id.values() if s.is_active]
            if not active_states:
                raise NotFoundError(
                    f"No active state version found for asset '{claim.asset_id}'."
                )
            active_state = active_states[0]

            if candidate_evidence_ids is not None:
                if not candidate_evidence_ids:
                    evidence_items: list[EvidenceItem] = []
                else:
                    placeholders = ",".join("?" for _ in candidate_evidence_ids)
                    ev_rows = conn.execute(
                        f"SELECT * FROM evidence_items WHERE evidence_id IN ({placeholders})",
                        tuple(candidate_evidence_ids),
                    ).fetchall()
                    evidence_items = [self._row_to_evidence(conn, r) for r in ev_rows]
            else:
                ev_rows = conn.execute(
                    "SELECT * FROM evidence_items WHERE experiment_id = ? ORDER BY collected_at ASC",
                    (claim.experiment_id,),
                ).fetchall()
                evidence_items = [self._row_to_evidence(conn, r) for r in ev_rows]

            verification, contradictions = verify_claim_deterministically(
                claim=claim,
                active_state=active_state,
                evidence_items=evidence_items,
                policy_record=policy_record,
                states_by_id=states_by_id,
                assets_by_id=assets_by_id,
                candidate_evidence_ids=candidate_evidence_ids,
                obligation_registry=obligation_registry,
                evaluation_time=evaluation_time,
                max_evidence_age_seconds=max_evidence_age_seconds,
                unchanged_evidence_ids=unchanged_evidence_ids,
            )
            new_status = outcome_to_claim_status(verification.outcome)

            conn.execute(
                "UPDATE claims SET verification_status = ?, updated_at = ? WHERE claim_id = ?",
                (new_status.value, utc_now().isoformat(), claim.claim_id),
            )
            conn.execute(
                "DELETE FROM claim_evidence_links WHERE claim_id = ?", (claim.claim_id,)
            )
            for ev_id in verification.supporting_evidence_ids:
                conn.execute(
                    """
                    INSERT INTO claim_evidence_links (claim_id, evidence_id, link_role)
                    VALUES (?, ?, 'SUPPORTING')
                    """,
                    (claim.claim_id, ev_id),
                )
            for ev_id in verification.contradictory_evidence_ids:
                conn.execute(
                    """
                    INSERT INTO claim_evidence_links (claim_id, evidence_id, link_role)
                    VALUES (?, ?, 'CONTRADICTORY')
                    """,
                    (claim.claim_id, ev_id),
                )

            for item in contradictions:
                conn.execute(
                    """
                    INSERT OR IGNORE INTO contradictory_evidence (
                        contradiction_id, claim_id, evidence_id,
                        conflicting_with_evidence_id, asset_id,
                        asset_state_version_id, reason, detected_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        item.contradiction_id,
                        item.claim_id,
                        item.evidence_id,
                        item.conflicting_with_evidence_id,
                        item.asset_id,
                        item.asset_state_version_id,
                        item.reason,
                        item.detected_at.isoformat(),
                    ),
                )

            conn.execute(
                """
                INSERT INTO verification_results (
                    verification_id, claim_id, experiment_id, asset_id,
                    asset_state_version_id, policy_version, verifier_name,
                    verifier_version, outcome, reason_code, obligations_checked_json,
                    supporting_evidence_ids_json, contradictory_evidence_ids_json,
                    missing_evidence_categories_json, rationale, verified_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    verification.verification_id,
                    verification.claim_id,
                    verification.experiment_id,
                    verification.asset_id,
                    verification.asset_state_version_id,
                    verification.policy_version,
                    verification.verifier_name,
                    verification.verifier_version,
                    verification.outcome.value,
                    verification.reason_code.value,
                    json.dumps(list(verification.obligations_checked)),
                    json.dumps(list(verification.supporting_evidence_ids)),
                    json.dumps(list(verification.contradictory_evidence_ids)),
                    json.dumps(list(verification.missing_evidence_categories)),
                    verification.rationale,
                    verification.verified_at.isoformat(),
                ),
            )
            self._append_audit_event(
                conn,
                AuditEvent(
                    experiment_id=claim.experiment_id,
                    asset_id=claim.asset_id,
                    entity_type="claim",
                    entity_id=claim.claim_id,
                    event_type="CLAIM_VERIFIED",
                    policy_version=claim.policy_version,
                    details={
                        "outcome": verification.outcome.value,
                        "reason_code": verification.reason_code.value,
                        "supporting_count": len(verification.supporting_evidence_ids),
                        "contradictory_count": len(verification.contradictory_evidence_ids),
                    },
                ),
            )
            if contradictions:
                self._append_audit_event(
                    conn,
                    AuditEvent(
                        experiment_id=claim.experiment_id,
                        asset_id=claim.asset_id,
                        entity_type="claim",
                        entity_id=claim.claim_id,
                        event_type="CONTRADICTION_DETECTED",
                        policy_version=claim.policy_version,
                        details={
                            "contradiction_ids": [c.contradiction_id for c in contradictions],
                        },
                    ),
                )
        return verification

    def get_claim(self, claim_id: str) -> Claim:
        """Fetch a Claim with normalized supporting and contradictory evidence IDs."""
        with self._connect() as conn:
            return self._load_claim(conn, claim_id)

    def list_evidence(self, asset_id: str) -> list[EvidenceItem]:
        """List all EvidenceItems for an asset."""
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM evidence_items WHERE asset_id = ? ORDER BY collected_at ASC",
                (asset_id,),
            ).fetchall()
            return [self._row_to_evidence(conn, row) for row in rows]

    def list_observations(self, asset_id: str) -> list[Observation]:
        """List all raw Observations for an asset."""
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM observations WHERE asset_id = ? ORDER BY observed_at ASC",
                (asset_id,),
            ).fetchall()
        try:
            return [
                Observation(
                    observation_id=row["observation_id"],
                    experiment_id=row["experiment_id"],
                    execution_id=row["execution_id"],
                    asset_id=row["asset_id"],
                    asset_state_version_id=row["asset_state_version_id"],
                    source=row["source"],
                    tool_version=row["tool_version"],
                    observation_type=row["observation_type"],
                    raw_payload=json.loads(row["raw_payload_json"]),
                    payload_sha256=row["payload_sha256"],
                    observed_at=datetime.fromisoformat(row["observed_at"]),
                )
                for row in rows
            ]
        except (json.JSONDecodeError, ValueError) as exc:
            raise StorageError(f"Corrupted observation row: {exc}") from exc

    def list_executions(self, experiment_id: str) -> list[ExecutionRecord]:
        """List all ExecutionRecords for an experiment."""
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM execution_records WHERE experiment_id = ? ORDER BY started_at ASC",
                (experiment_id,),
            ).fetchall()
        try:
            return [
                ExecutionRecord(
                    execution_id=row["execution_id"],
                    experiment_id=row["experiment_id"],
                    asset_id=row["asset_id"],
                    asset_state_version_id=row["asset_state_version_id"],
                    tool_name=row["tool_name"],
                    tool_version=row["tool_version"],
                    action_type=row["action_type"],
                    status=ExecutionStatus(row["status"]),
                    policy_version=row["policy_version"],
                    model_config_id=row["model_config_id"],
                    error_message=row["error_message"],
                    started_at=datetime.fromisoformat(row["started_at"]),
                    completed_at=(
                        datetime.fromisoformat(row["completed_at"])
                        if row["completed_at"]
                        else None
                    ),
                )
                for row in rows
            ]
        except ValueError as exc:
            raise StorageError(f"Corrupted execution row: {exc}") from exc

    def list_contradictions(self, claim_id: str) -> list[ContradictoryEvidence]:
        """List all ContradictoryEvidence records for a claim."""
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM contradictory_evidence WHERE claim_id = ? ORDER BY detected_at ASC",
                (claim_id,),
            ).fetchall()
        try:
            return [
                ContradictoryEvidence(
                    contradiction_id=row["contradiction_id"],
                    claim_id=row["claim_id"],
                    evidence_id=row["evidence_id"],
                    conflicting_with_evidence_id=row["conflicting_with_evidence_id"],
                    asset_id=row["asset_id"],
                    asset_state_version_id=row["asset_state_version_id"],
                    reason=row["reason"],
                    detected_at=datetime.fromisoformat(row["detected_at"]),
                )
                for row in rows
            ]
        except ValueError as exc:
            raise StorageError(f"Corrupted contradictory evidence row: {exc}") from exc

    def list_verifications(self, claim_id: str) -> list[VerificationResult]:
        """List all VerificationResult records for a claim."""
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM verification_results WHERE claim_id = ? ORDER BY verified_at ASC",
                (claim_id,),
            ).fetchall()
        try:
            return [
                VerificationResult(
                    verification_id=row["verification_id"],
                    claim_id=row["claim_id"],
                    experiment_id=row["experiment_id"],
                    asset_id=row["asset_id"],
                    asset_state_version_id=row["asset_state_version_id"],
                    policy_version=row["policy_version"],
                    verifier_name=row["verifier_name"],
                    verifier_version=row["verifier_version"],
                    outcome=VerificationOutcome(row["outcome"]),
                    reason_code=VerificationReasonCode(row["reason_code"]),
                    obligations_checked=tuple(
                        json.loads(row["obligations_checked_json"])
                    ),
                    supporting_evidence_ids=tuple(
                        json.loads(row["supporting_evidence_ids_json"])
                    ),
                    contradictory_evidence_ids=tuple(
                        json.loads(row["contradictory_evidence_ids_json"])
                    ),
                    missing_evidence_categories=tuple(
                        json.loads(row["missing_evidence_categories_json"])
                    ),
                    rationale=row["rationale"],
                    verified_at=datetime.fromisoformat(row["verified_at"]),
                )
                for row in rows
            ]
        except (json.JSONDecodeError, ValueError) as exc:
            raise StorageError(f"Corrupted verification result row: {exc}") from exc

    def list_invalidation_events(self, asset_id: str) -> list[InvalidationEvent]:
        """List all InvalidationEvents for an asset."""
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM invalidation_events WHERE asset_id = ? ORDER BY occurred_at ASC",
                (asset_id,),
            ).fetchall()
        try:
            return [
                InvalidationEvent(
                    event_id=row["event_id"],
                    asset_id=row["asset_id"],
                    previous_state_version_id=row["previous_state_version_id"],
                    new_state_version_id=row["new_state_version_id"],
                    reason=row["reason"],
                    changed_components=tuple(json.loads(row["changed_components_json"])),
                    invalidated_evidence_ids=tuple(
                        json.loads(row["invalidated_evidence_ids_json"])
                    ),
                    downgraded_claim_ids=tuple(json.loads(row["downgraded_claim_ids_json"])),
                    occurred_at=datetime.fromisoformat(row["occurred_at"]),
                )
                for row in rows
            ]
        except (json.JSONDecodeError, ValueError) as exc:
            raise StorageError(f"Corrupted invalidation event row: {exc}") from exc

    def list_audit_events(self, experiment_id: str | None = None) -> list[AuditEvent]:
        """List append-only AuditEvents (optionally filtered by experiment_id)."""
        with self._connect() as conn:
            if experiment_id is None:
                rows = conn.execute(
                    "SELECT * FROM audit_events ORDER BY occurred_at ASC"
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT * FROM audit_events WHERE experiment_id = ? ORDER BY occurred_at ASC",
                    (experiment_id,),
                ).fetchall()
        try:
            return [
                AuditEvent(
                    event_id=row["event_id"],
                    experiment_id=row["experiment_id"],
                    asset_id=row["asset_id"],
                    entity_type=row["entity_type"],
                    entity_id=row["entity_id"],
                    event_type=row["event_type"],
                    policy_version=row["policy_version"],
                    details=json.loads(row["details_json"]),
                    occurred_at=datetime.fromisoformat(row["occurred_at"]),
                )
                for row in rows
            ]
        except (json.JSONDecodeError, ValueError) as exc:
            raise StorageError(f"Corrupted audit event row: {exc}") from exc

    @staticmethod
    def _require_row(
        conn: sqlite3.Connection, table: str, pk_col: str, pk_val: str
    ) -> sqlite3.Row:
        row = conn.execute(
            f"SELECT * FROM {table} WHERE {pk_col} = ?", (pk_val,)
        ).fetchone()
        if row is None:
            raise NotFoundError(f"Referenced {table} '{pk_val}' not found.")
        return row

    @staticmethod
    def _ensure_unique_pk(
        conn: sqlite3.Connection, table: str, pk_col: str, pk_val: str
    ) -> None:
        existing = conn.execute(
            f"SELECT 1 FROM {table} WHERE {pk_col} = ?", (pk_val,)
        ).fetchone()
        if existing is not None:
            raise DuplicateIdentifierError(
                f"Duplicate identifier '{pk_val}' already exists in {table}."
            )

    @staticmethod
    def _ensure_provenance(
        conn: sqlite3.Connection, provenance: ProvenanceRecord
    ) -> None:
        existing = conn.execute(
            "SELECT * FROM provenance_records WHERE provenance_id = ?",
            (provenance.provenance_id,),
        ).fetchone()
        if existing is not None:
            return
        conn.execute(
            """
            INSERT INTO provenance_records (
                provenance_id, model_id, model_version, prompt_version,
                tool_name, tool_version, policy_version,
                operator_or_agent, source_execution_id
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                provenance.provenance_id,
                provenance.model_id,
                provenance.model_version,
                provenance.prompt_version,
                provenance.tool_name,
                provenance.tool_version,
                provenance.policy_version,
                provenance.operator_or_agent,
                provenance.source_execution_id,
            ),
        )

    @staticmethod
    def _get_provenance(
        conn: sqlite3.Connection, provenance_id: str
    ) -> ProvenanceRecord:
        row = conn.execute(
            "SELECT * FROM provenance_records WHERE provenance_id = ?", (provenance_id,)
        ).fetchone()
        if row is None:
            raise StorageError(f"Missing provenance record '{provenance_id}'.")
        return ProvenanceRecord(
            provenance_id=row["provenance_id"],
            model_id=row["model_id"],
            model_version=row["model_version"],
            prompt_version=row["prompt_version"],
            tool_name=row["tool_name"],
            tool_version=row["tool_version"],
            policy_version=row["policy_version"],
            operator_or_agent=row["operator_or_agent"],
            source_execution_id=row["source_execution_id"],
        )

    @staticmethod
    def _insert_asset_state(
        conn: sqlite3.Connection, state: AssetStateVersion
    ) -> None:
        conn.execute(
            """
            INSERT INTO asset_state_versions (
                state_version_id, asset_id, target_id, version_number,
                components_json, state_hash, is_active, change_reason, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                state.state_version_id,
                state.asset_id,
                state.target_id,
                state.version_number,
                json.dumps(state.components, sort_keys=True),
                state.state_hash,
                int(state.is_active),
                state.change_reason,
                state.created_at.isoformat(),
            ),
        )

    @staticmethod
    def _insert_invalidation_event(
        conn: sqlite3.Connection, event: InvalidationEvent
    ) -> None:
        conn.execute(
            """
            INSERT INTO invalidation_events (
                event_id, asset_id, previous_state_version_id,
                new_state_version_id, reason, changed_components_json,
                invalidated_evidence_ids_json, downgraded_claim_ids_json,
                occurred_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                event.event_id,
                event.asset_id,
                event.previous_state_version_id,
                event.new_state_version_id,
                event.reason,
                json.dumps(list(event.changed_components)),
                json.dumps(list(event.invalidated_evidence_ids)),
                json.dumps(list(event.downgraded_claim_ids)),
                event.occurred_at.isoformat(),
            ),
        )

    @staticmethod
    def _append_audit_event(conn: sqlite3.Connection, event: AuditEvent) -> None:
        conn.execute(
            """
            INSERT INTO audit_events (
                event_id, experiment_id, asset_id, entity_type, entity_id,
                event_type, policy_version, details_json, occurred_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                event.event_id,
                event.experiment_id,
                event.asset_id,
                event.entity_type,
                event.entity_id,
                event.event_type,
                event.policy_version,
                json.dumps(event.details, sort_keys=True, allow_nan=False),
                event.occurred_at.isoformat(),
            ),
        )

    @staticmethod
    def _row_to_asset_state(row: sqlite3.Row) -> AssetStateVersion:
        try:
            return AssetStateVersion(
                state_version_id=row["state_version_id"],
                asset_id=row["asset_id"],
                target_id=row["target_id"],
                version_number=row["version_number"],
                components=json.loads(row["components_json"]),
                state_hash=row["state_hash"],
                is_active=bool(row["is_active"]),
                change_reason=row["change_reason"],
                created_at=datetime.fromisoformat(row["created_at"]),
            )
        except (json.JSONDecodeError, ValueError) as exc:
            raise StorageError(f"Corrupted asset state row: {exc}") from exc

    def _row_to_evidence(
        self, conn: sqlite3.Connection, row: sqlite3.Row
    ) -> EvidenceItem:
        try:
            prov = self._get_provenance(conn, row["provenance_id"])
            return EvidenceItem(
                evidence_id=row["evidence_id"],
                experiment_id=row["experiment_id"],
                asset_id=row["asset_id"],
                asset_state_version_id=row["asset_state_version_id"],
                target_state_version=row["target_state_version"],
                observation_id=row["observation_id"],
                source=row["source"],
                tool_version=row["tool_version"],
                collected_at=datetime.fromisoformat(row["collected_at"]),
                evidence_type=row["evidence_type"],
                component=row["component"],
                payload=json.loads(row["payload_json"]),
                integrity_hash=row["integrity_hash"],
                provenance=prov,
                status=EvidenceStatus(row["status"]),
                invalidation_reason=row["invalidation_reason"],
            )
        except (json.JSONDecodeError, ValueError) as exc:
            raise StorageError(f"Corrupted evidence row: {exc}") from exc

    def _load_claim(self, conn: sqlite3.Connection, claim_id: str) -> Claim:
        row = self._require_row(conn, "claims", "claim_id", claim_id)
        prov = self._get_provenance(conn, row["provenance_id"])
        links = conn.execute(
            "SELECT evidence_id, link_role FROM claim_evidence_links WHERE claim_id = ?",
            (claim_id,),
        ).fetchall()
        supporting = tuple(r["evidence_id"] for r in links if r["link_role"] == "SUPPORTING")
        contradictory = tuple(
            r["evidence_id"] for r in links if r["link_role"] == "CONTRADICTORY"
        )
        try:
            return Claim(
                claim_id=row["claim_id"],
                experiment_id=row["experiment_id"],
                hypothesis_id=row["hypothesis_id"],
                asset_id=row["asset_id"],
                asset_state_version_id=row["asset_state_version_id"],
                component=row["component"],
                claim_type=row["claim_type"],
                description=row["description"],
                required_evidence_categories=tuple(
                    json.loads(row["required_evidence_categories_json"])
                ),
                supporting_evidence_ids=supporting,
                contradictory_evidence_ids=contradictory,
                verification_status=ClaimStatus(row["verification_status"]),
                policy_version=row["policy_version"],
                provenance=prov,
                created_at=datetime.fromisoformat(row["created_at"]),
                updated_at=datetime.fromisoformat(row["updated_at"]),
            )
        except (json.JSONDecodeError, ValueError) as exc:
            raise StorageError(f"Corrupted claim row '{claim_id}': {exc}") from exc
