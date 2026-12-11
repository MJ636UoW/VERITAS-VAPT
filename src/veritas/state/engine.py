"""SQLite-backed deterministic state reconciliation engine for VERITAS-VAPT."""

from __future__ import annotations

import json
import logging
import sqlite3
from collections.abc import Sequence
from datetime import datetime
from typing import Literal

from veritas.state.models import (
    DependencyMatchMode,
    EvidenceClaimDependency,
    PropertyDependency,
    PropertyDiff,
    ReassessmentStatus,
    ReassessmentTask,
    StateChangeEvent,
    StateChangeKind,
)
from veritas.state.rules import (
    classify_state_change,
    compute_property_diffs,
    dependency_matches_diff,
    identify_affected_claims,
    identify_affected_evidence,
)
from veritas_vapt.errors import (
    EvidenceIntegrityError,
    NotFoundError,
    ScopePolicyError,
    StorageError,
)
from veritas_vapt.models import (
    Asset,
    AssetStateVersion,
    AuditEvent,
    ClaimStatus,
    EvidenceItem,
    EvidenceStatus,
    InvalidationEvent,
    VerificationOutcome,
    VerificationResult,
    is_isolated_or_synthetic_host,
    utc_now,
)
from veritas_vapt.obligations import ProofObligationRegistry
from veritas_vapt.storage import VeritasStore

logger = logging.getLogger("veritas.state.engine")


class StateReconciliationEngine:
    """Deterministic state tracking, dependency mapping, invalidation, and reassessment engine."""

    def __init__(self, store: VeritasStore) -> None:
        self._store = store

    def register_evidence_dependencies(
        self,
        evidence_id: str,
        dependencies: Sequence[PropertyDependency],
    ) -> tuple[PropertyDependency, ...]:
        """Bind explicit target property dependencies to an EvidenceItem."""
        with self._store._connect() as conn:
            self._store._require_row(conn, "evidence_items", "evidence_id", evidence_id)
            for dep in dependencies:
                conn.execute(
                    """
                    INSERT OR IGNORE INTO evidence_property_dependencies (
                        evidence_id, property_pattern, match_mode
                    ) VALUES (?, ?, ?)
                    """,
                    (evidence_id, dep.property_pattern, dep.match_mode.value),
                )
        return tuple(dependencies)

    def register_claim_evidence_dependency(
        self,
        claim_id: str,
        evidence_id: str,
        dependency_role: Literal[
            "SUPPORTING", "CONTRADICTORY", "REQUIRED_OBSERVATION"
        ] = "SUPPORTING",
        property_patterns: Sequence[str] | None = None,
    ) -> EvidenceClaimDependency:
        """Persist an explicit dependency link between a Claim and an EvidenceItem."""
        with self._store._connect() as conn:
            claim_row = self._store._require_row(conn, "claims", "claim_id", claim_id)
            ev_row = self._store._require_row(
                conn, "evidence_items", "evidence_id", evidence_id
            )
            if claim_row["asset_id"] != ev_row["asset_id"]:
                raise EvidenceIntegrityError(
                    f"Cannot map cross-asset dependency: claim '{claim_id}' belongs to asset "
                    f"'{claim_row['asset_id']}', evidence '{evidence_id}' belongs to '{ev_row['asset_id']}'."
                )

            resolved_patterns: tuple[str, ...]
            if property_patterns is not None:
                resolved_patterns = tuple(property_patterns)
            else:
                dep_rows = conn.execute(
                    "SELECT property_pattern FROM evidence_property_dependencies WHERE evidence_id = ?",
                    (evidence_id,),
                ).fetchall()
                if dep_rows:
                    resolved_patterns = tuple(r["property_pattern"] for r in dep_rows)
                elif ev_row["component"] is not None:
                    resolved_patterns = (str(ev_row["component"]),)
                else:
                    resolved_patterns = ()

            mapping = EvidenceClaimDependency(
                claim_id=claim_id,
                evidence_id=evidence_id,
                dependency_role=dependency_role,
                property_patterns=resolved_patterns,
            )
            conn.execute(
                """
                INSERT INTO claim_evidence_dependencies (
                    claim_id, evidence_id, dependency_role, property_patterns_json, created_at
                ) VALUES (?, ?, ?, ?, ?)
                ON CONFLICT (claim_id, evidence_id) DO UPDATE SET
                    dependency_role = excluded.dependency_role,
                    property_patterns_json = excluded.property_patterns_json
                """,
                (
                    mapping.claim_id,
                    mapping.evidence_id,
                    mapping.dependency_role,
                    json.dumps(list(mapping.property_patterns)),
                    mapping.created_at.isoformat(),
                ),
            )
        return mapping

    def reconcile_state_change(
        self,
        asset_id: str,
        new_properties: dict[str, str],
        reason: str,
    ) -> tuple[AssetStateVersion, StateChangeEvent, tuple[ReassessmentTask, ...]]:
        """Reconcile a target property snapshot against active evidence and verified claims.

        Never uses an LLM. Records a StateChangeEvent even on NO_CHANGE without
        invalidating unrelated evidence or claims.
        """
        if not reason.strip():
            raise StorageError("A non-empty reason is required for state reconciliation.")

        with self._store._connect() as conn:
            state_row = conn.execute(
                "SELECT * FROM asset_state_versions WHERE asset_id = ? AND is_active = 1",
                (asset_id,),
            ).fetchone()
            if state_row is None:
                raise NotFoundError(f"No active state version found for asset '{asset_id}'.")
            previous_state = self._store._row_to_asset_state(state_row)

            diffs = compute_property_diffs(previous_state.components, new_properties)
            change_kind = classify_state_change(diffs)

            if change_kind == StateChangeKind.NO_CHANGE:
                noop_event = StateChangeEvent(
                    asset_id=asset_id,
                    previous_state_version_id=previous_state.state_version_id,
                    new_state_version_id=previous_state.state_version_id,
                    change_kind=StateChangeKind.NO_CHANGE,
                    reason=reason,
                    property_diffs=(),
                    affected_evidence_ids=(),
                    invalidated_claim_ids=(),
                    reassessment_task_ids=(),
                )
                self._insert_state_change_event(conn, noop_event)
                self._store._append_audit_event(
                    conn,
                    AuditEvent(
                        asset_id=asset_id,
                        entity_type="state_change_event",
                        entity_id=noop_event.change_event_id,
                        event_type="STATE_RECONCILED_NO_CHANGE",
                        details={"reason": reason},
                    ),
                )
                return previous_state, noop_event, ()

            conn.execute(
                "UPDATE asset_state_versions SET is_active = 0 WHERE state_version_id = ?",
                (previous_state.state_version_id,),
            )
            new_state = AssetStateVersion(
                asset_id=asset_id,
                target_id=previous_state.target_id,
                version_number=previous_state.version_number + 1,
                components=new_properties,
                is_active=True,
                change_reason=reason,
            )
            self._store._insert_asset_state(conn, new_state)

            ev_rows = conn.execute(
                "SELECT * FROM evidence_items WHERE asset_id = ? AND status = ?",
                (asset_id, EvidenceStatus.VALID.value),
            ).fetchall()
            valid_evidence: list[EvidenceItem] = [
                self._store._row_to_evidence(conn, row) for row in ev_rows
            ]
            ev_deps_by_id = {
                item.evidence_id: self._load_evidence_deps(conn, item.evidence_id)
                for item in valid_evidence
            }

            affected_ev_ids, matched_keys_by_ev = identify_affected_evidence(
                valid_evidence=valid_evidence,
                evidence_deps_by_id=ev_deps_by_id,
                diffs=diffs,
            )

            if affected_ev_ids:
                placeholders = ",".join("?" for _ in affected_ev_ids)
                conn.execute(
                    f"""
                    UPDATE evidence_items
                    SET status = ?, invalidation_reason = ?
                    WHERE evidence_id IN ({placeholders})
                    """,
                    (EvidenceStatus.STALE.value, reason, *affected_ev_ids),
                )

            claim_rows = conn.execute(
                "SELECT claim_id FROM claims WHERE asset_id = ?", (asset_id,)
            ).fetchall()
            claims = [self._store._load_claim(conn, r["claim_id"]) for r in claim_rows]
            claim_deps_by_id = {
                c.claim_id: self._load_claim_deps(conn, c.claim_id, c.supporting_evidence_ids)
                for c in claims
            }

            invalidated_claim_ids, affected_keys_by_claim = identify_affected_claims(
                claims=claims,
                claim_deps_by_id=claim_deps_by_id,
                affected_evidence_ids=affected_ev_ids,
                matched_keys_by_evidence=matched_keys_by_ev,
                diffs=diffs,
            )

            if invalidated_claim_ids:
                now_iso = utc_now().isoformat()
                placeholders = ",".join("?" for _ in invalidated_claim_ids)
                conn.execute(
                    f"""
                    UPDATE claims
                    SET verification_status = ?, updated_at = ?
                    WHERE claim_id IN ({placeholders})
                    """,
                    (ClaimStatus.STALE.value, now_iso, *invalidated_claim_ids),
                )

            claims_by_id = {c.claim_id: c for c in claims}
            change_event_id = f"chg_{new_state.state_version_id[-24:]}"
            tasks = tuple(
                ReassessmentTask(
                    claim_id=cid,
                    asset_id=asset_id,
                    target_state_version_id=new_state.state_version_id,
                    state_change_event_id=change_event_id,
                    reason=reason,
                    affected_property_keys=affected_keys_by_claim.get(cid, ()),
                    required_evidence_categories=claims_by_id[cid].required_evidence_categories,
                    status=ReassessmentStatus.PENDING,
                )
                for cid in invalidated_claim_ids
            )

            event = StateChangeEvent(
                change_event_id=change_event_id,
                asset_id=asset_id,
                previous_state_version_id=previous_state.state_version_id,
                new_state_version_id=new_state.state_version_id,
                change_kind=change_kind,
                reason=reason,
                property_diffs=diffs,
                affected_evidence_ids=affected_ev_ids,
                invalidated_claim_ids=invalidated_claim_ids,
                reassessment_task_ids=tuple(t.task_id for t in tasks),
            )
            self._insert_state_change_event(conn, event)

            for task in tasks:
                conn.execute(
                    """
                    INSERT INTO reassessment_tasks (
                        task_id, claim_id, asset_id, target_state_version_id,
                        state_change_event_id, reason, affected_property_keys_json,
                        required_evidence_categories_json, status,
                        resulting_verification_id, created_at, completed_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        task.task_id,
                        task.claim_id,
                        task.asset_id,
                        task.target_state_version_id,
                        task.state_change_event_id,
                        task.reason,
                        json.dumps(list(task.affected_property_keys)),
                        json.dumps(list(task.required_evidence_categories)),
                        task.status.value,
                        task.resulting_verification_id,
                        task.created_at.isoformat(),
                        None,
                    ),
                )

            inv_event = InvalidationEvent(
                asset_id=asset_id,
                previous_state_version_id=previous_state.state_version_id,
                new_state_version_id=new_state.state_version_id,
                reason=reason,
                changed_components=tuple(d.property_key for d in diffs),
                invalidated_evidence_ids=affected_ev_ids,
                downgraded_claim_ids=invalidated_claim_ids,
            )
            self._store._insert_invalidation_event(conn, inv_event)
            self._store._append_audit_event(
                conn,
                AuditEvent(
                    asset_id=asset_id,
                    entity_type="state_change_event",
                    entity_id=event.change_event_id,
                    event_type="STATE_RECONCILED",
                    details={
                        "change_kind": change_kind.value,
                        "changed_properties": [d.property_key for d in diffs],
                        "affected_evidence_count": len(affected_ev_ids),
                        "invalidated_claim_count": len(invalidated_claim_ids),
                        "reassessment_task_count": len(tasks),
                    },
                ),
            )

        logger.info(
            "Reconciled asset state change",
            extra={
                "asset_id": asset_id,
                "change_kind": change_kind.value,
                "affected_evidence": len(affected_ev_ids),
                "invalidated_claims": len(invalidated_claim_ids),
            },
        )
        return new_state, event, tasks

    def reconcile_asset_identity_change(
        self,
        asset_id: str,
        new_host: str | None = None,
        new_port: int | None = None,
        new_service_name: str | None = None,
        reason: str = "Asset identity updated",
    ) -> tuple[Asset, AssetStateVersion, StateChangeEvent, tuple[ReassessmentTask, ...]]:
        """Record an Asset identity update (host/port/service) and reconcile dependent state."""
        asset = self._store.get_asset(asset_id)
        target = self._store.get_target(asset.target_id)
        active_state = self._store.get_active_asset_state(asset_id)

        resolved_host = new_host.strip().lower() if new_host is not None else asset.host
        if not is_isolated_or_synthetic_host(resolved_host):
            raise ScopePolicyError(
                f"Updated asset host '{resolved_host}' is not an allowed isolated/synthetic host."
            )
        if resolved_host not in set(target.allowed_hosts):
            raise ScopePolicyError(
                f"Updated asset host '{resolved_host}' is not in TargetScope '{target.target_id}' allowed_hosts."
            )
        resolved_port = new_port if new_port is not None else asset.port
        resolved_service = (
            new_service_name if new_service_name is not None else asset.service_name
        )

        with self._store._connect() as conn:
            conn.execute(
                """
                UPDATE assets
                SET host = ?, port = ?, service_name = ?
                WHERE asset_id = ?
                """,
                (resolved_host, resolved_port, resolved_service, asset_id),
            )

        updated_props = dict(active_state.components)
        updated_props["asset.host"] = resolved_host
        updated_props["asset.port"] = str(resolved_port) if resolved_port is not None else ""
        updated_props["asset.service_name"] = resolved_service

        new_state, event, tasks = self.reconcile_state_change(
            asset_id=asset_id,
            new_properties=updated_props,
            reason=reason,
        )
        return self._store.get_asset(asset_id), new_state, event, tasks

    def reverify_after_reassessment(
        self,
        claim_id: str,
        candidate_evidence_ids: Sequence[str] | None = None,
        evaluation_time: datetime | None = None,
        obligation_registry: ProofObligationRegistry | None = None,
    ) -> tuple[VerificationResult, list[ReassessmentTask]]:
        """Re-verify a claim after reassessment evidence is collected and update tasks."""
        claim = self._store.get_claim(claim_id)
        unchanged_ids = self._compute_unchanged_evidence_ids(claim.asset_id)

        result = self._store.verify_claim(
            claim_id=claim_id,
            candidate_evidence_ids=candidate_evidence_ids,
            obligation_registry=obligation_registry,
            evaluation_time=evaluation_time,
            unchanged_evidence_ids=unchanged_ids,
        )

        for ev_id in result.supporting_evidence_ids:
            self.register_claim_evidence_dependency(claim_id, ev_id, "SUPPORTING")
        for ev_id in result.contradictory_evidence_ids:
            self.register_claim_evidence_dependency(claim_id, ev_id, "CONTRADICTORY")

        with self._store._connect() as conn:
            task_rows = conn.execute(
                """
                SELECT * FROM reassessment_tasks
                WHERE claim_id = ? AND status IN (?, ?)
                ORDER BY created_at ASC
                """,
                (
                    claim_id,
                    ReassessmentStatus.PENDING.value,
                    ReassessmentStatus.IN_PROGRESS.value,
                ),
            ).fetchall()

            updated_tasks: list[ReassessmentTask] = []
            now_iso = utc_now().isoformat()
            for row in task_rows:
                if result.outcome in {
                    VerificationOutcome.VERIFIED,
                    VerificationOutcome.REJECTED,
                }:
                    conn.execute(
                        """
                        UPDATE reassessment_tasks
                        SET status = ?, resulting_verification_id = ?, completed_at = ?
                        WHERE task_id = ?
                        """,
                        (
                            ReassessmentStatus.COMPLETED.value,
                            result.verification_id,
                            now_iso,
                            row["task_id"],
                        ),
                    )
                    self._store._append_audit_event(
                        conn,
                        AuditEvent(
                            experiment_id=result.experiment_id,
                            asset_id=result.asset_id,
                            entity_type="reassessment_task",
                            entity_id=row["task_id"],
                            event_type="REASSESSMENT_COMPLETED",
                            policy_version=result.policy_version,
                            details={
                                "claim_id": claim_id,
                                "verification_id": result.verification_id,
                                "outcome": result.outcome.value,
                            },
                        ),
                    )
                elif result.outcome == VerificationOutcome.INCONCLUSIVE:
                    conn.execute(
                        "UPDATE reassessment_tasks SET status = ? WHERE task_id = ?",
                        (ReassessmentStatus.IN_PROGRESS.value, row["task_id"]),
                    )

                refreshed = conn.execute(
                    "SELECT * FROM reassessment_tasks WHERE task_id = ?",
                    (row["task_id"],),
                ).fetchone()
                updated_tasks.append(self._row_to_task(refreshed))

        return result, updated_tasks

    def list_state_change_events(self, asset_id: str) -> list[StateChangeEvent]:
        """List all StateChangeEvents for an asset in chronological order."""
        with self._store._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM state_change_events WHERE asset_id = ? ORDER BY occurred_at ASC",
                (asset_id,),
            ).fetchall()
        try:
            return [
                StateChangeEvent(
                    change_event_id=r["change_event_id"],
                    asset_id=r["asset_id"],
                    previous_state_version_id=r["previous_state_version_id"],
                    new_state_version_id=r["new_state_version_id"],
                    change_kind=StateChangeKind(r["change_kind"]),
                    reason=r["reason"],
                    property_diffs=tuple(
                        PropertyDiff.model_validate(item)
                        for item in json.loads(r["property_diffs_json"])
                    ),
                    affected_evidence_ids=tuple(
                        json.loads(r["affected_evidence_ids_json"])
                    ),
                    invalidated_claim_ids=tuple(
                        json.loads(r["invalidated_claim_ids_json"])
                    ),
                    reassessment_task_ids=tuple(
                        json.loads(r["reassessment_task_ids_json"])
                    ),
                    occurred_at=datetime.fromisoformat(r["occurred_at"]),
                )
                for r in rows
            ]
        except (json.JSONDecodeError, ValueError) as exc:
            raise StorageError(f"Corrupted state_change_event row: {exc}") from exc

    def list_reassessment_tasks(
        self,
        asset_id: str,
        status: ReassessmentStatus | None = None,
    ) -> list[ReassessmentTask]:
        """List ReassessmentTasks for an asset, optionally filtered by status."""
        with self._store._connect() as conn:
            if status is None:
                rows = conn.execute(
                    "SELECT * FROM reassessment_tasks WHERE asset_id = ? ORDER BY created_at ASC",
                    (asset_id,),
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT * FROM reassessment_tasks WHERE asset_id = ? AND status = ? ORDER BY created_at ASC",
                    (asset_id, status.value),
                ).fetchall()
        return [self._row_to_task(row) for row in rows]

    def list_evidence_dependencies(self, evidence_id: str) -> list[PropertyDependency]:
        """List explicit PropertyDependency records for an EvidenceItem."""
        with self._store._connect() as conn:
            return list(self._load_evidence_deps(conn, evidence_id))

    def list_claim_dependencies(self, claim_id: str) -> list[EvidenceClaimDependency]:
        """List explicit EvidenceClaimDependency records for a Claim."""
        with self._store._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM claim_evidence_dependencies WHERE claim_id = ? ORDER BY created_at ASC",
                (claim_id,),
            ).fetchall()
        try:
            return [
                EvidenceClaimDependency(
                    claim_id=r["claim_id"],
                    evidence_id=r["evidence_id"],
                    dependency_role=r["dependency_role"],
                    property_patterns=tuple(json.loads(r["property_patterns_json"])),
                    created_at=datetime.fromisoformat(r["created_at"]),
                )
                for r in rows
            ]
        except (json.JSONDecodeError, ValueError) as exc:
            raise StorageError(f"Corrupted claim_evidence_dependencies row: {exc}") from exc

    def _compute_unchanged_evidence_ids(self, asset_id: str) -> set[str]:
        """Identify VALID prior-state evidence whose explicit property dependencies did not change."""
        with self._store._connect() as conn:
            state_rows = conn.execute(
                "SELECT * FROM asset_state_versions WHERE asset_id = ?", (asset_id,)
            ).fetchall()
            states_by_id = {
                r["state_version_id"]: self._store._row_to_asset_state(r) for r in state_rows
            }
            active_states = [s for s in states_by_id.values() if s.is_active]
            if not active_states:
                return set()
            active_state = active_states[0]

            ev_rows = conn.execute(
                "SELECT evidence_id, asset_state_version_id FROM evidence_items WHERE asset_id = ? AND status = ?",
                (asset_id, EvidenceStatus.VALID.value),
            ).fetchall()
            unchanged: set[str] = set()
            for row in ev_rows:
                ev_id = row["evidence_id"]
                origin_state = states_by_id.get(row["asset_state_version_id"])
                if origin_state is None:
                    continue
                if origin_state.state_version_id == active_state.state_version_id:
                    unchanged.add(ev_id)
                    continue
                deps = self._load_evidence_deps(conn, ev_id)
                if not deps:
                    continue
                diffs = compute_property_diffs(origin_state.components, active_state.components)
                if not any(
                    dependency_matches_diff(dep, diff) for dep in deps for diff in diffs
                ):
                    unchanged.add(ev_id)
            return unchanged

    @staticmethod
    def _load_evidence_deps(
        conn: sqlite3.Connection, evidence_id: str
    ) -> tuple[PropertyDependency, ...]:
        rows = conn.execute(
            "SELECT property_pattern, match_mode FROM evidence_property_dependencies WHERE evidence_id = ?",
            (evidence_id,),
        ).fetchall()
        return tuple(
            PropertyDependency(
                property_pattern=r["property_pattern"],
                match_mode=DependencyMatchMode(r["match_mode"]),
            )
            for r in rows
        )

    @staticmethod
    def _load_claim_deps(
        conn: sqlite3.Connection,
        claim_id: str,
        supporting_evidence_ids: Sequence[str],
    ) -> tuple[EvidenceClaimDependency, ...]:
        rows = conn.execute(
            "SELECT * FROM claim_evidence_dependencies WHERE claim_id = ?",
            (claim_id,),
        ).fetchall()
        by_ev: dict[str, EvidenceClaimDependency] = {}
        for r in rows:
            by_ev[r["evidence_id"]] = EvidenceClaimDependency(
                claim_id=r["claim_id"],
                evidence_id=r["evidence_id"],
                dependency_role=r["dependency_role"],
                property_patterns=tuple(json.loads(r["property_patterns_json"])),
                created_at=datetime.fromisoformat(r["created_at"]),
            )
        for ev_id in supporting_evidence_ids:
            if ev_id not in by_ev:
                by_ev[ev_id] = EvidenceClaimDependency(
                    claim_id=claim_id,
                    evidence_id=ev_id,
                    dependency_role="SUPPORTING",
                    property_patterns=(),
                )
        return tuple(by_ev.values())

    @staticmethod
    def _insert_state_change_event(
        conn: sqlite3.Connection, event: StateChangeEvent
    ) -> None:
        conn.execute(
            """
            INSERT INTO state_change_events (
                change_event_id, asset_id, previous_state_version_id,
                new_state_version_id, change_kind, reason, property_diffs_json,
                affected_evidence_ids_json, invalidated_claim_ids_json,
                reassessment_task_ids_json, occurred_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                event.change_event_id,
                event.asset_id,
                event.previous_state_version_id,
                event.new_state_version_id,
                event.change_kind.value,
                event.reason,
                json.dumps([d.model_dump() for d in event.property_diffs]),
                json.dumps(list(event.affected_evidence_ids)),
                json.dumps(list(event.invalidated_claim_ids)),
                json.dumps(list(event.reassessment_task_ids)),
                event.occurred_at.isoformat(),
            ),
        )

    @staticmethod
    def _row_to_task(row: sqlite3.Row) -> ReassessmentTask:
        try:
            return ReassessmentTask(
                task_id=row["task_id"],
                claim_id=row["claim_id"],
                asset_id=row["asset_id"],
                target_state_version_id=row["target_state_version_id"],
                state_change_event_id=row["state_change_event_id"],
                reason=row["reason"],
                affected_property_keys=tuple(
                    json.loads(row["affected_property_keys_json"])
                ),
                required_evidence_categories=tuple(
                    json.loads(row["required_evidence_categories_json"])
                ),
                status=ReassessmentStatus(row["status"]),
                resulting_verification_id=row["resulting_verification_id"],
                created_at=datetime.fromisoformat(row["created_at"]),
                completed_at=(
                    datetime.fromisoformat(row["completed_at"])
                    if row["completed_at"]
                    else None
                ),
            )
        except (json.JSONDecodeError, ValueError) as exc:
            raise StorageError(f"Corrupted reassessment_task row: {exc}") from exc
