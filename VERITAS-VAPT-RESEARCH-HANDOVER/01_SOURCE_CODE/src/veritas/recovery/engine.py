"""Dependency-aware, policy-preserving recovery engine for VERITAS-VAPT."""

from __future__ import annotations

import json
import logging
import sqlite3
from collections.abc import Callable
from datetime import datetime

from veritas.recovery.models import (
    ApprovalStatus,
    AssessmentTask,
    AssessmentTaskStatus,
    FailureCategory,
    RecoveryAction,
    RecoveryAttempt,
    RecoveryEligibility,
    RecoveryEvent,
    RecoveryMetrics,
    RecoveryOutcome,
)
from veritas.recovery.rules import (
    ALLOWED_BOUNDED_ACTIONS,
    classify_eligibility,
    compute_recovery_metrics,
    evaluate_recovery_policy,
    find_transitive_dependent_tasks,
)
from veritas_vapt.errors import NotFoundError, ScopePolicyError, StorageError
from veritas_vapt.models import (
    AssetStateVersion,
    AuditEvent,
    ClaimStatus,
    EvidenceStatus,
    PolicyVersionRecord,
    utc_now,
)
from veritas_vapt.storage import VeritasStore

logger = logging.getLogger("veritas.recovery.engine")

TaskExecutor = Callable[[AssessmentTask, AssetStateVersion], bool]


class RecoveryEngine:
    """Recover from incomplete or failed tasks deterministically without bypassing policy."""

    def __init__(self, store: VeritasStore) -> None:
        self._store = store

    def register_task(self, task: AssessmentTask) -> AssessmentTask:
        """Persist an assessment task node in SQLite."""
        with self._store._connect() as conn:
            self._store._require_row(conn, "experiments", "experiment_id", task.experiment_id)
            self._store._require_row(conn, "assets", "asset_id", task.asset_id)
            self._store._require_row(
                conn, "asset_state_versions", "state_version_id", task.asset_state_version_id
            )
            self._store._require_row(conn, "policy_versions", "policy_version", task.policy_version)
            if task.claim_id is not None:
                self._store._require_row(conn, "claims", "claim_id", task.claim_id)
            self._store._ensure_unique_pk(conn, "assessment_tasks", "task_id", task.task_id)

            conn.execute(
                """
                INSERT INTO assessment_tasks (
                    task_id, experiment_id, asset_id, asset_state_version_id,
                    claim_id, tool_name, action_type, target_host, status,
                    retry_count, max_retries, policy_version, created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    task.task_id,
                    task.experiment_id,
                    task.asset_id,
                    task.asset_state_version_id,
                    task.claim_id,
                    task.tool_name,
                    task.action_type,
                    task.target_host.strip().lower(),
                    task.status.value,
                    task.retry_count,
                    task.max_retries,
                    task.policy_version,
                    task.created_at.isoformat(),
                    task.updated_at.isoformat(),
                ),
            )
        return task

    def register_task_dependency(self, task_id: str, depends_on_task_id: str) -> None:
        """Register a directed dependency (task_id depends on depends_on_task_id) with cycle check."""
        if task_id == depends_on_task_id:
            raise StorageError("A task cannot depend on itself.")

        with self._store._connect() as conn:
            self._store._require_row(conn, "assessment_tasks", "task_id", task_id)
            self._store._require_row(conn, "assessment_tasks", "task_id", depends_on_task_id)

            dep_rows = conn.execute(
                "SELECT task_id, depends_on_task_id FROM task_dependencies"
            ).fetchall()
            reverse_edges: dict[str, list[str]] = {}
            for r in dep_rows:
                reverse_edges.setdefault(r["depends_on_task_id"], []).append(r["task_id"])

            # If depends_on_task_id transitively depends on task_id, adding this edge forms a cycle.
            downstream = find_transitive_dependent_tasks(task_id, reverse_edges)
            if depends_on_task_id in downstream:
                raise StorageError(
                    f"Cyclic task dependency rejected: '{depends_on_task_id}' already depends on '{task_id}'."
                )

            conn.execute(
                "INSERT OR IGNORE INTO task_dependencies (task_id, depends_on_task_id) VALUES (?, ?)",
                (task_id, depends_on_task_id),
            )

    def handle_failed_task(
        self,
        task_id: str,
        failure_category: FailureCategory,
        failure_detail: str,
        failed_precondition: str,
    ) -> RecoveryEvent:
        """Execute all 9 recovery analysis steps and record the RecoveryEvent."""
        if not failure_detail.strip() or not failed_precondition.strip():
            raise StorageError("failure_detail and failed_precondition must be non-empty.")

        with self._store._connect() as conn:
            task = self._load_task(conn, task_id)
            asset_row = self._store._require_row(conn, "assets", "asset_id", task.asset_id)
            target_scope = self._store.get_target(asset_row["target_id"])
            policy_row = self._store._require_row(
                conn, "policy_versions", "policy_version", task.policy_version
            )
            policy_record = PolicyVersionRecord(
                policy_version=policy_row["policy_version"],
                description=policy_row["description"],
                rules=json.loads(policy_row["rules_json"]),
                rules_hash=policy_row["rules_hash"],
                created_at=datetime.fromisoformat(policy_row["created_at"]),
            )

            state_rows = conn.execute(
                "SELECT * FROM asset_state_versions WHERE asset_id = ?", (task.asset_id,)
            ).fetchall()
            active_states = [
                self._store._row_to_asset_state(r) for r in state_rows if bool(r["is_active"])
            ]
            active_state = active_states[0] if active_states else None

            # Step 3: Identify transitive dependent tasks.
            dep_rows = conn.execute(
                "SELECT task_id, depends_on_task_id FROM task_dependencies"
            ).fetchall()
            reverse_edges: dict[str, list[str]] = {}
            for r in dep_rows:
                reverse_edges.setdefault(r["depends_on_task_id"], []).append(r["task_id"])
            dependent_task_ids = find_transitive_dependent_tasks(task_id, reverse_edges)

            # Step 4: Check whether relevant evidence has become stale.
            stale_evidence_ids = self._find_stale_evidence(
                conn, task.asset_id, task.claim_id, active_state
            )

            # Steps 5, 6, 7: Eligibility, reassessment permission, recommendation, policy checks.
            eligibility = classify_eligibility(failure_category)
            reassessment_permitted, recommendation, policy_decision = evaluate_recovery_policy(
                task=task,
                failure_category=failure_category,
                target_scope=target_scope,
                policy_record=policy_record,
                stale_evidence_ids=stale_evidence_ids,
                has_active_state=active_state is not None,
            )

            # Step 8 & 9: Approval status & initial recorded outcome.
            if not policy_decision.permitted:
                approval_status = ApprovalStatus.NOT_REQUIRED
                outcome = (
                    RecoveryOutcome.DEFERRED_INCONCLUSIVE
                    if recommendation == RecoveryAction.MARK_INCONCLUSIVE
                    else RecoveryOutcome.BLOCKED_BY_POLICY
                )
                task_status = (
                    AssessmentTaskStatus.FAILED
                    if recommendation == RecoveryAction.MARK_INCONCLUSIVE
                    else AssessmentTaskStatus.BLOCKED_BY_POLICY
                )
            elif policy_decision.requires_human_approval:
                approval_status = ApprovalStatus.PENDING_APPROVAL
                outcome = RecoveryOutcome.AWAITING_HUMAN_APPROVAL
                task_status = AssessmentTaskStatus.FAILED
            else:
                approval_status = ApprovalStatus.NOT_REQUIRED
                outcome = RecoveryOutcome.PENDING_EXECUTION
                task_status = AssessmentTaskStatus.FAILED

            now = utc_now()
            now_iso = now.isoformat()
            # Step 1: Record task failure & block dependent tasks.
            conn.execute(
                "UPDATE assessment_tasks SET status = ?, updated_at = ? WHERE task_id = ?",
                (task_status.value, now_iso, task_id),
            )
            for dep_tid in dependent_task_ids:
                conn.execute(
                    """
                    UPDATE assessment_tasks
                    SET status = ?, updated_at = ?
                    WHERE task_id = ? AND status IN (?, ?, ?)
                    """,
                    (
                        AssessmentTaskStatus.BLOCKED_BY_DEPENDENCY.value,
                        now_iso,
                        dep_tid,
                        AssessmentTaskStatus.PENDING.value,
                        AssessmentTaskStatus.RUNNING.value,
                        AssessmentTaskStatus.RECOVERED.value,
                    ),
                )

            # Never treat a failed operation as proof of a vulnerability.
            if task.claim_id is not None:
                claim_row = conn.execute(
                    "SELECT verification_status FROM claims WHERE claim_id = ?",
                    (task.claim_id,),
                ).fetchone()
                if claim_row is not None and claim_row["verification_status"] == ClaimStatus.UNVERIFIED.value:
                    conn.execute(
                        "UPDATE claims SET verification_status = ?, updated_at = ? WHERE claim_id = ?",
                        (ClaimStatus.INCONCLUSIVE.value, now_iso, task.claim_id),
                    )

            event = RecoveryEvent(
                task_id=task.task_id,
                experiment_id=task.experiment_id,
                asset_id=task.asset_id,
                asset_state_version_id=(
                    active_state.state_version_id
                    if active_state is not None
                    else task.asset_state_version_id
                ),
                claim_id=task.claim_id,
                policy_version=task.policy_version,
                failure_category=failure_category,
                failure_detail=failure_detail,
                failed_precondition=failed_precondition,
                dependent_task_ids=dependent_task_ids,
                stale_evidence_ids=stale_evidence_ids,
                eligibility=eligibility,
                reassessment_permitted=reassessment_permitted,
                recommendation=recommendation,
                policy_passed=policy_decision.permitted,
                policy_rationale=policy_decision.reason,
                requires_human_approval=policy_decision.requires_human_approval,
                approval_status=approval_status,
                outcome=outcome,
                created_at=now,
                updated_at=now,
            )
            conn.execute(
                """
                INSERT INTO recovery_events (
                    recovery_event_id, task_id, experiment_id, asset_id,
                    asset_state_version_id, claim_id, policy_version,
                    failure_category, failure_detail, failed_precondition,
                    dependent_task_ids_json, stale_evidence_ids_json, eligibility,
                    reassessment_permitted, recommendation, policy_passed,
                    policy_rationale, requires_human_approval, approval_status,
                    approved_by, approval_notes, outcome, created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    event.recovery_event_id,
                    event.task_id,
                    event.experiment_id,
                    event.asset_id,
                    event.asset_state_version_id,
                    event.claim_id,
                    event.policy_version,
                    event.failure_category.value,
                    event.failure_detail,
                    event.failed_precondition,
                    json.dumps(list(event.dependent_task_ids)),
                    json.dumps(list(event.stale_evidence_ids)),
                    event.eligibility.value,
                    int(event.reassessment_permitted),
                    event.recommendation.value,
                    int(event.policy_passed),
                    event.policy_rationale,
                    int(event.requires_human_approval),
                    event.approval_status.value,
                    event.approved_by,
                    event.approval_notes,
                    event.outcome.value,
                    event.created_at.isoformat(),
                    event.updated_at.isoformat(),
                ),
            )
            self._store._append_audit_event(
                conn,
                AuditEvent(
                    experiment_id=event.experiment_id,
                    asset_id=event.asset_id,
                    entity_type="recovery_event",
                    entity_id=event.recovery_event_id,
                    event_type="TASK_FAILURE_ANALYZED",
                    policy_version=event.policy_version,
                    details={
                        "task_id": event.task_id,
                        "failure_category": event.failure_category.value,
                        "eligibility": event.eligibility.value,
                        "recommendation": event.recommendation.value,
                        "outcome": event.outcome.value,
                        "dependent_tasks": list(event.dependent_task_ids),
                    },
                ),
            )
        return event

    def submit_human_approval(
        self,
        recovery_event_id: str,
        approved_by: str,
        approved: bool,
        notes: str = "",
    ) -> RecoveryEvent:
        """Record a human approval or denial decision for a pending RecoveryEvent."""
        if not approved_by.strip():
            raise StorageError("approved_by must be non-empty.")

        with self._store._connect() as conn:
            event = self._load_recovery_event(conn, recovery_event_id)
            if event.approval_status != ApprovalStatus.PENDING_APPROVAL:
                raise StorageError(
                    f"RecoveryEvent '{recovery_event_id}' is not awaiting approval "
                    f"(status: {event.approval_status.value})."
                )

            now_iso = utc_now().isoformat()
            if approved:
                new_approval = ApprovalStatus.APPROVED
                new_outcome = RecoveryOutcome.PENDING_EXECUTION
                permitted = True
                aud_type = "RECOVERY_APPROVAL_GRANTED"
            else:
                new_approval = ApprovalStatus.DENIED
                new_outcome = RecoveryOutcome.BLOCKED_BY_POLICY
                permitted = False
                aud_type = "RECOVERY_APPROVAL_DENIED"
                conn.execute(
                    "UPDATE assessment_tasks SET status = ?, updated_at = ? WHERE task_id = ?",
                    (AssessmentTaskStatus.BLOCKED_BY_POLICY.value, now_iso, event.task_id),
                )

            conn.execute(
                """
                UPDATE recovery_events
                SET approval_status = ?, approved_by = ?, approval_notes = ?,
                    reassessment_permitted = ?, outcome = ?, updated_at = ?
                WHERE recovery_event_id = ?
                """,
                (
                    new_approval.value,
                    approved_by.strip(),
                    notes,
                    int(permitted),
                    new_outcome.value,
                    now_iso,
                    recovery_event_id,
                ),
            )
            self._store._append_audit_event(
                conn,
                AuditEvent(
                    experiment_id=event.experiment_id,
                    asset_id=event.asset_id,
                    entity_type="recovery_event",
                    entity_id=recovery_event_id,
                    event_type=aud_type,
                    policy_version=event.policy_version,
                    details={"approved_by": approved_by.strip(), "approved": approved, "notes": notes},
                ),
            )
            return self._load_recovery_event(conn, recovery_event_id)

    def execute_recovery_attempt(
        self,
        recovery_event_id: str,
        executor: TaskExecutor,
        requested_tool_name: str | None = None,
        requested_action_type: str | None = None,
        requested_target_host: str | None = None,
    ) -> tuple[RecoveryEvent, RecoveryAttempt]:
        """Execute a bounded recovery attempt strictly adhering to policy and scope guards."""
        with self._store._connect() as conn:
            event = self._load_recovery_event(conn, recovery_event_id)
            task = self._load_task(conn, event.task_id)
            asset_row = self._store._require_row(conn, "assets", "asset_id", task.asset_id)
            target_scope = self._store.get_target(asset_row["target_id"])

            active_state_row = conn.execute(
                "SELECT * FROM asset_state_versions WHERE asset_id = ? AND is_active = 1",
                (task.asset_id,),
            ).fetchone()
            if active_state_row is None:
                raise NotFoundError(f"No active state version for asset '{task.asset_id}'.")
            active_state = self._store._row_to_asset_state(active_state_row)

            prior_attempts = conn.execute(
                "SELECT COUNT(*) FROM recovery_attempts WHERE recovery_event_id = ?",
                (recovery_event_id,),
            ).fetchone()[0]
            attempt_no = int(prior_attempts) + 1

            eff_tool = requested_tool_name or task.tool_name
            eff_action = requested_action_type or task.action_type
            eff_host = (requested_target_host or task.target_host).strip().lower()

            block_reason: str | None = None
            if not event.reassessment_permitted or not event.policy_passed or event.outcome == RecoveryOutcome.BLOCKED_BY_POLICY:
                block_reason = "Recovery is denied by policy and cannot be executed."
            elif event.requires_human_approval and event.approval_status != ApprovalStatus.APPROVED:
                block_reason = "Human approval is required before executing this recovery."
            elif eff_tool != task.tool_name:
                block_reason = (
                    f"Tool substitution blocked: cannot retry '{task.tool_name}' using '{eff_tool}'."
                )
            elif eff_action not in ALLOWED_BOUNDED_ACTIONS or eff_action != task.action_type:
                block_reason = (
                    f"Unsafe or mismatched action_type '{eff_action}' blocked by policy."
                )
            elif eff_host != task.target_host or eff_host not in set(target_scope.allowed_hosts):
                block_reason = (
                    f"Target scope expansion blocked: host '{eff_host}' is not permitted."
                )
            elif (
                task.retry_count >= task.max_retries
                and event.approval_status != ApprovalStatus.APPROVED
            ):
                block_reason = "Retry budget exhausted without human override approval."

            if block_reason is not None:
                attempt = RecoveryAttempt(
                    recovery_event_id=recovery_event_id,
                    attempt_number=attempt_no,
                    tool_name=eff_tool,
                    action_type=eff_action,
                    target_host=eff_host,
                    status="BLOCKED_BY_POLICY",
                    error_detail=block_reason,
                )
                self._insert_attempt(conn, attempt)
                self._store._append_audit_event(
                    conn,
                    AuditEvent(
                        experiment_id=event.experiment_id,
                        asset_id=event.asset_id,
                        entity_type="recovery_attempt",
                        entity_id=attempt.attempt_id,
                        event_type="RECOVERY_ATTEMPT_BLOCKED",
                        policy_version=event.policy_version,
                        details={"reason": block_reason, "tool": eff_tool, "host": eff_host},
                    ),
                )

        if block_reason is not None:
            raise ScopePolicyError(block_reason)

        # Execute bounded callable outside transaction lock, then record exact outcome.
        exec_error: str | None = None
        succeeded = False
        try:
            succeeded = bool(executor(task, active_state))
            if not succeeded:
                exec_error = "Bounded recovery executor returned False."
        except Exception as exc:
            succeeded = False
            exec_error = f"{type(exc).__name__}: {exc}"

        with self._store._connect() as conn:
            now_iso = utc_now().isoformat()
            new_retry_count = task.retry_count + 1
            if succeeded:
                attempt = RecoveryAttempt(
                    recovery_event_id=recovery_event_id,
                    attempt_number=attempt_no,
                    tool_name=eff_tool,
                    action_type=eff_action,
                    target_host=eff_host,
                    status="SUCCEEDED",
                )
                self._insert_attempt(conn, attempt)
                conn.execute(
                    """
                    UPDATE assessment_tasks
                    SET status = ?, retry_count = ?, asset_state_version_id = ?, updated_at = ?
                    WHERE task_id = ?
                    """,
                    (
                        AssessmentTaskStatus.RECOVERED.value,
                        new_retry_count,
                        active_state.state_version_id,
                        now_iso,
                        task.task_id,
                    ),
                )
                conn.execute(
                    "UPDATE recovery_events SET outcome = ?, updated_at = ? WHERE recovery_event_id = ?",
                    (RecoveryOutcome.RECOVERED.value, now_iso, recovery_event_id),
                )
                self._unblock_satisfied_dependents(conn, event.dependent_task_ids, now_iso)
                self._store._append_audit_event(
                    conn,
                    AuditEvent(
                        experiment_id=event.experiment_id,
                        asset_id=event.asset_id,
                        entity_type="recovery_event",
                        entity_id=recovery_event_id,
                        event_type="RECOVERY_SUCCEEDED",
                        policy_version=event.policy_version,
                        details={"attempt_id": attempt.attempt_id, "retry_count": new_retry_count},
                    ),
                )
            else:
                attempt = RecoveryAttempt(
                    recovery_event_id=recovery_event_id,
                    attempt_number=attempt_no,
                    tool_name=eff_tool,
                    action_type=eff_action,
                    target_host=eff_host,
                    status="FAILED",
                    error_detail=exec_error,
                )
                self._insert_attempt(conn, attempt)
                conn.execute(
                    "UPDATE assessment_tasks SET status = ?, retry_count = ?, updated_at = ? WHERE task_id = ?",
                    (AssessmentTaskStatus.FAILED.value, new_retry_count, now_iso, task.task_id),
                )
                conn.execute(
                    "UPDATE recovery_events SET outcome = ?, updated_at = ? WHERE recovery_event_id = ?",
                    (RecoveryOutcome.RECOVERY_FAILED.value, now_iso, recovery_event_id),
                )
                self._store._append_audit_event(
                    conn,
                    AuditEvent(
                        experiment_id=event.experiment_id,
                        asset_id=event.asset_id,
                        entity_type="recovery_event",
                        entity_id=recovery_event_id,
                        event_type="RECOVERY_FAILED",
                        policy_version=event.policy_version,
                        details={"attempt_id": attempt.attempt_id, "error": exec_error},
                    ),
                )

            return self._load_recovery_event(conn, recovery_event_id), attempt

    def compute_metrics(
        self,
        experiment_id: str | None = None,
        asset_id: str | None = None,
    ) -> RecoveryMetrics:
        """Measure recovery success strictly over predefined eligible recovery events."""
        events = self.list_recovery_events(experiment_id=experiment_id, asset_id=asset_id)
        return compute_recovery_metrics(events)

    def get_task(self, task_id: str) -> AssessmentTask:
        """Fetch an AssessmentTask by ID."""
        with self._store._connect() as conn:
            return self._load_task(conn, task_id)

    def list_tasks(self, experiment_id: str) -> list[AssessmentTask]:
        """List all AssessmentTasks for an experiment."""
        with self._store._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM assessment_tasks WHERE experiment_id = ? ORDER BY created_at ASC",
                (experiment_id,),
            ).fetchall()
        return [self._row_to_task(r) for r in rows]

    def list_recovery_events(
        self,
        experiment_id: str | None = None,
        asset_id: str | None = None,
    ) -> list[RecoveryEvent]:
        """List persisted RecoveryEvents filtered optionally by experiment or asset."""
        clauses: list[str] = []
        params: list[str] = []
        if experiment_id is not None:
            clauses.append("experiment_id = ?")
            params.append(experiment_id)
        if asset_id is not None:
            clauses.append("asset_id = ?")
            params.append(asset_id)
        where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        with self._store._connect() as conn:
            rows = conn.execute(
                f"SELECT * FROM recovery_events {where_sql} ORDER BY created_at ASC",
                tuple(params),
            ).fetchall()
        return [self._row_to_recovery_event(r) for r in rows]

    def list_recovery_attempts(self, recovery_event_id: str) -> list[RecoveryAttempt]:
        """List all immutable RecoveryAttempts for a RecoveryEvent."""
        with self._store._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM recovery_attempts WHERE recovery_event_id = ? ORDER BY attempt_number ASC",
                (recovery_event_id,),
            ).fetchall()
        return [
            RecoveryAttempt(
                attempt_id=r["attempt_id"],
                recovery_event_id=r["recovery_event_id"],
                attempt_number=r["attempt_number"],
                tool_name=r["tool_name"],
                action_type=r["action_type"],
                target_host=r["target_host"],
                status=r["status"],
                error_detail=r["error_detail"],
                recorded_at=datetime.fromisoformat(r["recorded_at"]),
            )
            for r in rows
        ]

    @staticmethod
    def _find_stale_evidence(
        conn: sqlite3.Connection,
        asset_id: str,
        claim_id: str | None,
        active_state: AssetStateVersion | None,
    ) -> tuple[str, ...]:
        if claim_id is not None:
            rows = conn.execute(
                """
                SELECT e.evidence_id, e.status, e.asset_state_version_id
                FROM evidence_items e
                JOIN claim_evidence_links l ON e.evidence_id = l.evidence_id
                WHERE l.claim_id = ?
                """,
                (claim_id,),
            ).fetchall()
        else:
            rows = conn.execute(
                "SELECT evidence_id, status, asset_state_version_id FROM evidence_items WHERE asset_id = ?",
                (asset_id,),
            ).fetchall()

        stale_ids: list[str] = []
        for r in rows:
            if r["status"] != EvidenceStatus.VALID.value:
                stale_ids.append(r["evidence_id"])
            elif active_state is not None and r["asset_state_version_id"] != active_state.state_version_id:
                stale_ids.append(r["evidence_id"])
        return tuple(sorted(set(stale_ids)))

    @staticmethod
    def _unblock_satisfied_dependents(
        conn: sqlite3.Connection,
        dependent_task_ids: tuple[str, ...],
        now_iso: str,
    ) -> None:
        done_statuses = {
            AssessmentTaskStatus.SUCCEEDED.value,
            AssessmentTaskStatus.RECOVERED.value,
        }
        for dep_tid in dependent_task_ids:
            row = conn.execute(
                "SELECT status FROM assessment_tasks WHERE task_id = ?", (dep_tid,)
            ).fetchone()
            if row is None or row["status"] != AssessmentTaskStatus.BLOCKED_BY_DEPENDENCY.value:
                continue
            upstream_rows = conn.execute(
                """
                SELECT t.status
                FROM task_dependencies d
                JOIN assessment_tasks t ON d.depends_on_task_id = t.task_id
                WHERE d.task_id = ?
                """,
                (dep_tid,),
            ).fetchall()
            if all(ur["status"] in done_statuses for ur in upstream_rows):
                conn.execute(
                    "UPDATE assessment_tasks SET status = ?, updated_at = ? WHERE task_id = ?",
                    (AssessmentTaskStatus.PENDING.value, now_iso, dep_tid),
                )

    @staticmethod
    def _insert_attempt(conn: sqlite3.Connection, attempt: RecoveryAttempt) -> None:
        conn.execute(
            """
            INSERT INTO recovery_attempts (
                attempt_id, recovery_event_id, attempt_number, tool_name,
                action_type, target_host, status, error_detail, recorded_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                attempt.attempt_id,
                attempt.recovery_event_id,
                attempt.attempt_number,
                attempt.tool_name,
                attempt.action_type,
                attempt.target_host,
                attempt.status,
                attempt.error_detail,
                attempt.recorded_at.isoformat(),
            ),
        )

    def _load_task(self, conn: sqlite3.Connection, task_id: str) -> AssessmentTask:
        row = self._store._require_row(conn, "assessment_tasks", "task_id", task_id)
        return self._row_to_task(row)

    @staticmethod
    def _row_to_task(row: sqlite3.Row) -> AssessmentTask:
        try:
            return AssessmentTask(
                task_id=row["task_id"],
                experiment_id=row["experiment_id"],
                asset_id=row["asset_id"],
                asset_state_version_id=row["asset_state_version_id"],
                claim_id=row["claim_id"],
                tool_name=row["tool_name"],
                action_type=row["action_type"],
                target_host=row["target_host"],
                status=AssessmentTaskStatus(row["status"]),
                retry_count=row["retry_count"],
                max_retries=row["max_retries"],
                policy_version=row["policy_version"],
                created_at=datetime.fromisoformat(row["created_at"]),
                updated_at=datetime.fromisoformat(row["updated_at"]),
            )
        except ValueError as exc:
            raise StorageError(f"Corrupted assessment_task row: {exc}") from exc

    def _load_recovery_event(
        self, conn: sqlite3.Connection, recovery_event_id: str
    ) -> RecoveryEvent:
        row = self._store._require_row(
            conn, "recovery_events", "recovery_event_id", recovery_event_id
        )
        return self._row_to_recovery_event(row)

    @staticmethod
    def _row_to_recovery_event(row: sqlite3.Row) -> RecoveryEvent:
        try:
            return RecoveryEvent(
                recovery_event_id=row["recovery_event_id"],
                task_id=row["task_id"],
                experiment_id=row["experiment_id"],
                asset_id=row["asset_id"],
                asset_state_version_id=row["asset_state_version_id"],
                claim_id=row["claim_id"],
                policy_version=row["policy_version"],
                failure_category=FailureCategory(row["failure_category"]),
                failure_detail=row["failure_detail"],
                failed_precondition=row["failed_precondition"],
                dependent_task_ids=tuple(json.loads(row["dependent_task_ids_json"])),
                stale_evidence_ids=tuple(json.loads(row["stale_evidence_ids_json"])),
                eligibility=RecoveryEligibility(row["eligibility"]),
                reassessment_permitted=bool(row["reassessment_permitted"]),
                recommendation=RecoveryAction(row["recommendation"]),
                policy_passed=bool(row["policy_passed"]),
                policy_rationale=row["policy_rationale"],
                requires_human_approval=bool(row["requires_human_approval"]),
                approval_status=ApprovalStatus(row["approval_status"]),
                approved_by=row["approved_by"],
                approval_notes=row["approval_notes"],
                outcome=RecoveryOutcome(row["outcome"]),
                created_at=datetime.fromisoformat(row["created_at"]),
                updated_at=datetime.fromisoformat(row["updated_at"]),
            )
        except (json.JSONDecodeError, ValueError) as exc:
            raise StorageError(f"Corrupted recovery_event row: {exc}") from exc
