"""SQLite persistence layer for VERITAS-VAPT evidence, claims, and epochs."""

from __future__ import annotations

import json
import logging
import sqlite3
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import datetime
from pathlib import Path
from typing import Any

from veritas_vapt.config import PolicySettings
from veritas_vapt.errors import (
    EvidenceIntegrityError,
    NotFoundError,
    ScopePolicyError,
    StorageError,
)
from veritas_vapt.lifecycle import outcome_to_claim_status, verify_claim_deterministically
from veritas_vapt.models import (
    Claim,
    ClaimStatus,
    EvidenceRecord,
    EvidenceStatus,
    Hypothesis,
    HypothesisStatus,
    InvalidationEvent,
    ProvenanceManifest,
    TargetScope,
    TargetStateSnapshot,
    VerificationOutcome,
    VerificationRecord,
    compute_canonical_sha256,
    utc_now,
)

logger = logging.getLogger("veritas_vapt.storage")

_SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS targets (
    target_id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    lab_type TEXT NOT NULL,
    authorized_by TEXT NOT NULL,
    allowed_hosts_json TEXT NOT NULL,
    description TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS state_epochs (
    epoch_id TEXT PRIMARY KEY,
    target_id TEXT NOT NULL,
    state_version INTEGER NOT NULL,
    components_json TEXT NOT NULL,
    state_hash TEXT NOT NULL,
    is_active INTEGER NOT NULL,
    created_at TEXT NOT NULL,
    FOREIGN KEY (target_id) REFERENCES targets (target_id)
);

CREATE TABLE IF NOT EXISTS evidence_records (
    evidence_id TEXT PRIMARY KEY,
    target_id TEXT NOT NULL,
    state_epoch_id TEXT NOT NULL,
    source_tool TEXT NOT NULL,
    observation_type TEXT NOT NULL,
    payload_json TEXT NOT NULL,
    payload_sha256 TEXT NOT NULL,
    status TEXT NOT NULL,
    invalidation_reason TEXT,
    provenance_json TEXT NOT NULL,
    observed_at TEXT NOT NULL,
    FOREIGN KEY (target_id) REFERENCES targets (target_id),
    FOREIGN KEY (state_epoch_id) REFERENCES state_epochs (epoch_id)
);

CREATE TABLE IF NOT EXISTS hypotheses (
    hypothesis_id TEXT PRIMARY KEY,
    target_id TEXT NOT NULL,
    title TEXT NOT NULL,
    cwe_id TEXT,
    rationale TEXT NOT NULL,
    model_confidence REAL,
    status TEXT NOT NULL,
    provenance_json TEXT NOT NULL,
    created_at TEXT NOT NULL,
    FOREIGN KEY (target_id) REFERENCES targets (target_id)
);

CREATE TABLE IF NOT EXISTS claims (
    claim_id TEXT PRIMARY KEY,
    hypothesis_id TEXT NOT NULL,
    target_id TEXT NOT NULL,
    state_epoch_id TEXT NOT NULL,
    predicate TEXT NOT NULL,
    expected_observation_type TEXT NOT NULL,
    status TEXT NOT NULL,
    supporting_evidence_ids_json TEXT NOT NULL,
    provenance_json TEXT NOT NULL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    FOREIGN KEY (hypothesis_id) REFERENCES hypotheses (hypothesis_id),
    FOREIGN KEY (target_id) REFERENCES targets (target_id),
    FOREIGN KEY (state_epoch_id) REFERENCES state_epochs (epoch_id)
);

CREATE TABLE IF NOT EXISTS verification_records (
    verification_id TEXT PRIMARY KEY,
    claim_id TEXT NOT NULL,
    state_epoch_id TEXT NOT NULL,
    verifier_name TEXT NOT NULL,
    verifier_version TEXT NOT NULL,
    outcome TEXT NOT NULL,
    checked_evidence_ids_json TEXT NOT NULL,
    rationale TEXT NOT NULL,
    verified_at TEXT NOT NULL,
    FOREIGN KEY (claim_id) REFERENCES claims (claim_id),
    FOREIGN KEY (state_epoch_id) REFERENCES state_epochs (epoch_id)
);

CREATE TABLE IF NOT EXISTS invalidation_events (
    event_id TEXT PRIMARY KEY,
    target_id TEXT NOT NULL,
    previous_epoch_id TEXT NOT NULL,
    new_epoch_id TEXT NOT NULL,
    reason TEXT NOT NULL,
    invalidated_evidence_ids_json TEXT NOT NULL,
    downgraded_claim_ids_json TEXT NOT NULL,
    occurred_at TEXT NOT NULL,
    FOREIGN KEY (target_id) REFERENCES targets (target_id)
);
"""


class VeritasStore:
    """SQLite-backed store preserving evidence lifecycle and audit history."""

    def __init__(self, db_path: str | Path, policy: PolicySettings | None = None) -> None:
        self._db_path = str(db_path)
        self._policy = policy
        if self._db_path != ":memory:":
            Path(self._db_path).parent.mkdir(parents=True, exist_ok=True)
        self._init_schema()

    @contextmanager
    def _connect(self) -> Iterator[sqlite3.Connection]:
        conn = sqlite3.connect(self._db_path)
        conn.row_factory = sqlite3.Row
        try:
            conn.execute("PRAGMA foreign_keys = ON;")
            yield conn
            conn.commit()
        except sqlite3.Error as exc:
            conn.rollback()
            raise StorageError(f"SQLite error: {exc}") from exc
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()

    def _init_schema(self) -> None:
        with self._connect() as conn:
            conn.executescript(_SCHEMA_SQL)

    def register_target(
        self,
        scope: TargetScope,
        initial_components: dict[str, str] | None = None,
    ) -> tuple[TargetScope, TargetStateSnapshot]:
        """Register an authorized lab target and its initial active state epoch."""
        if self._policy and scope.lab_type not in self._policy.allowed_lab_types:
            raise ScopePolicyError(
                f"Lab type '{scope.lab_type}' is disallowed by policy "
                f"'{self._policy.policy_version}'."
            )

        epoch = TargetStateSnapshot(
            target_id=scope.target_id,
            state_version=1,
            components=initial_components or {},
            is_active=True,
        )
        with self._connect() as conn:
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
            self._insert_epoch(conn, epoch)

        logger.info(
            "Registered target and initial epoch",
            extra={
                "target_id": scope.target_id,
                "epoch_id": epoch.epoch_id,
                "lab_type": scope.lab_type,
            },
        )
        return scope, epoch

    def get_target(self, target_id: str) -> TargetScope:
        """Fetch a registered target by ID."""
        with self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM targets WHERE target_id = ?", (target_id,)
            ).fetchone()
        if row is None:
            raise NotFoundError(f"Target '{target_id}' not found.")
        return TargetScope(
            target_id=row["target_id"],
            name=row["name"],
            lab_type=row["lab_type"],
            authorized_by=row["authorized_by"],
            allowed_hosts=tuple(json.loads(row["allowed_hosts_json"])),
            description=row["description"],
            created_at=datetime.fromisoformat(row["created_at"]),
        )

    def get_active_epoch(self, target_id: str) -> TargetStateSnapshot:
        """Return the active TargetStateSnapshot for a target."""
        with self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM state_epochs WHERE target_id = ? AND is_active = 1",
                (target_id,),
            ).fetchone()
        if row is None:
            raise NotFoundError(f"No active epoch found for target '{target_id}'.")
        return self._row_to_epoch(row)

    def advance_state_epoch(
        self,
        target_id: str,
        new_components: dict[str, str],
        reason: str,
    ) -> tuple[TargetStateSnapshot, InvalidationEvent]:
        """Advance target state epoch and invalidate prior-epoch evidence and claims."""
        if not reason.strip():
            raise StorageError("A non-empty reason is required to advance state epoch.")

        with self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM state_epochs WHERE target_id = ? AND is_active = 1",
                (target_id,),
            ).fetchone()
            if row is None:
                raise NotFoundError(f"No active epoch found for target '{target_id}'.")

            previous_epoch = self._row_to_epoch(row)
            new_hash = compute_canonical_sha256(new_components)
            if new_hash == previous_epoch.state_hash:
                raise StorageError(
                    "Target state components are unchanged; epoch advancement skipped."
                )

            conn.execute(
                "UPDATE state_epochs SET is_active = 0 WHERE epoch_id = ?",
                (previous_epoch.epoch_id,),
            )

            new_epoch = TargetStateSnapshot(
                target_id=target_id,
                state_version=previous_epoch.state_version + 1,
                components=new_components,
                is_active=True,
            )
            self._insert_epoch(conn, new_epoch)

            ev_rows = conn.execute(
                """
                SELECT evidence_id FROM evidence_records
                WHERE target_id = ? AND state_epoch_id = ? AND status = ?
                """,
                (target_id, previous_epoch.epoch_id, EvidenceStatus.VALID.value),
            ).fetchall()
            stale_evidence_ids = tuple(r["evidence_id"] for r in ev_rows)
            if stale_evidence_ids:
                conn.execute(
                    """
                    UPDATE evidence_records
                    SET status = ?, invalidation_reason = ?
                    WHERE target_id = ? AND state_epoch_id = ? AND status = ?
                    """,
                    (
                        EvidenceStatus.STALE.value,
                        reason,
                        target_id,
                        previous_epoch.epoch_id,
                        EvidenceStatus.VALID.value,
                    ),
                )

            claim_rows = conn.execute(
                """
                SELECT claim_id FROM claims
                WHERE target_id = ? AND state_epoch_id = ? AND status IN (?, ?)
                """,
                (
                    target_id,
                    previous_epoch.epoch_id,
                    ClaimStatus.VERIFIED_PRESENT.value,
                    ClaimStatus.REFUTED.value,
                ),
            ).fetchall()
            downgraded_claim_ids = tuple(r["claim_id"] for r in claim_rows)
            if downgraded_claim_ids:
                now_iso = utc_now().isoformat()
                conn.execute(
                    """
                    UPDATE claims
                    SET status = ?, updated_at = ?
                    WHERE target_id = ? AND state_epoch_id = ? AND status IN (?, ?)
                    """,
                    (
                        ClaimStatus.INVALIDATED_STALE.value,
                        now_iso,
                        target_id,
                        previous_epoch.epoch_id,
                        ClaimStatus.VERIFIED_PRESENT.value,
                        ClaimStatus.REFUTED.value,
                    ),
                )

            event = InvalidationEvent(
                target_id=target_id,
                previous_epoch_id=previous_epoch.epoch_id,
                new_epoch_id=new_epoch.epoch_id,
                reason=reason,
                invalidated_evidence_ids=stale_evidence_ids,
                downgraded_claim_ids=downgraded_claim_ids,
            )
            conn.execute(
                """
                INSERT INTO invalidation_events (
                    event_id, target_id, previous_epoch_id, new_epoch_id,
                    reason, invalidated_evidence_ids_json, downgraded_claim_ids_json,
                    occurred_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    event.event_id,
                    event.target_id,
                    event.previous_epoch_id,
                    event.new_epoch_id,
                    event.reason,
                    json.dumps(list(event.invalidated_evidence_ids)),
                    json.dumps(list(event.downgraded_claim_ids)),
                    event.occurred_at.isoformat(),
                ),
            )

        logger.info(
            "Advanced state epoch and propagated invalidation",
            extra={
                "target_id": target_id,
                "previous_epoch_id": previous_epoch.epoch_id,
                "new_epoch_id": new_epoch.epoch_id,
                "stale_evidence_count": len(stale_evidence_ids),
                "downgraded_claim_count": len(downgraded_claim_ids),
            },
        )
        return new_epoch, event

    def record_evidence(self, evidence: EvidenceRecord) -> EvidenceRecord:
        """Persist an immutable EvidenceRecord bound to the active epoch."""
        with self._connect() as conn:
            epoch_row = conn.execute(
                "SELECT * FROM state_epochs WHERE epoch_id = ? AND target_id = ?",
                (evidence.state_epoch_id, evidence.target_id),
            ).fetchone()
            if epoch_row is None:
                raise NotFoundError(
                    f"Epoch '{evidence.state_epoch_id}' not found for target '{evidence.target_id}'."
                )
            if evidence.status == EvidenceStatus.VALID and not bool(epoch_row["is_active"]):
                raise EvidenceIntegrityError(
                    f"Cannot record VALID evidence into inactive epoch '{evidence.state_epoch_id}'."
                )

            conn.execute(
                """
                INSERT INTO evidence_records (
                    evidence_id, target_id, state_epoch_id, source_tool,
                    observation_type, payload_json, payload_sha256, status,
                    invalidation_reason, provenance_json, observed_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    evidence.evidence_id,
                    evidence.target_id,
                    evidence.state_epoch_id,
                    evidence.source_tool,
                    evidence.observation_type,
                    json.dumps(evidence.payload, sort_keys=True),
                    evidence.payload_sha256,
                    evidence.status.value,
                    evidence.invalidation_reason,
                    evidence.provenance.model_dump_json(),
                    evidence.observed_at.isoformat(),
                ),
            )
        return evidence

    def invalidate_evidence(self, evidence_id: str, reason: str) -> tuple[str, ...]:
        """Explicitly invalidate an evidence record and downgrade dependent claims."""
        if not reason.strip():
            raise StorageError("A non-empty reason is required to invalidate evidence.")

        downgraded: list[str] = []
        with self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM evidence_records WHERE evidence_id = ?", (evidence_id,)
            ).fetchone()
            if row is None:
                raise NotFoundError(f"Evidence '{evidence_id}' not found.")

            conn.execute(
                """
                UPDATE evidence_records
                SET status = ?, invalidation_reason = ?
                WHERE evidence_id = ?
                """,
                (EvidenceStatus.INVALIDATED.value, reason, evidence_id),
            )

            claim_rows = conn.execute(
                "SELECT * FROM claims WHERE target_id = ? AND status IN (?, ?)",
                (
                    row["target_id"],
                    ClaimStatus.VERIFIED_PRESENT.value,
                    ClaimStatus.REFUTED.value,
                ),
            ).fetchall()
            now_iso = utc_now().isoformat()
            for claim_row in claim_rows:
                supporting = json.loads(claim_row["supporting_evidence_ids_json"])
                if evidence_id in supporting:
                    conn.execute(
                        "UPDATE claims SET status = ?, updated_at = ? WHERE claim_id = ?",
                        (ClaimStatus.INVALIDATED_STALE.value, now_iso, claim_row["claim_id"]),
                    )
                    downgraded.append(claim_row["claim_id"])

        return tuple(downgraded)

    def record_hypothesis(self, hypothesis: Hypothesis) -> Hypothesis:
        """Persist an unverified LLM-generated hypothesis."""
        self.get_target(hypothesis.target_id)
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO hypotheses (
                    hypothesis_id, target_id, title, cwe_id, rationale,
                    model_confidence, status, provenance_json, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    hypothesis.hypothesis_id,
                    hypothesis.target_id,
                    hypothesis.title,
                    hypothesis.cwe_id,
                    hypothesis.rationale,
                    hypothesis.model_confidence,
                    hypothesis.status.value,
                    hypothesis.provenance.model_dump_json(),
                    hypothesis.created_at.isoformat(),
                ),
            )
        return hypothesis

    def get_hypothesis(self, hypothesis_id: str) -> Hypothesis:
        """Fetch a persisted hypothesis by ID."""
        with self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM hypotheses WHERE hypothesis_id = ?", (hypothesis_id,)
            ).fetchone()
        if row is None:
            raise NotFoundError(f"Hypothesis '{hypothesis_id}' not found.")
        return Hypothesis(
            hypothesis_id=row["hypothesis_id"],
            target_id=row["target_id"],
            title=row["title"],
            cwe_id=row["cwe_id"],
            rationale=row["rationale"],
            model_confidence=row["model_confidence"],
            status=HypothesisStatus(row["status"]),
            provenance=ProvenanceManifest.model_validate_json(row["provenance_json"]),
            created_at=datetime.fromisoformat(row["created_at"]),
        )

    def promote_hypothesis_to_claim(
        self,
        hypothesis_id: str,
        predicate: str,
        expected_observation_type: str,
        provenance: ProvenanceManifest,
    ) -> Claim:
        """Promote a hypothesis into an UNVERIFIED claim bound to the active epoch."""
        hypothesis = self.get_hypothesis(hypothesis_id)
        active_epoch = self.get_active_epoch(hypothesis.target_id)
        claim = Claim(
            hypothesis_id=hypothesis.hypothesis_id,
            target_id=hypothesis.target_id,
            state_epoch_id=active_epoch.epoch_id,
            predicate=predicate,
            expected_observation_type=expected_observation_type,
            status=ClaimStatus.UNVERIFIED,
            provenance=provenance,
        )
        with self._connect() as conn:
            conn.execute(
                "UPDATE hypotheses SET status = ? WHERE hypothesis_id = ?",
                (HypothesisStatus.PROMOTED_TO_CLAIM.value, hypothesis.hypothesis_id),
            )
            conn.execute(
                """
                INSERT INTO claims (
                    claim_id, hypothesis_id, target_id, state_epoch_id,
                    predicate, expected_observation_type, status,
                    supporting_evidence_ids_json, provenance_json,
                    created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    claim.claim_id,
                    claim.hypothesis_id,
                    claim.target_id,
                    claim.state_epoch_id,
                    claim.predicate,
                    claim.expected_observation_type,
                    claim.status.value,
                    json.dumps(claim.supporting_evidence_ids),
                    claim.provenance.model_dump_json(),
                    claim.created_at.isoformat(),
                    claim.updated_at.isoformat(),
                ),
            )
        return claim

    def verify_claim(self, claim_id: str) -> VerificationRecord:
        """Run deterministic verification for a claim and persist the audit record."""
        claim = self.get_claim(claim_id)
        active_epoch = self.get_active_epoch(claim.target_id)
        evidence_records = self.list_evidence(claim.target_id)

        verification = verify_claim_deterministically(
            claim=claim,
            active_epoch=active_epoch,
            evidence_records=evidence_records,
        )
        new_status = outcome_to_claim_status(verification.outcome)
        supporting_ids = (
            list(verification.checked_evidence_ids)
            if verification.outcome
            in {VerificationOutcome.VERIFIED_PRESENT, VerificationOutcome.REFUTED}
            else []
        )

        with self._connect() as conn:
            conn.execute(
                """
                UPDATE claims
                SET status = ?, supporting_evidence_ids_json = ?, updated_at = ?
                WHERE claim_id = ?
                """,
                (
                    new_status.value,
                    json.dumps(supporting_ids),
                    utc_now().isoformat(),
                    claim.claim_id,
                ),
            )
            conn.execute(
                """
                INSERT INTO verification_records (
                    verification_id, claim_id, state_epoch_id, verifier_name,
                    verifier_version, outcome, checked_evidence_ids_json,
                    rationale, verified_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    verification.verification_id,
                    verification.claim_id,
                    verification.state_epoch_id,
                    verification.verifier_name,
                    verification.verifier_version,
                    verification.outcome.value,
                    json.dumps(list(verification.checked_evidence_ids)),
                    verification.rationale,
                    verification.verified_at.isoformat(),
                ),
            )

        logger.info(
            "Verified claim deterministically",
            extra={
                "claim_id": claim.claim_id,
                "outcome": verification.outcome.value,
                "checked_evidence_count": len(verification.checked_evidence_ids),
            },
        )
        return verification

    def get_claim(self, claim_id: str) -> Claim:
        """Fetch a claim by ID."""
        with self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM claims WHERE claim_id = ?", (claim_id,)
            ).fetchone()
        if row is None:
            raise NotFoundError(f"Claim '{claim_id}' not found.")
        return self._row_to_claim(row)

    def list_evidence(self, target_id: str) -> list[EvidenceRecord]:
        """List all evidence records (valid, stale, and invalidated) for a target."""
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM evidence_records WHERE target_id = ? ORDER BY observed_at ASC",
                (target_id,),
            ).fetchall()
        return [self._row_to_evidence(row) for row in rows]

    def list_claims(self, target_id: str) -> list[Claim]:
        """List all claims for a target."""
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM claims WHERE target_id = ? ORDER BY created_at ASC",
                (target_id,),
            ).fetchall()
        return [self._row_to_claim(row) for row in rows]

    def list_verifications(self, claim_id: str) -> list[VerificationRecord]:
        """List all verification audit records for a claim."""
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM verification_records WHERE claim_id = ? ORDER BY verified_at ASC",
                (claim_id,),
            ).fetchall()
        return [
            VerificationRecord(
                verification_id=row["verification_id"],
                claim_id=row["claim_id"],
                state_epoch_id=row["state_epoch_id"],
                verifier_name=row["verifier_name"],
                verifier_version=row["verifier_version"],
                outcome=VerificationOutcome(row["outcome"]),
                checked_evidence_ids=tuple(json.loads(row["checked_evidence_ids_json"])),
                rationale=row["rationale"],
                verified_at=datetime.fromisoformat(row["verified_at"]),
            )
            for row in rows
        ]

    def list_invalidation_events(self, target_id: str) -> list[InvalidationEvent]:
        """List all state-epoch invalidation events for a target."""
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM invalidation_events WHERE target_id = ? ORDER BY occurred_at ASC",
                (target_id,),
            ).fetchall()
        return [
            InvalidationEvent(
                event_id=row["event_id"],
                target_id=row["target_id"],
                previous_epoch_id=row["previous_epoch_id"],
                new_epoch_id=row["new_epoch_id"],
                reason=row["reason"],
                invalidated_evidence_ids=tuple(
                    json.loads(row["invalidated_evidence_ids_json"])
                ),
                downgraded_claim_ids=tuple(json.loads(row["downgraded_claim_ids_json"])),
                occurred_at=datetime.fromisoformat(row["occurred_at"]),
            )
            for row in rows
        ]

    @staticmethod
    def _insert_epoch(conn: sqlite3.Connection, epoch: TargetStateSnapshot) -> None:
        conn.execute(
            """
            INSERT INTO state_epochs (
                epoch_id, target_id, state_version, components_json,
                state_hash, is_active, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (
                epoch.epoch_id,
                epoch.target_id,
                epoch.state_version,
                json.dumps(epoch.components, sort_keys=True),
                epoch.state_hash,
                int(epoch.is_active),
                epoch.created_at.isoformat(),
            ),
        )

    @staticmethod
    def _row_to_epoch(row: sqlite3.Row) -> TargetStateSnapshot:
        return TargetStateSnapshot(
            epoch_id=row["epoch_id"],
            target_id=row["target_id"],
            state_version=row["state_version"],
            components=json.loads(row["components_json"]),
            state_hash=row["state_hash"],
            is_active=bool(row["is_active"]),
            created_at=datetime.fromisoformat(row["created_at"]),
        )

    @staticmethod
    def _row_to_evidence(row: sqlite3.Row) -> EvidenceRecord:
        payload: dict[str, Any] = json.loads(row["payload_json"])
        return EvidenceRecord(
            evidence_id=row["evidence_id"],
            target_id=row["target_id"],
            state_epoch_id=row["state_epoch_id"],
            source_tool=row["source_tool"],
            observation_type=row["observation_type"],
            payload=payload,
            payload_sha256=row["payload_sha256"],
            status=EvidenceStatus(row["status"]),
            invalidation_reason=row["invalidation_reason"],
            provenance=ProvenanceManifest.model_validate_json(row["provenance_json"]),
            observed_at=datetime.fromisoformat(row["observed_at"]),
        )

    @staticmethod
    def _row_to_claim(row: sqlite3.Row) -> Claim:
        return Claim(
            claim_id=row["claim_id"],
            hypothesis_id=row["hypothesis_id"],
            target_id=row["target_id"],
            state_epoch_id=row["state_epoch_id"],
            predicate=row["predicate"],
            expected_observation_type=row["expected_observation_type"],
            status=ClaimStatus(row["status"]),
            supporting_evidence_ids=json.loads(row["supporting_evidence_ids_json"]),
            provenance=ProvenanceManifest.model_validate_json(row["provenance_json"]),
            created_at=datetime.fromisoformat(row["created_at"]),
            updated_at=datetime.fromisoformat(row["updated_at"]),
        )
