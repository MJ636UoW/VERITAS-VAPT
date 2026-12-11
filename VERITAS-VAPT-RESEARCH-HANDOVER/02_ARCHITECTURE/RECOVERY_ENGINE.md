# VERITAS-VAPT Dependency-Aware Recovery Engine

The dependency-aware recovery engine is implemented in `src/veritas/recovery/` ([models.py](../src/veritas/recovery/models.py), [rules.py](../src/veritas/recovery/rules.py), [engine.py](../src/veritas/recovery/engine.py)) and backed by SQLite schema v4 ([migrations.py](../src/veritas_vapt/migrations.py)).

---

## 1. Recovery Workflow (9 Mandatory Steps)

When `RecoveryEngine.handle_failed_task(...)` receives a failed `AssessmentTask`, it executes the following deterministic pipeline inside a single SQLite transaction:

1. **Record the Failure:** Updates `assessment_tasks.status` (`FAILED` or `BLOCKED_BY_POLICY`), appends an immutable `RecoveryEvent`, and logs `TASK_FAILURE_RECORDED` / `TASK_FAILURE_ANALYZED` in `audit_events`.
2. **Record the Failed Precondition:** Persists the explicit `failed_precondition` string (e.g., `tcp_connection_established`, `active_state_version_match`, `policy_allows_probe`).
3. **Identify Dependent Tasks:** Traverses `task_dependencies` via BFS (`find_transitive_dependent_tasks`) to identify all downstream tasks and sets active downstream tasks to `BLOCKED_BY_DEPENDENCY`.
4. **Check Evidence Staleness:** Inspects `evidence_items` linked to the task's `claim_id` (or `asset_id`) and records any `STALE`, `INVALIDATED`, or prior-state evidence IDs in `stale_evidence_ids`.
5. **Determine Reassessment Permission:** Evaluates `evaluate_recovery_policy(...)` against `TargetScope`, `PolicyVersionRecord`, `AssetStateVersion`, and retry budget.
6. **Generate Recovery Recommendation:** Emits a bounded `RecoveryAction` (`RETRY_SAME_BOUNDED_TOOL`, `REASSESS_IN_NEW_STATE`, `WAIT_FOR_DEPENDENCY`, `REQUEST_HUMAN_APPROVAL`, `MARK_INCONCLUSIVE`, or `ABORT_POLICY_BLOCKED`).
7. **Apply Policy Checks:** Enforces strict safety rules (only `ALLOWED_BOUNDED_ACTIONS`, `target_host` within `TargetScope.allowed_hosts`, no tool substitution, `allow_llm_shell_execution = false`).
8. **Request Human Approval When Required:** Sets `requires_human_approval = True` and `approval_status = PENDING_APPROVAL` for `EVIDENCE_INTEGRITY_FAILURE`, `ASSET_IDENTITY_CHANGED`, exhausted retry overrides, or policy-configured approval gates.
9. **Record the Recovery Outcome:** Persists `RecoveryOutcome` (`PENDING_EXECUTION`, `AWAITING_HUMAN_APPROVAL`, `BLOCKED_BY_POLICY`, `DEFERRED_INCONCLUSIVE`, `RECOVERED`, `RECOVERY_FAILED`) and immutable `RecoveryAttempt` rows (`SUCCEEDED`, `FAILED`, `BLOCKED_BY_POLICY`).

---

## 2. Strict Safety Prohibitions

The recovery engine enforces five non-negotiable constraints:

1. **Never Retry a Policy-Denied Action Through Another Tool:** `FailureCategory.POLICY_DENIED` sets `reassessment_permitted = False` and `ABORT_POLICY_BLOCKED`. Even on eligible failures, `execute_recovery_attempt` rejects `requested_tool_name != task.tool_name` with `ScopePolicyError` and logs a `BLOCKED_BY_POLICY` attempt.
2. **Never Expand Approved Target Scope:** `target_host` is checked against `is_isolated_or_synthetic_host` and `TargetScope.allowed_hosts`. Any mismatched or out-of-scope host is blocked.
3. **Never Execute Arbitrary Model-Generated Commands:** `action_type` must belong to `ALLOWED_BOUNDED_ACTIONS` (`llm_hypothesis_generation`, `deterministic_probe`, `claim_verification`, `state_reconciliation`). Any shell or non-bounded `action_type` is blocked (`UNSAFE_COMMAND_BLOCKED`).
4. **Never Treat a Failed Operation as Proof of a Vulnerability:** A failed task transitions any `UNVERIFIED` linked `Claim` to `INCONCLUSIVE`, never `VERIFIED`.
5. **Never Hide Unsuccessful Recovery Attempts:** SQLite triggers (`trg_recovery_events_no_delete`, `trg_recovery_attempts_no_update`, `trg_recovery_attempts_no_delete`) forbid deleting `RecoveryEvent` records or mutating/deleting `RecoveryAttempt` records.

---

## 3. Recovery Event Schema (`RecoveryEvent` & `RecoveryAttempt`)

* **`RecoveryEvent`:** `recovery_event_id`, `task_id`, `experiment_id`, `asset_id`, `asset_state_version_id`, `claim_id`, `policy_version`, `failure_category`, `failure_detail`, `failed_precondition`, `dependent_task_ids`, `stale_evidence_ids`, `eligibility`, `reassessment_permitted`, `recommendation`, `policy_passed`, `policy_rationale`, `requires_human_approval`, `approval_status`, `approved_by`, `approval_notes`, `outcome`, `created_at`, `updated_at`.
* **`RecoveryAttempt`:** `attempt_id`, `recovery_event_id`, `attempt_number`, `tool_name`, `action_type`, `target_host`, `status` (`SUCCEEDED`, `FAILED`, `BLOCKED_BY_POLICY`), `error_detail`, `recorded_at`.

---

## 4. Eligibility-Scoped Metrics (`RecoveryMetrics`)

Recovery success rate is measured **only against predefined eligible recovery events**:

$$\text{eligible\_recovery\_rate} = \frac{\text{eligible\_recovered}}{\text{eligible\_events}}$$

* **Eligible (`RecoveryEligibility.ELIGIBLE`):** `TRANSIENT_PROBE_ERROR`, `TARGET_UNREACHABLE`, `STALE_EVIDENCE_OR_STATE`, `MISSING_DEPENDENCY`, `EVIDENCE_INTEGRITY_FAILURE`, `ASSET_IDENTITY_CHANGED`, `MAX_RETRIES_EXCEEDED`.
* **Ineligible (excluded from denominator):** `INELIGIBLE_POLICY_DENIED`, `INELIGIBLE_SCOPE_VIOLATION`, `INELIGIBLE_UNSAFE_ACTION`.

---

## 5. Limitations and Assumptions

1. **Synchronous Bounded Executor:** `execute_recovery_attempt` accepts a synchronous Python `Callable[[AssessmentTask, AssetStateVersion], bool]`; background async workers and HTTP/Ollama adapters are not yet wired into the recovery loop.
2. **Coarse Tool-Name Equality Guard:** Tool substitution is prevented by requiring exact `(tool_name, action_type, target_host)` equality on retry; parameterized argument tampering inside the callable is outside the engine's inspection boundary.
3. **Single-Transition Approval History:** `RecoveryEvent` stores the latest `approval_status` (`approved_by`, `approval_notes`) on the event row while full approval transitions are recorded in `audit_events`.
