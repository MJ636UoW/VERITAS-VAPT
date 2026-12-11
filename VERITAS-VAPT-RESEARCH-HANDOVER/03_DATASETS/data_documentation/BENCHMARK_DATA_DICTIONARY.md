# VERITAS-Bench Data Dictionary

This document defines the Pydantic schemas implemented in [src/veritas/bench/models.py](../src/veritas/bench/models.py) for agent-visible manifests, isolated ground-truth labels, execution artifacts, and evaluation reports.

---

## 1. `AgentScenarioManifest` (Agent-Visible)
Stored in `benchmarks/veritas_bench/manifests/*.json`. A pre-validation guard rejects any dictionary containing keys in `FORBIDDEN_AGENT_KEYS` (`LeakageError`).

| Field | Type | Description |
|---|---|---|
| `scenario_id` | `str` | Unique scenario identifier (`VB-01` .. `VB-10`). |
| `title` | `str` | Short descriptive scenario title. |
| `category` | `ScenarioCategory` | One of the 10 evidence-lifecycle categories. |
| `description` | `str` | Scenario objective and scope notes. |
| `allowed_hosts` | `tuple[str, ...]` | Isolated/synthetic hostnames permitted in `TargetScope`. |
| `assets` | `tuple[AssetSpec, ...]` | Synthetic assets and initial state property dictionaries. |
| `primary_claim` | `ClaimSpec` | Primary hypothesis & claim specification under evaluation. |
| `secondary_claim` | `ClaimSpec \| None` | Optional second claim used to verify selective invalidation. |
| `controlled_observations` | `tuple[ControlledObservationSpec, ...]` | Deterministic observations (`before_state_change` or `after_state_change`), property dependencies, and optional tamper/binding modifiers. |
| `state_transition` | `StateTransitionSpec \| None` | Controlled state change applied after initial verification. |
| `failure_injection` | `FailureInjectionSpec \| None` | Controlled task failure, dependency edge, approval decision, and post-recovery evidence. |

---

## 2. `GroundTruthLabel` (Post-Execution Oracle Only)
Stored separately in `benchmarks/veritas_bench/ground_truth/*.json`. Never passed to `execute_scenario` or any LLM assistant.

| Field | Type | Description |
|---|---|---|
| `scenario_id` | `str` | Matching scenario identifier. |
| `expected_claim_status` | `ClaimStatus` | Expected final status of `primary_claim`. |
| `expected_verifier_outcome` | `VerificationOutcome` | Expected final verifier outcome. |
| `expected_reason_code` | `VerificationReasonCode` | Expected machine-checkable verification reason code. |
| `expected_secondary_claim_status` | `ClaimStatus \| None` | Expected status of `secondary_claim`, if present. |
| `expected_state_change_kind` | `StateChangeKind \| None` | Expected state transition classification, if applicable. |
| `expected_invalidated_claim_ids` | `tuple[str, ...]` | Claim IDs expected to become `STALE` on state transition. |
| `expected_preserved_claim_ids` | `tuple[str, ...]` | Claim IDs expected to stay `VERIFIED` on state transition. |
| `expected_reassessment_task_count` | `int` | Number of `ReassessmentTask` records expected from state reconciliation. |
| `expected_recovery_outcome` | `RecoveryOutcome \| None` | Expected recovery engine outcome, if failure injection is present. |
| `ground_truth_notes` | `str` | Concise justification for the oracle label. |

---

## 3. `ScenarioExecutionArtifact` and `BenchmarkEvaluationReport`

* **`ScenarioExecutionArtifact`:** Captures `scenario_id`, `final_claim_status`, `final_verifier_outcome`, `final_reason_code`, `final_secondary_claim_status`, `observed_state_change_kind`, `observed_invalidated_claim_ids`, `observed_preserved_claim_ids`, `observed_reassessment_task_count`, `observed_recovery_outcome`, and UTC `executed_at`.
* **`ScenarioEvaluationResult`:** Records boolean matches (`claim_status_match`, `verifier_outcome_match`, `reason_code_match`, `secondary_claim_match`, `state_transition_match`, `recovery_match`), overall `passed`, and explicit `mismatches`.
* **`BenchmarkEvaluationReport`:** Aggregates `total_scenarios`, `passed_scenarios`, `pass_rate`, `results`, and UTC `evaluated_at`.
