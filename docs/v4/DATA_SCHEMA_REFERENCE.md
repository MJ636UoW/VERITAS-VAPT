# Data Schema Reference (`v0.4`, Phase 13)

All domain entities enforce strict Pydantic v2 validation (`ConfigDict(extra="forbid")`), UTC timestamps, and canonical SHA-256 integrity verification (`src/veritas_vapt/models.py`, `src/veritas/state/models.py`, `src/veritas/recovery/models.py`).

## 1. Core Epistemic & Storage Entities (`src/veritas_vapt/models.py`)

| Entity Class | Key Fields & Constraints | Invariants |
|---|---|---|
| `PolicyVersionRecord` | `policy_version`, `rules` (strict JSON), `rules_hash` (auto SHA-256) | Blocks if `allow_public_targets=True` or `treat_missing_evidence_as_absent=True` |
| `ModelConfiguration` | `model_config_id`, `provider="ollama"`, `model_id`, `model_version`, `prompt_version`, `base_url` | `base_url` validated via `is_isolated_or_synthetic_host()` |
| `TargetScope` | `target_id`, `lab_type`, `allowed_hosts` tuple, `authorized_by` | Rejects public IPs or external domain names via `ScopePolicyError` |
| `Asset` & `AssetStateVersion` | `asset_id`, `host`, `port`, `state_version_id`, `version_number >= 1`, `components: dict[str, str]`, `state_hash`, `is_active` | Historical state versions retained (`is_active=False` on transition) |
| `Observation` | `observation_id`, `execution_id`, `observation_type`, `raw_payload`, `payload_sha256`, `observed_at` (UTC) | Pre-normalization immutable record |
| `EvidenceItem` | `evidence_id`, `experiment_id`, `asset_id`, `asset_state_version_id`, `target_state_version`, `evidence_type`, `component`, `payload`, `integrity_hash`, `provenance: ProvenanceRecord`, `status: EvidenceStatus` | Checked for identity, SHA-256 integrity, and provenance consistency |
| `VulnerabilityHypothesis` | `hypothesis_id`, `title`, `cwe_id`, `rationale`, `model_confidence` in `[0,1]`, `status: HypothesisStatus` | Never trusted as verification proof |
| `Claim` | `claim_id`, `asset_id`, `component`, `claim_type`, `required_evidence_categories`, `supporting_evidence_ids`, `contradictory_evidence_ids`, `verification_status: ClaimStatus`, `policy_version` | Status belongs to `{PENDING, VERIFIED, REJECTED, INCONCLUSIVE, STALE}` |
| `VerificationResult` | `claim_id`, `outcome: VerificationOutcome`, `reason_code: VerificationReasonCode` (19 codes), `obligations_checked`, `missing_evidence_categories`, `rationale` | Machine-checkable audit trail per decision |
| `ContradictoryEvidence` & `AuditEvent` | `contradiction_id`, `evidence_id`, `conflicting_with_evidence_id`, `reason` | Append-only audit persistence in SQLite |

## 2. State, Recovery & Ablation Schemas (`src/veritas/`)

- **State Reconciliation (`veritas/state/models.py`):** `PropertyDependency(property_pattern, match_mode in {EXACT, PREFIX, ASSET_IDENTITY})`, `PropertyDiff(property_key, old_value, new_value, diff_type)`, `StateChangeEvent(change_kind, property_diffs, affected_evidence_ids, invalidated_claim_ids, reassessment_task_ids)`, `ReassessmentTask`.
- **Recovery (`veritas/recovery/models.py`):** `AssessmentTask`, `FailureCategory`, `RecoveryEligibility`, `RecoveryPolicyDecision`, `RecoveryEvent`, `RecoveryAttempt`, `RecoveryMetrics`.
- **Ablation Execution (`veritas/eval/models.py`):** `ConfigVariant in {A, B, C, D, E, F}`, `InferenceMode in {LIVE_OLLAMA, SEEDED_STUB, NONE}`, `RawScenarioExecution`.
