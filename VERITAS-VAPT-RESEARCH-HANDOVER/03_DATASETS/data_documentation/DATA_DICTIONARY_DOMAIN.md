# VERITAS-VAPT Data Dictionary

This document defines every Pydantic domain entity, field contract, deterministic identifier rule, and integrity invariant in [models.py](../src/veritas_vapt/models.py).

All timestamps (`created_at`, `updated_at`, `started_at`, `completed_at`, `observed_at`, `collected_at`, `detected_at`, `verified_at`, `occurred_at`) must be timezone-aware UTC datetimes. Naive datetimes are rejected at validation time.

---

## 1. Governance and Experiment Configuration

### 1.1 `PolicyVersionRecord`
| Field | Type | Constraints / Derivation |
|---|---|---|
| `policy_version` | `str` | Non-blank primary identifier (e.g., `policy-v0.2.0`). |
| `description` | `str` | Human-readable summary of policy rules. |
| `rules` | `dict[str, Any]` | Strict JSON-serializable policy mapping. |
| `rules_hash` | `str` | Canonical SHA-256 hex digest of `rules`. |
| `created_at` | `datetime` | UTC creation timestamp. |

### 1.2 `ModelConfiguration`
| Field | Type | Constraints / Derivation |
|---|---|---|
| `model_config_id` | `str` | Deterministic `mcfg_<24-hex>` derived from `(provider, model_id, model_version, prompt_version, base_url, parameters)`. |
| `provider` | `Literal["ollama"]` | Locked to local `"ollama"`. |
| `model_id` | `str` | Non-blank local model identifier (e.g., `llama3.1:8b`). |
| `model_version` | `str` | Non-blank model digest or tag. |
| `prompt_version` | `str` | Non-blank prompt template version. |
| `base_url` | `str` | HTTP/HTTPS URL whose hostname must pass `is_isolated_or_synthetic_host`. |
| `parameters` | `dict[str, Any]` | Strict JSON-serializable inference parameters (e.g., `temperature`, `seed`). |
| `created_at` | `datetime` | UTC creation timestamp. |

### 1.3 `Experiment`
| Field | Type | Constraints / Derivation |
|---|---|---|
| `experiment_id` | `str` | Unique identifier (`exp_<hex>` or caller-supplied). |
| `name` | `str` | Non-blank experiment label. |
| `description` | `str` | Optional description. |
| `policy_version` | `str` | Foreign key to `PolicyVersionRecord.policy_version`. |
| `model_config_id` | `str` | Foreign key to `ModelConfiguration.model_config_id`. |
| `ablation_flags` | `dict[str, bool]` | Feature toggles for ablation runs. |
| `seed` | `int \| None` | Optional deterministic seed. |
| `status` | `ExperimentStatus` | `CREATED`, `RUNNING`, `COMPLETED`, `FAILED`. |
| `created_at` | `datetime` | UTC creation timestamp. |

---

## 2. Scope, Asset, and Target-State Entities

### 2.1 `TargetScope`
| Field | Type | Constraints / Derivation |
|---|---|---|
| `target_id` | `str` | Unique identifier (`tgt_<hex>`). |
| `name` | `str` | Non-blank target environment name. |
| `lab_type` | `Literal["synthetic", "isolated_authorized_lab"]` | Public targets are disallowed. |
| `authorized_by` | `str` | Non-blank authorization attribution. |
| `allowed_hosts` | `tuple[str, ...]` | Deduplicated hosts passing `is_isolated_or_synthetic_host` (loopback, RFC1918, ULA, or `.local`/`.internal`/`.lab`/`.synthetic`/`.test`). |
| `description` | `str` | Scope notes. |
| `created_at` | `datetime` | UTC creation timestamp. |

### 2.2 `Asset`
| Field | Type | Constraints / Derivation |
|---|---|---|
| `asset_id` | `str` | Deterministic `ast_<24-hex>` over `(target_id, host, port, service_name, asset_type)` if omitted. |
| `target_id` | `str` | Foreign key to `TargetScope.target_id`. |
| `name` | `str` | Non-blank asset name. |
| `host` | `str` | Must pass `is_isolated_or_synthetic_host` and belong to `TargetScope.allowed_hosts`. |
| `port` | `int \| None` | Optional TCP/UDP port (`1..65535`). |
| `service_name` | `str` | Service label (e.g., `auth`, `billing`). |
| `asset_type` | `str` | Asset category (default `"web_service"`). |
| `created_at` | `datetime` | UTC creation timestamp. |

### 2.3 `AssetStateVersion`
| Field | Type | Constraints / Derivation |
|---|---|---|
| `state_version_id` | `str` | Deterministic `stver_<24-hex>` over `(asset_id, version_number, state_hash)` if omitted. |
| `asset_id` | `str` | Foreign key to `Asset.asset_id`. |
| `target_id` | `str` | Foreign key to `TargetScope.target_id`. |
| `version_number` | `int` | Monotonic integer (`>= 1`), unique per `asset_id`. |
| `components` | `dict[str, str]` | Component-to-version mapping used for selective invalidation. |
| `state_hash` | `str` | Canonical SHA-256 digest of `components`. |
| `is_active` | `bool` | At most one active state version per `asset_id`. |
| `change_reason` | `str` | Non-blank explanation of state transition. |
| `created_at` | `datetime` | UTC creation timestamp. |

---

## 3. Execution, Observation, Provenance, and Evidence

### 3.1 `ProvenanceRecord`
| Field | Type | Constraints / Derivation |
|---|---|---|
| `provenance_id` | `str` | Deterministic `prov_<24-hex>` over all provenance attributes. |
| `model_id` | `str` | Non-blank LLM identifier. |
| `model_version` | `str` | Non-blank LLM digest/version. |
| `prompt_version` | `str` | Non-blank prompt version. |
| `tool_name` | `str` | Non-blank tool or verifier name. |
| `tool_version` | `str` | Non-blank tool version. |
| `policy_version` | `str` | Policy version active when record was created. |
| `operator_or_agent` | `str` | Actor identifier (default `"veritas-vapt"`). |
| `source_execution_id` | `str \| None` | Optional execution ID link. |

### 3.2 `ExecutionRecord`
| Field | Type | Constraints / Derivation |
|---|---|---|
| `execution_id` | `str` | Unique identifier (`exec_<hex>`). |
| `experiment_id` | `str` | Foreign key to `Experiment.experiment_id`. |
| `asset_id` | `str` | Foreign key to `Asset.asset_id`. |
| `asset_state_version_id` | `str` | Foreign key to `AssetStateVersion.state_version_id`. |
| `tool_name` | `str` | Non-blank tool name. |
| `tool_version` | `str` | Non-blank tool version. |
| `action_type` | `Literal[...]` | Restricted to `llm_hypothesis_generation`, `deterministic_probe`, `claim_verification`, or `state_reconciliation` (no arbitrary shell). |
| `status` | `ExecutionStatus` | `STARTED`, `SUCCEEDED`, `FAILED`, `REJECTED_BY_POLICY`. |
| `policy_version` | `str` | Foreign key to `PolicyVersionRecord.policy_version`. |
| `model_config_id` | `str \| None` | Optional foreign key to `ModelConfiguration.model_config_id`. |
| `error_message` | `str \| None` | Optional failure details. |
| `started_at` | `datetime` | UTC start timestamp. |
| `completed_at` | `datetime \| None` | Optional UTC completion timestamp. |

### 3.3 `Observation`
| Field | Type | Constraints / Derivation |
|---|---|---|
| `observation_id` | `str` | Unique identifier (`obs_<hex>`). |
| `experiment_id` | `str` | Foreign key to `Experiment.experiment_id`. |
| `execution_id` | `str` | Foreign key to `ExecutionRecord.execution_id`. |
| `asset_id` | `str` | Must match `ExecutionRecord.asset_id`. |
| `asset_state_version_id` | `str` | Foreign key to `AssetStateVersion.state_version_id`. |
| `source` | `str` | Non-blank collector/tool name. |
| `tool_version` | `str` | Non-blank tool version. |
| `observation_type` | `str` | Observation category string. |
| `raw_payload` | `dict[str, Any]` | Strict JSON-serializable raw payload. |
| `payload_sha256` | `str` | Canonical SHA-256 digest of `raw_payload`. |
| `observed_at` | `datetime` | UTC observation timestamp. |

### 3.4 `EvidenceItem`
| Field | Type | Constraints / Derivation |
|---|---|---|
| `evidence_id` | `str` | Unique identifier (`ev_<hex>`). |
| `experiment_id` | `str` | Foreign key to `Experiment.experiment_id`. |
| `asset_id` | `str` | Target asset identifier (`assets.asset_id`). |
| `asset_state_version_id` | `str` | Target state version ID (`asset_state_versions.state_version_id`). |
| `target_state_version` | `int` | Integer state version (`>= 1`), verified equal to `AssetStateVersion.version_number`. |
| `observation_id` | `str \| None` | Optional link to `Observation.observation_id` (must share `asset_id`). |
| `source` | `str` | Must equal `provenance.tool_name`. |
| `tool_version` | `str` | Must equal `provenance.tool_version`. |
| `collected_at` | `datetime` | UTC collection timestamp. |
| `evidence_type` | `str` | Non-blank evidence category. |
| `component` | `str \| None` | Optional component key for selective invalidation. |
| `payload` | `dict[str, Any]` | Strict JSON-serializable normalized observation payload. |
| `integrity_hash` | `str` | Canonical SHA-256 over the full evidence envelope (`experiment_id`, `asset_id`, `asset_state_version_id`, `target_state_version`, `observation_id`, `source`, `tool_version`, `collected_at`, `evidence_type`, `component`, `payload`, `provenance_id`). |
| `provenance` | `ProvenanceRecord` | Full provenance metadata. |
| `status` | `EvidenceStatus` | `VALID`, `STALE`, or `INVALIDATED`. |
| `invalidation_reason` | `str \| None` | Forbidden when `VALID`; required when `STALE` or `INVALIDATED`. |

---

## 4. Hypotheses, Claims, Contradictions, Verification, and Audits

### 4.1 `VulnerabilityHypothesis`
| Field | Type | Constraints / Derivation |
|---|---|---|
| `hypothesis_id` | `str` | Unique identifier (`hyp_<hex>`). |
| `experiment_id` | `str` | Foreign key to `Experiment.experiment_id`. |
| `asset_id` | `str` | Foreign key to `Asset.asset_id`. |
| `asset_state_version_id` | `str` | Foreign key to `AssetStateVersion.state_version_id`. |
| `execution_id` | `str \| None` | Optional foreign key to `ExecutionRecord.execution_id`. |
| `title` | `str` | Non-blank hypothesis title. |
| `cwe_id` | `str \| None` | Optional CWE identifier. |
| `rationale` | `str` | Non-blank LLM rationale. |
| `model_confidence` | `float \| None` | Optional `[0.0, 1.0]` metadata; never read by verifier. |
| `status` | `HypothesisStatus` | `PROPOSED`, `DISCARDED`, `PROMOTED_TO_CLAIM`. |
| `provenance` | `ProvenanceRecord` | Generation provenance. |
| `created_at` | `datetime` | UTC creation timestamp. |

### 4.2 `Claim`
| Field | Type | Constraints / Derivation |
|---|---|---|
| `claim_id` | `str` | Unique identifier (`clm_<hex>`). |
| `experiment_id` | `str` | Foreign key to `Experiment.experiment_id`. |
| `hypothesis_id` | `str` | Foreign key to `VulnerabilityHypothesis.hypothesis_id`. |
| `asset_id` | `str` | Foreign key to `Asset.asset_id`. |
| `asset_state_version_id` | `str` | Foreign key to `AssetStateVersion.state_version_id`. |
| `component` | `str \| None` | Optional component dependency key. |
| `claim_type` | `str` | Non-blank claim classification. |
| `description` | `str` | Non-blank testable claim predicate description. |
| `required_evidence_categories` | `tuple[str, ...]` | Deduplicated non-empty tuple of required `evidence_type` values. |
| `supporting_evidence_ids` | `tuple[str, ...]` | Linked via `claim_evidence_links` (`SUPPORTING`). |
| `contradictory_evidence_ids` | `tuple[str, ...]` | Linked via `claim_evidence_links` (`CONTRADICTORY`). |
| `verification_status` | `ClaimStatus` | `UNVERIFIED`, `VERIFIED`, `REJECTED`, `INCONCLUSIVE`, `STALE`. |
| `policy_version` | `str` | Verification policy version (`policy_versions.policy_version`). |
| `provenance` | `ProvenanceRecord` | Claim provenance. |
| `created_at` | `datetime` | UTC creation timestamp. |
| `updated_at` | `datetime` | UTC last-update timestamp. |

### 4.3 `ContradictoryEvidence`
| Field | Type | Constraints / Derivation |
|---|---|---|
| `contradiction_id` | `str` | Deterministic `cnt_<24-hex>` over `(claim_id, evidence_id, conflicting_with_evidence_id, asset_state_version_id)`. |
| `claim_id` | `str` | Foreign key to `Claim.claim_id`. |
| `evidence_id` | `str` | Foreign key to `EvidenceItem.evidence_id`. |
| `conflicting_with_evidence_id` | `str \| None` | Optional opposing `EvidenceItem.evidence_id`. |
| `asset_id` | `str` | Foreign key to `Asset.asset_id`. |
| `asset_state_version_id` | `str` | Foreign key to `AssetStateVersion.state_version_id`. |
| `reason` | `str` | Non-blank conflict explanation. |
| `detected_at` | `datetime` | UTC detection timestamp. |

### 4.4 `VerificationResult`
| Field | Type | Constraints / Derivation |
|---|---|---|
| `verification_id` | `str` | Unique identifier (`ver_<hex>`). |
| `claim_id` | `str` | Foreign key to `Claim.claim_id`. |
| `experiment_id` | `str` | Foreign key to `Experiment.experiment_id`. |
| `asset_id` | `str` | Foreign key to `Asset.asset_id`. |
| `asset_state_version_id` | `str` | Active state version evaluated. |
| `policy_version` | `str` | Policy version applied. |
| `verifier_name` | `str` | Deterministic verifier identifier. |
| `verifier_version` | `str` | Deterministic verifier version. |
| `outcome` | `VerificationOutcome` | `VERIFIED`, `REJECTED`, `INCONCLUSIVE`, `STALE`. |
| `reason_code` | `VerificationReasonCode` | Machine-checkable reason code (`ALL_OBLIGATIONS_SATISFIED`, `DIRECT_CONTRADICTION`, `MISSING_EVIDENCE`, etc.). |
| `obligations_checked` | `tuple[str, ...]` | Proof-obligation names evaluated for `claim_type`. |
| `supporting_evidence_ids` | `tuple[str, ...]` | Verified positive evidence IDs. |
| `contradictory_evidence_ids` | `tuple[str, ...]` | Negative/contradictory evidence IDs. |
| `missing_evidence_categories` | `tuple[str, ...]` | Required categories lacking valid evidence. |
| `rationale` | `str` | Deterministic explanation (including excluded cross-asset IDs if any). |
| `verified_at` | `datetime` | UTC verification timestamp. |

### 4.5 `AuditEvent` and `InvalidationEvent`
* **`AuditEvent`:** `event_id`, `experiment_id`, `asset_id`, `entity_type`, `entity_id`, `event_type`, `policy_version`, `details`, `occurred_at`. Append-only record for every lifecycle action.
* **`InvalidationEvent`:** `event_id`, `asset_id`, `previous_state_version_id`, `new_state_version_id`, `reason`, `changed_components`, `invalidated_evidence_ids`, `downgraded_claim_ids`, `occurred_at`.
