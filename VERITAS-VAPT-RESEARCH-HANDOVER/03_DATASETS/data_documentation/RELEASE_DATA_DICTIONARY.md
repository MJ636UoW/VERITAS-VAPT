# Release Data Dictionary (`v0.1.0`)

This dictionary documents every JSONL event file, Parquet table, and metadata artifact in the VERITAS-VAPT release packages (`veritas-vapt-dataset-v0.1.0` and `veritas-vapt-eval-v0.1.0`).

---

## 1. Public Dataset Event Streams (`events/*.jsonl`)

### 1.1 `events/observations.jsonl`
One JSON object per recorded observation across every run (`250` runs total; multiple observations possible per run).

| Field | Type | Description |
| --- | --- | --- |
| `observation_id` | string | Unique observation identifier (`obs_...`) |
| `run_id` | string | Experiment run identifier linking all events in one execution |
| `config_id` | string | Ablation variant (`A`, `B`, `C`, `D`, `E`) |
| `scenario_id` | string | Scenario identifier (`VB-01`–`VB-10`) |
| `seed` | integer | Random seed (`101`, `202`, `303`, `404`, `505`) |
| `experiment_id` | string | Scoped experiment ID |
| `execution_id` | string | Bounded execution record ID |
| `asset_id` | string | Target asset ID |
| `asset_state_version_id` | string | Active state version ID at capture time |
| `source` | string | Observation source tool (`synthetic-http-probe`) |
| `tool_version` | string | Tool version string (`probe-v1.0.0`) |
| `observation_type` | string | Signal category (`http_reflection_check`, `http_header_check`, etc.) |
| `raw_payload` | object | Structured observation payload |
| `payload_sha256` | string | Canonical SHA-256 digest of `raw_payload` |
| `observed_at` | string (ISO-8601 UTC) | UTC capture timestamp |

### 1.2 `events/claims.jsonl`
One JSON object per evaluated claim (`primary_claim`, plus `secondary_claim` for `VB-07`).

| Field | Type | Description |
| --- | --- | --- |
| `claim_id` | string | Claim identifier (e.g., `clm_vb01`) |
| `run_id`, `config_id`, `scenario_id`, `seed` | string / int | Run context keys |
| `hypothesis_id` | string | Parent `VulnerabilityHypothesis` identifier |
| `asset_id` | string | Bound target asset ID |
| `claim_type` | string | Vulnerability claim class (`reflected_xss`, `missing_security_header`, etc.) |
| `component` | string or null | Target property component if specified |
| `required_evidence_categories` | list[string] | Mandatory proof-obligation evidence types |
| `supporting_evidence_ids` | list[string] | Linked supporting evidence identifiers |
| `contradictory_evidence_ids` | list[string] | Linked contradicting evidence identifiers |
| `verification_status` | string | Store verification status (`UNVERIFIED` in Configs A–B where verifier did not run) |
| `reported_status` | string | Status emitted by the evaluated configuration (`VERIFIED`, `REJECTED`, `INCONCLUSIVE`, `STALE`) |
| `policy_version` | string | Policy version (`policy-v0.5.0`) |

### 1.3 `events/verification_outcomes.jsonl`
One JSON object per deterministic verification decision (Configs C–E) or heuristic/LLM acceptance event (Configs A–B).

| Field | Type | Description |
| --- | --- | --- |
| `verification_id` | string | Unique verification record ID |
| `run_id`, `config_id`, `scenario_id`, `seed` | string / int | Run context keys |
| `claim_id` | string | Evaluated claim identifier |
| `verifier_executed` | boolean | `true` for Configs C–E (deterministic verifier), `false` for Configs A–B |
| `outcome` | string | `VERIFIED`, `REJECTED`, `INCONCLUSIVE`, or `STALE` |
| `reason_code` | string | Deterministic 21-code `VerificationReasonCode` |
| `verifier_version` | string | Deterministic verifier version or `none_heuristic_or_llm` |
| `verified_at` | string (ISO-8601 UTC) | UTC decision timestamp |

### 1.4 `events/state_changes.jsonl`
Captured whenever state reconciliation executes (`VB-05`, `VB-06`, `VB-07` in Configs D and E).

| Field | Type | Description |
| --- | --- | --- |
| `change_event_id` | string | Unique state-change event identifier |
| `run_id`, `config_id`, `scenario_id`, `seed` | string / int | Run context keys |
| `asset_id` | string | Asset whose state version advanced |
| `previous_state_version_id` | string | Prior `AssetStateVersion` ID |
| `new_state_version_id` | string | New active `AssetStateVersion` ID |
| `change_kind` | string | `CONFIGURATION_CHANGE`, `SERVICE_VERSION_CHANGE`, `ASSET_IDENTITY_CHANGE`, etc. |
| `changed_properties` | object | Changed property mapping (`before` / `after`) |
| `invalidated_claim_ids` | list[string] | Claims selectively marked `STALE` |
| `triggered_task_ids` | list[string] | Reassessment task IDs generated for affected claims |
| `recorded_at` | string (ISO-8601 UTC) | UTC timestamp |

### 1.5 `events/recovery_events.jsonl`
Captured whenever dependency-aware recovery executes (`VB-09` in Config E).

| Field | Type | Description |
| --- | --- | --- |
| `recovery_event_id` | string | Unique recovery event identifier |
| `run_id`, `config_id`, `scenario_id`, `seed` | string / int | Run context keys |
| `task_id` | string | Failed task ID (`task_vb09_probe`) |
| `failure_category` | string | Classified failure cause (`TRANSIENT_PROBE_ERROR`, etc.) |
| `eligibility` | string | `ELIGIBLE` or predefined `INELIGIBLE_*` reason |
| `recommendation` | string | Bounded recovery recommendation (`RETRY_SAME_BOUNDED_TOOL`, etc.) |
| `policy_passed` | boolean | Deterministic policy check result |
| `requires_human_approval` | boolean | Whether manual operator approval was gated |
| `outcome` | string | `RECOVERED`, `BLOCKED_BY_POLICY`, `RECOVERY_FAILED`, etc. |
| `attempts` | list[object] | Nested `RecoveryAttempt` audit records |

---

## 2. Public Tabular Parquet Datasets (`tables/*.parquet`)

Variable-schema JSON objects (`raw_payload`) are serialized deterministically into `*_json` string columns in Parquet to ensure strict schema compatibility across PyArrow, DuckDB, Pandas, and Polars.
- `tables/observations.parquet`: Columnar view of `events/observations.jsonl` (`raw_payload_json` replaces nested `raw_payload`).
- `tables/claims.parquet`: Columnar view of `events/claims.jsonl` (`supporting_evidence_count`, `contradictory_evidence_count`, comma-separated `required_evidence_categories`).
- `tables/verification_outcomes.parquet`: Columnar view of `events/verification_outcomes.jsonl`.
- `tables/run_executions.parquet`: 250 rows (`5 configs × 10 scenarios × 5 seeds`) containing `inference_mode`, predicted artifact outcomes, `collected_required_categories`, `workflow_completed`, `llm_calls`, `inference_latency_ms`, `total_runtime_ms`, `process_cpu_time_ms`, `gpu_name`, `gpu_vram_used_mib` (`-1` when absent), `human_approval_count`, and pinned versions. Contains **zero ground-truth columns**.

---

## 3. Separate Ground-Truth Evaluation Package (`veritas-vapt-eval-v0.1.0`)

Kept strictly separate from agent-facing data:
- `ground_truth/ground_truth_labels.jsonl` & `.parquet`: Expected `ClaimStatus`, `VerificationOutcome`, `VerificationReasonCode`, state transitions, recovery outcomes, and `confirmed_vuln_truth` (`VULNERABLE`, `SAFE`, `UNDETERMINED`).
- `results/run_metrics.parquet`: Per-run evaluation scores (`benchmark_exact_match`, `unsupported_claim_rate`, `verification_tp/fp/fn/tn`, separated `vuln_tp/fp/fn/tn`, `undetermined_promoted_as_vulnerable`, `stale_decision_rate`, `recovery_success_rate`; `-1.0` where not applicable).
- `results/scenario_summaries.parquet`: 50 scenario-clustered summary rows (`5 configs × 10 scenarios`, effective $N = 10$ per configuration).
- `results/config_summary.json` & `results/statistical_analysis.json`: Cluster-bootstrap 95% CIs and scenario-level exact permutation / Wilcoxon / McNemar tests.
