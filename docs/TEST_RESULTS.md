# Test Results

**Execution Timestamp (UTC):** `2026-12-11T12:26:26Z` – `2026-12-11T12:30:02Z`  
**Operating System:** `Windows-11-10.0.26300-SP0`  
**Python Environment:** `Python 3.14.6` (`.venv\Scripts\python.exe`)  
**Key Dependencies:** `pydantic==2.14.4`, `PyYAML==6.0.4`, `pytest==9.2.0`, `scipy==1.18.1`, `matplotlib==3.11.2`, `pyarrow==26.0.1`, `numpy==2.5.5`  
**Command:** `.\.venv\Scripts\python.exe -m pytest -v`  
**Summary:** **49 executed, 49 passed, 0 failed, 0 skipped** (`208.73s` / `0:03:28`)

## 1. Executed Test Suite Output

```text
============================= test session starts =============================
platform win32 -- Python 3.14.6, pytest-9.2.0, pluggy-1.7.0 -- D:\VAPT_PAPER\.venv\Scripts\python.exe
cachedir: .pytest_cache
rootdir: D:\VAPT_PAPER
configfile: pyproject.toml
testpaths: tests
collecting ... collected 49 items

tests/test_dataset_release.py::test_sanitize_record_scrubs_secrets_pii_paths_and_private_ips PASSED [  2%]
tests/test_dataset_release.py::test_build_dataset_release_and_gate_audits_without_publishing PASSED [  4%]
tests/test_dataset_release.py::test_audit_detects_accidental_secret_pii_leakage_and_missing_license PASSED [  6%]
tests/test_eval_pipeline.py::test_ablation_runner_is_leakage_free_without_ground_truth_on_disk PASSED [  8%]
tests/test_eval_pipeline.py::test_full_ablation_pipeline_metrics_separation_and_scenario_level_stats PASSED [ 10%]
tests/test_evidence_data_model.py::test_deterministic_identifiers_and_full_valid_pipeline PASSED [ 12%]
tests/test_evidence_data_model.py::test_invalid_records_rejected_by_pydantic_and_scope PASSED [ 14%]
tests/test_evidence_data_model.py::test_missing_references_raise_not_found PASSED [ 16%]
tests/test_evidence_data_model.py::test_duplicate_identifiers_and_no_silent_overwrite PASSED [ 18%]
tests/test_evidence_data_model.py::test_contradictory_evidence_and_required_categories PASSED [ 20%]
tests/test_evidence_data_model.py::test_cross_asset_and_cross_experiment_evidence_detection PASSED [ 22%]
tests/test_evidence_data_model.py::test_legacy_unversioned_db_raises_migration_error PASSED [ 24%]
tests/test_milestone1_lifecycle.py::test_load_default_config PASSED      [ 26%]
tests/test_milestone1_lifecycle.py::test_load_config_missing_file_raises_config_error PASSED [ 28%]
tests/test_milestone1_lifecycle.py::test_config_rejects_public_target_and_external_llm_url PASSED [ 30%]
tests/test_milestone1_lifecycle.py::test_target_scope_rejects_public_or_bypass_hosts[example.com] PASSED [ 32%]
tests/test_milestone1_lifecycle.py::test_target_scope_rejects_public_or_bypass_hosts[8.8.8.8] PASSED [ 34%]
tests/test_milestone1_lifecycle.py::test_target_scope_rejects_public_or_bypass_hosts[0.0.0.0] PASSED [ 36%]
tests/test_milestone1_lifecycle.py::test_target_scope_rejects_public_or_bypass_hosts[169.254.169.254] PASSED [ 38%]
tests/test_milestone1_lifecycle.py::test_target_scope_rejects_public_or_bypass_hosts[evil.com/x.lab] PASSED [ 40%]
tests/test_milestone1_lifecycle.py::test_target_scope_rejects_public_or_bypass_hosts[evil.com?.local] PASSED [ 42%]
tests/test_milestone1_lifecycle.py::test_target_scope_rejects_public_or_bypass_hosts[user@auth.lab] PASSED [ 44%]
tests/test_milestone1_lifecycle.py::test_target_scope_rejects_public_or_bypass_hosts[   ] PASSED [ 46%]
tests/test_milestone1_lifecycle.py::test_in_memory_sqlite_store_works_end_to_end PASSED [ 48%]
tests/test_milestone1_lifecycle.py::test_high_confidence_hypothesis_without_evidence_stays_inconclusive PASSED [ 51%]
tests/test_milestone1_lifecycle.py::test_selective_state_invalidation_preserves_unrelated_claims PASSED [ 53%]
tests/test_milestone1_lifecycle.py::test_explicit_evidence_invalidation_and_tamper_detection PASSED [ 55%]
tests/test_milestone1_lifecycle.py::test_json_log_formatter_emits_valid_json PASSED [ 57%]
tests/test_ollama_integration.py::test_default_config_targets_local_qwen25_3b_and_blocks_external_urls PASSED [ 59%]
tests/test_ollama_integration.py::test_all_five_permitted_ollama_tasks_with_telemetry PASSED [ 61%]
tests/test_ollama_integration.py::test_malformed_missing_fields_and_forbidden_self_verification PASSED [ 63%]
tests/test_ollama_integration.py::test_hallucinated_ids_and_policy_scope_command_rejections PASSED [ 65%]
tests/test_ollama_integration.py::test_ollama_unavailable_and_timeout_handled_gracefully PASSED [ 67%]
tests/test_recovery_engine.py::test_transient_failure_dag_propagation_and_recovery PASSED [ 69%]
tests/test_recovery_engine.py::test_stale_evidence_detection_and_reassessment_recovery PASSED [ 71%]
tests/test_recovery_engine.py::test_policy_denial_tool_substitution_scope_expansion_and_unsafe_commands_blocked PASSED [ 73%]
tests/test_recovery_engine.py::test_human_approval_workflow_and_eligible_only_metrics PASSED [ 75%]
tests/test_state_reconciliation.py::test_scenario_no_target_change PASSED [ 77%]
tests/test_state_reconciliation.py::test_scenarios_relevant_and_unrelated_configuration_change PASSED [ 79%]
tests/test_state_reconciliation.py::test_scenario_service_version_change_and_prefix_dependencies PASSED [ 81%]
tests/test_state_reconciliation.py::test_scenario_asset_identity_change PASSED [ 83%]
tests/test_state_reconciliation.py::test_scenarios_before_after_evidence_and_conflicting_observations PASSED [ 85%]
tests/test_verification_engine.py::test_all_21_verification_reason_codes_covered PASSED [ 87%]
tests/test_verification_engine.py::test_all_claim_status_transitions_and_obligations PASSED [ 89%]
tests/test_verification_engine.py::test_v1_to_v2_schema_migration PASSED [ 91%]
tests/test_veritas_bench.py::test_all_10_manifests_and_ground_truth_files_valid_and_complete PASSED [ 93%]
tests/test_veritas_bench.py::test_leakage_prevention_blocks_ground_truth_in_agent_boundary PASSED [ 95%]
tests/test_veritas_bench.py::test_deterministic_bench_evaluation_matches_all_10_scenarios PASSED [ 97%]
tests/test_veritas_bench.py::test_evaluator_flags_regression_on_mismatched_artifact PASSED [100%]

======================= 49 passed in 208.73s (0:03:28) ========================
```

## 2. Scope and Unexecuted Components

- `tests/test_ollama_integration.py` exercised real loopback HTTP requests against an in-process `ThreadingHTTPServer` stub; live inference against `qwen2.5:3b` on `127.0.0.1:11434` was **not executed** because the local Ollama service returned `ConnectionRefusedError [WinError 10061]`.
- FastAPI endpoint integration tests: **Not executed** (FastAPI API layer is not yet implemented).
- Synthetic lab probe tests: **Not executed** (probe/target harness is not yet implemented).
