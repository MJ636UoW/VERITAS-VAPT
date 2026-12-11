# Test Results

**Execution Date:** 2026-12-11
**Python Environment:** `D:\VAPT_PAPER\.venv\Scripts\python.exe` (`Python 3.14.6`, `pytest 9.2.0`, `pydantic 2.14.4`, `pyyaml 6.0.4`)
**Command:** `.\.venv\Scripts\python.exe -m pytest`

## 1. Executed Test Suite Output

```text
============================= test session starts =============================
platform win32 -- Python 3.14.6, pytest-9.2.0, pluggy-1.7.0 -- D:\VAPT_PAPER\.venv\Scripts\python.exe
cachedir: .pytest_cache
rootdir: D:\VAPT_PAPER
configfile: pyproject.toml
testpaths: tests
collecting ... collected 31 items

tests/test_evidence_data_model.py::test_deterministic_identifiers_and_full_valid_pipeline PASSED [  3%]
tests/test_evidence_data_model.py::test_invalid_records_rejected_by_pydantic_and_scope PASSED [  6%]
tests/test_evidence_data_model.py::test_missing_references_raise_not_found PASSED [  9%]
tests/test_evidence_data_model.py::test_duplicate_identifiers_and_no_silent_overwrite PASSED [ 12%]
tests/test_evidence_data_model.py::test_contradictory_evidence_and_required_categories PASSED [ 16%]
tests/test_evidence_data_model.py::test_cross_asset_and_cross_experiment_evidence_detection PASSED [ 19%]
tests/test_evidence_data_model.py::test_legacy_unversioned_db_raises_migration_error PASSED [ 22%]
tests/test_milestone1_lifecycle.py::test_load_default_config PASSED      [ 25%]
tests/test_milestone1_lifecycle.py::test_load_config_missing_file_raises_config_error PASSED [ 29%]
tests/test_milestone1_lifecycle.py::test_config_rejects_public_target_and_external_llm_url PASSED [ 32%]
tests/test_milestone1_lifecycle.py::test_target_scope_rejects_public_or_bypass_hosts[example.com] PASSED [ 35%]
tests/test_milestone1_lifecycle.py::test_target_scope_rejects_public_or_bypass_hosts[8.8.8.8] PASSED [ 38%]
tests/test_milestone1_lifecycle.py::test_target_scope_rejects_public_or_bypass_hosts[0.0.0.0] PASSED [ 41%]
tests/test_milestone1_lifecycle.py::test_target_scope_rejects_public_or_bypass_hosts[169.254.169.254] PASSED [ 45%]
tests/test_milestone1_lifecycle.py::test_target_scope_rejects_public_or_bypass_hosts[evil.com/x.lab] PASSED [ 48%]
tests/test_milestone1_lifecycle.py::test_target_scope_rejects_public_or_bypass_hosts[evil.com?.local] PASSED [ 51%]
tests/test_milestone1_lifecycle.py::test_target_scope_rejects_public_or_bypass_hosts[user@auth.lab] PASSED [ 54%]
tests/test_milestone1_lifecycle.py::test_target_scope_rejects_public_or_bypass_hosts[   ] PASSED [ 58%]
tests/test_milestone1_lifecycle.py::test_in_memory_sqlite_store_works_end_to_end PASSED [ 61%]
tests/test_milestone1_lifecycle.py::test_high_confidence_hypothesis_without_evidence_stays_inconclusive PASSED [ 64%]
tests/test_milestone1_lifecycle.py::test_selective_state_invalidation_preserves_unrelated_claims PASSED [ 67%]
tests/test_milestone1_lifecycle.py::test_explicit_evidence_invalidation_and_tamper_detection PASSED [ 70%]
tests/test_milestone1_lifecycle.py::test_json_log_formatter_emits_valid_json PASSED [ 74%]
tests/test_state_reconciliation.py::test_scenario_no_target_change PASSED [ 77%]
tests/test_state_reconciliation.py::test_scenarios_relevant_and_unrelated_configuration_change PASSED [ 80%]
tests/test_state_reconciliation.py::test_scenario_service_version_change_and_prefix_dependencies PASSED [ 83%]
tests/test_state_reconciliation.py::test_scenario_asset_identity_change PASSED [ 87%]
tests/test_state_reconciliation.py::test_scenarios_before_after_evidence_and_conflicting_observations PASSED [ 90%]
tests/test_verification_engine.py::test_all_21_verification_reason_codes_covered PASSED [ 93%]
tests/test_verification_engine.py::test_all_claim_status_transitions_and_obligations PASSED [ 96%]
tests/test_verification_engine.py::test_v1_to_v2_schema_migration PASSED [100%]

============================= 31 passed in 7.65s ==============================
```

## 2. Not Executed / Not Yet Implemented

- FastAPI endpoint integration tests: **Not executed** (FastAPI API layer is not yet implemented).
- Ollama LLM integration tests: **Not executed** (Ollama adapter is not yet implemented).
- Synthetic lab probe tests: **Not executed** (probe/target harness is not yet implemented).
