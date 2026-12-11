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
collecting ... collected 23 items

tests/test_evidence_data_model.py::test_deterministic_identifiers_and_full_valid_pipeline PASSED [  4%]
tests/test_evidence_data_model.py::test_invalid_records_rejected_by_pydantic_and_scope PASSED [  8%]
tests/test_evidence_data_model.py::test_missing_references_raise_not_found PASSED [ 13%]
tests/test_evidence_data_model.py::test_duplicate_identifiers_and_no_silent_overwrite PASSED [ 17%]
tests/test_evidence_data_model.py::test_contradictory_evidence_and_required_categories PASSED [ 21%]
tests/test_evidence_data_model.py::test_cross_asset_and_cross_experiment_evidence_detection PASSED [ 26%]
tests/test_evidence_data_model.py::test_legacy_unversioned_db_raises_migration_error PASSED [ 30%]
tests/test_milestone1_lifecycle.py::test_load_default_config PASSED      [ 34%]
tests/test_milestone1_lifecycle.py::test_load_config_missing_file_raises_config_error PASSED [ 39%]
tests/test_milestone1_lifecycle.py::test_config_rejects_public_target_and_external_llm_url PASSED [ 43%]
tests/test_milestone1_lifecycle.py::test_target_scope_rejects_public_or_bypass_hosts[example.com] PASSED [ 47%]
tests/test_milestone1_lifecycle.py::test_target_scope_rejects_public_or_bypass_hosts[8.8.8.8] PASSED [ 52%]
tests/test_milestone1_lifecycle.py::test_target_scope_rejects_public_or_bypass_hosts[0.0.0.0] PASSED [ 56%]
tests/test_milestone1_lifecycle.py::test_target_scope_rejects_public_or_bypass_hosts[169.254.169.254] PASSED [ 60%]
tests/test_milestone1_lifecycle.py::test_target_scope_rejects_public_or_bypass_hosts[evil.com/x.lab] PASSED [ 65%]
tests/test_milestone1_lifecycle.py::test_target_scope_rejects_public_or_bypass_hosts[evil.com?.local] PASSED [ 69%]
tests/test_milestone1_lifecycle.py::test_target_scope_rejects_public_or_bypass_hosts[user@auth.lab] PASSED [ 73%]
tests/test_milestone1_lifecycle.py::test_target_scope_rejects_public_or_bypass_hosts[   ] PASSED [ 78%]
tests/test_milestone1_lifecycle.py::test_in_memory_sqlite_store_works_end_to_end PASSED [ 82%]
tests/test_milestone1_lifecycle.py::test_high_confidence_hypothesis_without_evidence_stays_indeterminate PASSED [ 86%]
tests/test_milestone1_lifecycle.py::test_selective_state_invalidation_preserves_unrelated_claims PASSED [ 91%]
tests/test_milestone1_lifecycle.py::test_explicit_evidence_invalidation_and_tamper_detection PASSED [ 95%]
tests/test_milestone1_lifecycle.py::test_json_log_formatter_emits_valid_json PASSED [100%]

============================= 23 passed in 3.05s ==============================
```

## 2. Not Executed / Not Yet Implemented

- FastAPI endpoint integration tests: **Not executed** (FastAPI API layer is not yet implemented).
- Ollama LLM integration tests: **Not executed** (Ollama adapter is not yet implemented).
- Synthetic lab probe tests: **Not executed** (probe/target harness is not yet implemented).
