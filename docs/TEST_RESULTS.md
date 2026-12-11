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
collecting ... collected 18 items

tests/test_milestone1_lifecycle.py::test_load_default_config PASSED      [  5%]
tests/test_milestone1_lifecycle.py::test_load_config_missing_file_raises_config_error PASSED [ 11%]
tests/test_milestone1_lifecycle.py::test_config_rejects_public_target_and_external_llm_url PASSED [ 16%]
tests/test_milestone1_lifecycle.py::test_target_scope_rejects_public_or_bypass_hosts[example.com] PASSED [ 22%]
tests/test_milestone1_lifecycle.py::test_target_scope_rejects_public_or_bypass_hosts[8.8.8.8] PASSED [ 27%]
tests/test_milestone1_lifecycle.py::test_target_scope_rejects_public_or_bypass_hosts[0.0.0.0] PASSED [ 33%]
tests/test_milestone1_lifecycle.py::test_target_scope_rejects_public_or_bypass_hosts[169.254.169.254] PASSED [ 38%]
tests/test_milestone1_lifecycle.py::test_target_scope_rejects_public_or_bypass_hosts[evil.com/x.lab] PASSED [ 44%]
tests/test_milestone1_lifecycle.py::test_target_scope_rejects_public_or_bypass_hosts[evil.com?.local] PASSED [ 50%]
tests/test_milestone1_lifecycle.py::test_target_scope_rejects_public_or_bypass_hosts[user@auth.lab] PASSED [ 55%]
tests/test_milestone1_lifecycle.py::test_target_scope_rejects_public_or_bypass_hosts[   ] PASSED [ 61%]
tests/test_milestone1_lifecycle.py::test_in_memory_sqlite_store_works_end_to_end PASSED [ 66%]
tests/test_milestone1_lifecycle.py::test_high_confidence_hypothesis_without_evidence_stays_indeterminate PASSED [ 72%]
tests/test_milestone1_lifecycle.py::test_cross_asset_and_cross_target_evidence_detection PASSED [ 77%]
tests/test_milestone1_lifecycle.py::test_deterministic_verification_present_refuted_and_conflicting PASSED [ 83%]
tests/test_milestone1_lifecycle.py::test_selective_state_invalidation_preserves_unrelated_claims PASSED [ 88%]
tests/test_milestone1_lifecycle.py::test_explicit_evidence_invalidation_tamper_and_provenance_checks PASSED [ 94%]
tests/test_milestone1_lifecycle.py::test_json_log_formatter_emits_valid_json PASSED [100%]

============================== 18 passed in 1.14s ==============================
```

## 2. Not Executed / Not Yet Implemented

- FastAPI endpoint integration tests: **Not executed** (FastAPI API layer is not yet implemented).
- Ollama LLM integration tests: **Not executed** (Ollama adapter is not yet implemented).
- Synthetic lab probe tests: **Not executed** (probe/target harness is not yet implemented).
