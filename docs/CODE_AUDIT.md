# VERITAS-VAPT Code Audit

**Audit Date:** 2026-12-11
**Scope:** Complete inspection of the Milestone 1 repository (`pyproject.toml`, `config/default.yaml`, `src/veritas_vapt/*.py`, `tests/test_milestone1_lifecycle.py`, `README.md`, and `docs/architecture.md`).

## 1. Inventory of Inspected Components

| Component | Status in Repository | Audit Summary |
|---|---|---|
| `pyproject.toml` | Present | Minimal dependencies (`pydantic`, `pyyaml`, `pytest`). FastAPI/Ollama not yet added. |
| `src/veritas_vapt/config.py` | Present | External YAML loader + Pydantic policy invariants; hardened local-only `llm.base_url`. |
| `src/veritas_vapt/models.py` | Present | Domain schemas; fixed hostname bypass, added `asset_id` and `component` binding, strict JSON digests. |
| `src/veritas_vapt/lifecycle.py` | Present | Deterministic verifier; fixed cross-asset detection and component-scoped epoch validation. |
| `src/veritas_vapt/storage.py` | Present | SQLite store; fixed `:memory:` bug, atomic verification, selective invalidation, DB constraints. |
| `src/veritas_vapt/logging_setup.py` | Present | Single-line JSON formatter; minor fallback on unknown log level noted. |
| `src/veritas_vapt/errors.py` | Present | Explicit domain exception hierarchy. |
| Ollama integration | **Not implemented** | Configuration fields exist in `config/default.yaml`; no runtime Ollama client exists yet. |
| FastAPI endpoints | **Not implemented** | No HTTP API module (`api.py` / `main.py`) exists yet. |
| Research protocol | **Not implemented** | No dedicated `docs/RESEARCH_PROTOCOL.md` exists yet. |

---

## 2. Detailed Findings by Audit Category

### 2.1 Runtime Errors
1. **In-memory SQLite failure (Fixed):** `VeritasStore(":memory:")` previously closed the SQLite connection after `_init_schema()` and opened a new empty `:memory:` connection on every operation, causing `no such table: targets`. Fixed by retaining a persistent connection for `:memory:` stores (`storage.py`).
2. **Digest vs. storage serialization mismatch (Fixed):** `compute_canonical_sha256` previously used `json.dumps(..., default=str)`, allowing objects such as `set` or `datetime` to pass Pydantic validation and then raise `TypeError` in `storage.py` (`json.dumps` without `default=str`). Fixed by enforcing strict JSON serializability (`allow_nan=False`, no `default=str`) inside `compute_canonical_sha256` (`models.py`).

### 2.2 Incorrect or Incomplete Validation
1. **Cross-asset evidence confusion (Critical — Fixed):** `EvidenceRecord` and `Claim` previously lacked an `asset_id` field, and `verify_claim_deterministically` matched records solely by `(target_id, state_epoch_id, status, observation_type)`. Evidence from `billing.lab` could verify a claim about `auth.lab` within the same target. Fixed by adding `asset_id` to `EvidenceRecord`, `Hypothesis`, and `Claim`, filtering pool scans by `asset_id`, reporting excluded unrelated assets in the verification rationale, and raising `EvidenceIntegrityError` when explicit `candidate_evidence_ids` reference a different `target_id`, `asset_id`, or `component` (`models.py`, `lifecycle.py`, `storage.py`).
2. **Hostname validation bypass (Critical — Fixed):** `is_isolated_or_synthetic_host` previously relied on `.endswith((".local", ".internal", ".lab", ".synthetic", ".test"))` without validating hostname characters, allowing strings such as `"evil.com/x.lab"` or `"evil.com?.local"`, and accepted `0.0.0.0` / `169.254.169.254` via `ipaddress.is_private`. Fixed by enforcing strict DNS character regex, loopback/RFC1918/ULA checks, and rejecting unspecified/multicast/link-local addresses (`models.py`).
3. **Unconstrained `llm.base_url` (Fixed):** `LlmSettings.base_url` previously accepted any non-empty string, including external paid API URLs. Fixed by requiring `http`/`https` and validating the parsed hostname with `is_isolated_or_synthetic_host` (`config.py`).
4. **Blank string acceptance (Fixed):** `Field(min_length=1)` previously accepted whitespace-only strings (`"   "`). Added stripping validators on required identifier and text fields (`models.py`, `config.py`).

### 2.3 Database Consistency Problems
1. **Missing uniqueness constraints on `state_epochs` (Fixed):** Added `UNIQUE (target_id, state_version)` and partial unique index `idx_one_active_epoch ON state_epochs (target_id) WHERE is_active = 1` (`storage.py`).
2. **Missing foreign keys on `invalidation_events` (Fixed):** Added foreign keys on `previous_epoch_id` and `new_epoch_id` referencing `state_epochs(epoch_id)` (`storage.py`).
3. **Non-atomic `verify_claim` transaction (Fixed):** `verify_claim` previously used separate read and write connections, creating a TOCTOU window against `advance_state_epoch`. Consolidated read, verification, claim update, and audit insert into a single transaction (`storage.py`).
4. **JSON-encoded `supporting_evidence_ids_json` (Deferred):** `claims.supporting_evidence_ids_json` remains a JSON array rather than a normalized join table; noted in `docs/KNOWN_LIMITATIONS.md`.

### 2.4 Missing Error Handling
1. **Corrupted row deserialization (Fixed):** JSON/enum/ISO-timestamp parsing in `_row_to_epoch`, `_row_to_evidence`, `_row_to_claim`, `get_target`, `get_hypothesis`, `list_verifications`, and `list_invalidation_events` now catches `json.JSONDecodeError` and `ValueError` and raises `StorageError` (`storage.py`).
2. **Invalid log level fallback (Low — Deferred):** `configure_logging` falls back to `INFO` for unknown string levels when called directly outside `VeritasConfig`.

### 2.5 Incorrect Status Transitions
1. **Duplicate/discarded hypothesis promotion (Fixed):** `promote_hypothesis_to_claim` now rejects hypotheses whose status is not `PROPOSED` and verifies asset alignment if `asset_id` is supplied (`storage.py`).
2. **Silent re-invalidation & missing audit event (Fixed):** `invalidate_evidence` now rejects already-`INVALIDATED` evidence and records an `InvalidationEvent` (`storage.py`).
3. **Re-verifying `INVALIDATED_STALE` unscoped claims:** Calling `verify_claim` on an `INVALIDATED_STALE` claim without collecting new active-epoch evidence transitions its status to `INDETERMINATE_MISSING_EVIDENCE` (preserving the prior `InvalidationEvent` and appending a new `VerificationRecord`).

### 2.6 Evidence Identity and Provenance Weaknesses
1. **`source_tool` vs. `provenance.tool_name` mismatch (Fixed):** `EvidenceRecord` now enforces `source_tool == provenance.tool_name` (`models.py`).
2. **Status vs. `invalidation_reason` mismatch (Fixed):** `EvidenceRecord` rejects `VALID` records carrying an `invalidation_reason` and requires a non-empty `invalidation_reason` on `STALE`/`INVALIDATED` records (`models.py`).
3. **In-memory mutability & digest scope (Deferred):** `EvidenceRecord.payload` is a mutable Python `dict`, and `payload_sha256` hashes only `payload` rather than the full metadata envelope (`target_id`, `asset_id`, `state_epoch_id`, `provenance`). Documented in `docs/KNOWN_LIMITATIONS.md`.

### 2.7 State-Version Handling Problems
1. **Blind epoch-wide invalidation (Critical — Fixed):** `advance_state_epoch` previously marked all `VALID` evidence in the prior epoch `STALE` and downgraded all `VERIFIED_PRESENT`/`REFUTED` claims in the prior epoch to `INVALIDATED_STALE`, regardless of which component changed. Fixed by computing `changed_components` between `previous_epoch.components` and `new_components`, marking `VALID` evidence `STALE` only when its `component` is `None` (unscoped) or in `changed_components`, and downgrading only claims whose `supporting_evidence_ids` became stale or whose `component` is `None` or in `changed_components`. Both `VeritasStore` and `verify_claim_deterministically` independently verify unchanged component versions across epochs (`lifecycle.py`, `storage.py`).

### 2.8 Security Weaknesses
1. **No arbitrary LLM shell execution exists:** Confirmed no `subprocess`, `os.system`, or shell execution paths exist anywhere in `src/veritas_vapt/`.
2. **Host/URL SSRF & public-target bypasses closed:** Fixed `is_isolated_or_synthetic_host` and `LlmSettings.base_url` validation (`models.py`, `config.py`).
3. **Runtime `allowed_hosts` check during evidence ingestion (Deferred):** `TargetScope.allowed_hosts` is validated at target registration, while `EvidenceRecord.asset_id` is currently an opaque non-empty identifier not yet cross-checked against `allowed_hosts` when `asset_id` represents a hostname. Documented in `docs/KNOWN_LIMITATIONS.md`.

### 2.9 Missing Tests
Added tests in `tests/test_milestone1_lifecycle.py` for:
- Cross-asset and cross-target evidence detection (both implicit pool exclusion and explicit `candidate_evidence_ids` rejection).
- Selective component-scoped state invalidation preserving unrelated claims and evidence.
- `:memory:` SQLite persistence.
- Hostname/IP SSRF bypass patterns and external `llm.base_url` rejection.
- Duplicate hypothesis promotion rejection, `source_tool` provenance consistency, and strict JSON payload validation.

Still missing (because the corresponding modules are not yet implemented): FastAPI endpoint integration tests, Ollama adapter tests, and synthetic target harness tests.

### 2.10 Documentation Discrepancies
1. `docs/architecture.md` previously implied dependency-based invalidation before selective invalidation was actually implemented; updated to match the fixed selective invalidation design.
2. `config/default.yaml` defines `llm` settings (`ollama`, `llama3.1:8b`, `prompt-v0.1.0`), which are validated at startup but not yet consumed by an LLM adapter.
3. `README.md` accurately lists FastAPI, Ollama adapter, and synthetic target harness as upcoming, and no research protocol document exists yet.
