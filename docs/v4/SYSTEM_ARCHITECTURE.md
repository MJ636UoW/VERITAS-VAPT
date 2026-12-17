# System Architecture & Technical Method Specification (Phase 13)

**Framework Version:** `0.1.0` (`pyproject.toml`), Research Validation `v0.4-final-validation`  
**Verified Source Root:** `src/veritas_vapt/` & `src/veritas/`

---

## 1. Component & Trust-Boundary Overview

VERITAS-VAPT enforces a strict **epistemic airgap** between untrusted probabilistic inference (`src/veritas/llm/`) and trusted deterministic verification (`src/veritas_vapt/lifecycle.py`, `src/veritas/state/`, `src/veritas/recovery/`):

1. **Untrusted / Advisory Layer (`VeritasOllamaAssistant`, `src/veritas/llm/assistant.py`):**
   - Communicates exclusively with local Ollama (`http://127.0.0.1:11434`, `0.32.13`) over structured JSON output.
   - Enforces closed-world `cited_observation_ids` / `cited_evidence_ids` subset checks (`HALLUCINATED_REFERENCE`), bounded action allowlists (`ALLOWED_BOUNDED_ACTIONS`), and host-scope checks (`POLICY_REJECTED`).
   - Persists only advisory `VulnerabilityHypothesis(status=PROPOSED)` records; possesses zero write path to `ClaimStatus.VERIFIED`.
2. **Scope & Probe Execution Layer (`BoundedHttpProbeRunner`, `src/veritas/lab/probe_runner.py`):**
   - Validates `is_isolated_or_synthetic_host(host)` and membership in `TargetScope.allowed_hosts` plus explicit URL `allowed_paths`, blocking public targets or arbitrary shell execution via `ScopePolicyError`.
   - Emits UTC-timestamped `Observation` and canonical SHA-256 `EvidenceItem` records bound to `ProvenanceRecord` (`tool_name`, `tool_version`, `policy_version`, `source_execution_id`).
3. **Deterministic Persistence & Integrity Layer (`VeritasStore`, `src/veritas_vapt/storage.py`):**
   - SQLite storage preserving immutable historical `EvidenceItem`s, sequential `AssetStateVersion` snapshots, `ContradictoryEvidence`, and append-only `AuditEvent` records.
   - Canonical SHA-256 digests (`compute_canonical_sha256` on sorted JSON serialization) guard both evidence payloads and policy rules (`policy_record.rules_hash`).
4. **Claim Verification Core (`verify_claim_deterministically`, `src/veritas_vapt/lifecycle.py`):**
   - Supports **6** registered vulnerability claim classes (`ProofObligationRegistry`, `src/veritas_vapt/obligations.py`):
     1. `missing_security_header` -> requires `http_header_check`
     2. `reflected_xss` -> requires `http_reflection_check` AND `content_type_check`
     3. `exposed_debug_endpoint` -> requires `endpoint_probe`
     4. `sqli_injection` -> requires `sqli_differential_probe`
     5. `insecure_cookie` -> requires `cookie_flag_check`
     6. `auth_bypass` -> requires `endpoint_probe` AND `token_validation_check`
   - Any unregistered claim type (e.g., `sql_injection_error_based` in `MUT-08`, `insecure_session_cookie` in Docker lab, `VB-10`, `VB-22`) deterministically returns `INCONCLUSIVE (UNSUPPORTED_CLAIM_TYPE)`.
5. **State Reconciliation & Recovery Engines (`src/veritas/state/`, `src/veritas/recovery/`):**
   - State changes diff target component dictionaries (`ADDED | REMOVED | MODIFIED`) and match explicit `PropertyDependency` (`EXACT`, `PREFIX`, `ASSET_IDENTITY`) rules to invalidate only affected claims to `STALE` while preserving unrelated claims.
   - Recovery uses BFS traversal over SQLite task-dependency DAGs, classifies failures into eligible vs ineligible categories, enforces human approval gates (`PENDING_APPROVAL` -> `APPROVED`/`DENIED`), and caps retries at `max_retries`.

---

## 2. Known Architectural Failure Conditions Observed Empirically

1. **Probe Payload Marker Coupling (`probe_runner.py#L221`):** `endpoint_probe` hardcodes `"SYNTHETIC_DEBUG_EXPOSED" in body_text`, causing frozen VERITAS to reject genuine unauthenticated credential leakage on external OWASP Mutillidae II (`/passwords/accounts.txt`, `MUT-03`).
2. **Cookie Header Absence Edge Case (`probe_runner.py#L214-L217`):** `cookie_flag_check` treats missing `Set-Cookie` as empty string `""`, yielding `http_only=False` and `secure=False`; valid only when a session cookie was genuinely issued (verified via live header inspection on `MUT-04`).
3. **Single-Query-Param Probe Limit:** `HttpProbeSpec` supports at most one `?query_param=probe_marker` parameter per HTTP `GET` probe, preventing parameterized reflection tests on routed PHP endpoints using `?page=...&param=...`.
4. **LLM Provider Literal Constraint:** `ModelConfiguration.provider` currently enforces `Literal["ollama"]`, requiring non-LLM deterministic configs (`Config F`, `heldout_mutillidae`) to use `model_id="none"` under `provider="ollama"` when registering SQLite experiments.
