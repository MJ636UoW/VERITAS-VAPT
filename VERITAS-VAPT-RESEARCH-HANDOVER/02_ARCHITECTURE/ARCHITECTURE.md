# VERITAS-VAPT Formal System Architecture

## 1. Purpose and Runtime Constraints

VERITAS-VAPT is a single-node, modular research framework designed to evaluate whether a machine-checkable evidence lifecycle, deterministic claim verification, and state-aware evidence invalidation improve the reliability of AI-assisted vulnerability assessment and penetration testing (VAPT).

The system is intentionally structured as a **single-process modular monolith** (with an optional local Ollama daemon and local synthetic lab target process) to run reliably on a **Windows 10/11 workstation with 16 GB RAM, an NVIDIA GPU, Python, FastAPI, and SQLite**. Distributed message brokers, container orchestration, and microservices are explicitly omitted.

---

## 2. Implementation Status: Present vs. Proposed Future Work

Every architectural layer below is classified against the audited Milestone 1 repository (`pyproject.toml`, `config/default.yaml`, `src/veritas_vapt/*.py`, `tests/test_milestone1_lifecycle.py`).

| # | Architectural Component | Current Status (Audited Milestone 1) | Proposed Future Work (Milestones 2+) |
|---|---|---|---|
| 1 | Scope and policy enforcement | **Partial:** `config.py` (`PolicySettings`, local `LlmSettings.base_url`), `models.py` (`TargetScope`, `is_isolated_or_synthetic_host`), `storage.py` (`register_target` lab-type check). | Runtime tool-dispatch policy gate, HTTP allowlist check against `allowed_hosts`, mandatory policy injection, FastAPI `403` error mapping. |
| 2 | Asset and target-state management | **Partial:** `TargetScope`, `TargetStateSnapshot` (`state_hash`), `asset_id` and `component` strings on records, `state_epochs` SQLite table. | First-class `AssetRecord` registry binding `asset_id` to validated hosts/ports in `TargetScope.allowed_hosts`; multi-component dependency sets. |
| 3 | Observation collection | **Schema only:** `EvidenceRecord` schema and `VeritasStore.record_evidence` ingestion method. | Bounded, deterministic HTTP/lab probe adapters (no LLM shell execution) emitting typed `EvidenceRecord` observations. |
| 4 | LLM-based hypothesis generation | **Schema & config only:** `LlmSettings` in `config.py`/`default.yaml`, `Hypothesis` model, `record_hypothesis`. | Local Ollama REST adapter (`http://127.0.0.1:11434`), versioned prompt templates, structured JSON output parser, hypothesis promotion workflow. |
| 5 | Evidence storage and provenance | **Implemented (Core):** `EvidenceRecord`, `ProvenanceManifest`, strict SHA-256 `payload_sha256`, `VeritasStore` SQLite persistence. | Normalized `claim_evidence_links` table, full-envelope SHA-256 hash, frozen in-memory records, schema migration tooling. |
| 6 | Deterministic claim verification | **Implemented (Core):** `verify_claim_deterministically` (`lifecycle.py`) and atomic `VeritasStore.verify_claim` (`storage.py`). | Observation-type-specific structured evaluators beyond the boolean `finding_observed` payload convention. |
| 7 | State reconciliation | **Implemented (Core):** Component-diff selective invalidation in `advance_state_epoch` and cross-epoch verification in `lifecycle.py`. | Automated re-verification queue and epoch-rebinding workflow for `UNVERIFIED` / `INVALIDATED_STALE` claims. |
| 8 | Controlled recovery | **Partial:** SQLite transaction rollback, explicit exception hierarchy (`errors.py`), `invalidate_evidence` audit trail. | Idempotency keys, bounded probe/Ollama retry with circuit breaker, SQLite WAL backup/checkpoint helper. |
| 9 | Experiment management | **Partial:** `ProvenanceManifest` version tracking and preserved `verification_records` / `invalidation_events`. | `ExperimentRun` metadata entity, ablation toggles (with/without verification or invalidation), per-run DB isolation. |
| 10 | Reporting and evaluation | **Minimal:** Store query methods (`list_evidence`, `list_claims`, `list_verifications`, `list_invalidation_events`) and JSON logger. | FastAPI REST endpoints, Markdown/JSON report exporter, offline precision / false-finding / stale-leakage evaluator. |

---

## 3. High-Level Component Diagram

```mermaid
flowchart TD
    Operator["Research Operator / CLI / API Client"] -->|"Target, Hypothesis, Epoch, Verify Requests"| API["FastAPI Interface Layer (Proposed)"]
    API --> Policy["1. Scope and Policy Enforcement (Partial)"]
    Policy -->|"Validated Scope & Policy"| StateMgr["2. Asset and Target-State Management (Partial)"]
    Policy -->|"Authorized Probe Request"| Collector["3. Observation Collection Probes (Proposed)"]
    API -->|"Prompt Context + Prompt Version"| LLM["4. LLM Hypothesis Generator - Local Ollama (Proposed)"]

    LLM -->|"Unverified Hypothesis (Confidence != Evidence)"| Store["5. Evidence Storage and Provenance - SQLite (Implemented)"]
    Collector -->|"Immutable EvidenceRecord + SHA-256"| Store
    StateMgr -->|"Active TargetStateSnapshot + Epoch Diff"| Store

    Store -->|"Valid Asset-Matched Evidence + Epoch Map"| Verifier["6. Deterministic Claim Verification (Implemented)"]
    Verifier -->|"VerificationRecord + ClaimStatus"| Store
    StateMgr -->|"Component State Change"| Reconciler["7. State Reconciliation Engine (Implemented Core)"]
    Reconciler -->|"Selective STALE / INVALIDATED_STALE + InvalidationEvent"| Store

    Store --> Recovery["8. Controlled Recovery (Partial)"]
    Store --> ExpMgr["9. Experiment Management (Partial)"]
    Store --> Reporter["10. Reporting and Evaluation (Proposed)"]

    Collector -.->|"Bounded HTTP/Lab Probes Only"| LabTarget["Synthetic / Isolated Lab Target"]
    LLM -.->|"Local HTTP JSON API Only"| Ollama["Local Ollama Runtime (127.0.0.1:11434)"]
```

---

## 4. Component Specifications (1 to 10)

### 4.1 Scope and Policy Enforcement
* **Responsibilities:** Enforce safety and epistemic invariants at configuration load time and runtime boundaries. Block public targets, disallow arbitrary shell execution by LLMs, restrict LLM endpoints to local/isolated hosts, and verify target authorization metadata.
* **Implemented vs. Proposed:** Static config invariants (`PolicySettings`, `LlmSettings.base_url`), `TargetScope` host validation (`is_isolated_or_synthetic_host`), and `register_target` lab-type checks are **implemented**. Pre-execution probe allowlist enforcement and FastAPI HTTP policy middleware are **proposed**.
* **Input / Output Contract:**
  * *Input:* `config/default.yaml`, `TargetScope`, proposed tool-action target host/URL.
  * *Output:* Validated `VeritasConfig` / `TargetScope` or explicit `ConfigError` / `ScopePolicyError`.
* **Data Ownership:** Owns `PolicySettings` and authorization rules (`allowed_lab_types`, `allowed_hosts`). Does not own evidence or claims.
* **Failure Cases:** Missing/invalid YAML (`ConfigError`), public IP/domain or SSRF URL (`ValidationError` / `ScopePolicyError`), unconfigured `policy=None` in standalone `VeritasStore` calls.

### 4.2 Asset and Target-State Management
* **Responsibilities:** Maintain registered lab targets, per-target asset identities, and monotonically versioned `TargetStateSnapshot` epochs (`state_version`, `components`, `state_hash`, `is_active`).
* **Implemented vs. Proposed:** `TargetScope`, `TargetStateSnapshot`, `get_active_epoch`, and `advance_state_epoch` are **implemented**. A dedicated `assets` table validating `asset_id` against `TargetScope.allowed_hosts` and multi-component dependency arrays are **proposed**.
* **Input / Output Contract:**
  * *Input:* `TargetScope`, `initial_components: dict[str, str]`, or `new_components: dict[str, str]` + `reason`.
  * *Output:* `(TargetScope, TargetStateSnapshot)` or `(TargetStateSnapshot, InvalidationEvent)`.
* **Data Ownership:** Owns `targets` and `state_epochs` tables.
* **Failure Cases:** Unchanged `components` hash on epoch advancement (`StorageError`), missing target or missing active epoch (`NotFoundError`), duplicate active epoch prevented by `idx_one_active_epoch`.

### 4.3 Observation Collection
* **Responsibilities:** Execute deterministic, read-only or bounded non-destructive lab probes against authorized targets and package raw observations into `EvidenceRecord` objects with matching `ProvenanceManifest` metadata.
* **Implemented vs. Proposed:** `EvidenceRecord` contract is **implemented**; actual probe runners (e.g., HTTP header/endpoint/reflection probes) are **proposed**.
* **Input / Output Contract:**
  * *Input:* Authorized `TargetScope`, active `epoch_id`, `asset_id`, `component`, probe parameters.
  * *Output:* `EvidenceRecord` (`status = VALID`, `source_tool == provenance.tool_name`, strict JSON `payload`, `payload_sha256`).
* **Data Ownership:** Produces transient probe outputs transferred immediately to Evidence Storage.
* **Failure Cases:** Target unreachable/timeout, non-JSON output, `source_tool` mismatch, attempt to record `VALID` evidence into an inactive epoch (`EvidenceIntegrityError`).

### 4.4 LLM-Based Hypothesis Generation
* **Responsibilities:** Query a local open-source model via Ollama to propose candidate vulnerability hypotheses (`Hypothesis`) from target context. Never executes shell commands, never emits verified findings, and never treats `model_confidence` as evidence.
* **Implemented vs. Proposed:** `LlmSettings` and `Hypothesis` model + `record_hypothesis` are **implemented**. The Ollama HTTP adapter and prompt template registry are **proposed**.
* **Input / Output Contract:**
  * *Input:* Target/asset summary, prompt template (`prompt_version`), `LlmSettings` (`base_url`, `default_model`).
  * *Output:* `Hypothesis` (`status = PROPOSED`, optional `model_confidence` in `[0.0, 1.0]`, `ProvenanceManifest`).
* **Data Ownership:** Produces `Hypothesis` rows (`hypotheses` table); cannot modify `claims` or `evidence_records`.
* **Failure Cases:** Ollama daemon offline/timeout, malformed JSON output from LLM, GPU/RAM OOM on 16 GB host (handled by discarding unparseable output or recording failed attempt without promoting to `Claim`).

### 4.5 Evidence Storage and Provenance
* **Responsibilities:** Provide ACID SQLite persistence for targets, epochs, evidence, hypotheses, claims, verification audits, and invalidation events. Preserve negative, failed, stale, and invalidated records.
* **Implemented vs. Proposed:** `VeritasStore` (`storage.py`) is **implemented** (including `:memory:` support and foreign-key enforcement). Normalized `claim_evidence_links` and full-envelope SHA-256 hashing are **proposed**.
* **Input / Output Contract:**
  * *Input:* Domain models (`EvidenceRecord`, `Hypothesis`, `Claim`, `VerificationRecord`, `InvalidationEvent`).
  * *Output:* Persisted records or `StorageError` / `NotFoundError` / `EvidenceIntegrityError`.
* **Data Ownership:** Sole owner of SQLite database (`data/veritas_vapt.db`).
* **Failure Cases:** SQLite lock/I/O error (`StorageError`), corrupted JSON/enum row (`StorageError`), foreign-key violation (`StorageError`).

### 4.6 Deterministic Claim Verification
* **Responsibilities:** Evaluate a `Claim` purely from machine-checkable `VALID` evidence matching `(target_id, asset_id, component, expected_observation_type)` and unchanged state epoch, verifying SHA-256 payload integrity.
* **Implemented vs. Proposed:** `verify_claim_deterministically` (`lifecycle.py`) and atomic `VeritasStore.verify_claim` (`storage.py`) are **implemented**. Structured tool-specific predicate evaluators are **proposed**.
* **Input / Output Contract:**
  * *Input:* `Claim`, active `TargetStateSnapshot`, candidate `EvidenceRecord` set, `epochs_by_id`, optional `candidate_evidence_ids`.
  * *Output:* Immutable `VerificationRecord` (`VERIFIED_PRESENT`, `REFUTED`, or `INDETERMINATE_MISSING_EVIDENCE`).
* **Data Ownership:** Produces `VerificationRecord` rows and updates `Claim.status` + `Claim.supporting_evidence_ids` atomically.
* **Failure Cases:** Payload SHA-256 mismatch (`EvidenceIntegrityError`), explicit cross-asset or cross-target evidence binding (`EvidenceIntegrityError`), missing/stale/conflicting evidence (`INDETERMINATE_MISSING_EVIDENCE`).

### 4.7 State Reconciliation
* **Responsibilities:** Propagate target state changes selectively so only evidence and claims depending on modified (or unscoped) components become `STALE` / `INVALIDATED_STALE`, leaving unrelated claims intact.
* **Implemented vs. Proposed:** Selective `advance_state_epoch` propagation and `_component_unchanged_across_epochs` are **implemented**. Automated re-verification scheduling for `INVALIDATED_STALE` claims is **proposed**.
* **Input / Output Contract:**
  * *Input:* `target_id`, `new_components`, non-empty `reason`.
  * *Output:* New active `TargetStateSnapshot` and `InvalidationEvent` listing `changed_components`, `invalidated_evidence_ids`, and `downgraded_claim_ids`.
* **Data Ownership:** Updates `state_epochs`, affected `evidence_records.status`, affected `claims.status`, and appends `invalidation_events`.
* **Failure Cases:** Blank reason or unchanged components (`StorageError`); unscoped (`component=None`) claims conservatively downgraded.

### 4.8 Controlled Recovery
* **Responsibilities:** Ensure failures leave the database consistent and auditable, support explicit evidence invalidation (`invalidate_evidence`), and prevent silent fallback to unverified claims.
* **Implemented vs. Proposed:** SQLite transaction rollback, explicit error hierarchy, and `invalidate_evidence` + `InvalidationEvent` logging are **implemented**. Retry/backoff policies, idempotency keys, and WAL backup utilities are **proposed**.
* **Input / Output Contract:**
  * *Input:* `evidence_id` + `reason`, or failed transaction / runtime exception.
  * *Output:* Rolled-back transaction or downgraded `Claim` list + `InvalidationEvent`.
* **Data Ownership:** Audits recovery actions via `invalidation_events` and structured JSON logs.
* **Failure Cases:** Re-invalidating already `INVALIDATED` evidence (`StorageError`), partial crash recovery without WAL checkpointing (proposed mitigation).

### 4.9 Experiment Management
* **Responsibilities:** Track model, prompt, tool, and policy versions (`ProvenanceManifest`) across every artifact and manage controlled benchmark/ablation runs on synthetic targets.
* **Implemented vs. Proposed:** `ProvenanceManifest` on models is **implemented**. An `ExperimentRun` table, seed/hyperparameter capture, and ablation harness are **proposed**.
* **Input / Output Contract:**
  * *Input:* Experiment configuration (model ID, prompt version, ablation flags, synthetic target fixture).
  * *Output:* Isolated experiment database and complete `ProvenanceManifest` audit trail.
* **Data Ownership:** Proposed `experiment_runs` table and run manifests.
* **Failure Cases:** Unrecorded model/prompt changes or shared mutable DB across ablation runs (mitigated by per-run DB paths and immutable `ProvenanceManifest`).

### 4.10 Reporting and Evaluation
* **Responsibilities:** Export verified findings separately from unverified hypotheses, refuted claims, and indeterminate/stale records, and compute reliability metrics for research evaluation.
* **Implemented vs. Proposed:** Store list/query methods and JSON logging are **implemented**. FastAPI endpoints, report generators, and evaluation metric scripts are **proposed**.
* **Input / Output Contract:**
  * *Input:* `target_id` or `run_id` query against `VeritasStore`.
  * *Output:* Structured JSON/Markdown report separating `VERIFIED_PRESENT`, `REFUTED`, `INDETERMINATE_MISSING_EVIDENCE`, `INVALIDATED_STALE`, and `PROPOSED` hypotheses.
* **Data Ownership:** Read-only consumer of `VeritasStore`.
* **Failure Cases:** Misreporting `PROPOSED` hypotheses or `INDETERMINATE_MISSING_EVIDENCE` claims as verified findings or absent vulnerabilities (explicitly forbidden by schema and verification policy).

---

## 5. Workstation Resource Profile (Windows, 16 GB RAM)

* **Single Python Process:** FastAPI (`uvicorn` single worker) + `VeritasStore` (SQLite) consumes minimal RAM (< 200 MB).
* **Single Local Ollama Model:** Keep only one quantized model loaded in GPU/system RAM at a time (e.g., 7B–8B Q4/Q5 model fitting within 6–8 GB VRAM/RAM), leaving headroom for Windows OS, synthetic lab target, and test suite.
* **File-Backed SQLite:** Avoids separate database server overhead while preserving full ACID durability and queryability for offline paper analysis.
