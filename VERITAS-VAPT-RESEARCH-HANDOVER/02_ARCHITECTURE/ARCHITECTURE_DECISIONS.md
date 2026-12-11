# VERITAS-VAPT Architecture Decision Records (ADRs)

## ADR-001: Single-Process Modular Monolith with SQLite and Local Ollama
* **Status:** Accepted (`VeritasStore` SQLite **Implemented**; FastAPI and Ollama client **Proposed**)
* **Context:** The target research workstation is Windows 10/11 with 16 GB RAM, an NVIDIA GPU, and no paid external APIs.
* **Decision:** Implement VERITAS-VAPT as a single-process Python package using FastAPI for HTTP orchestration, SQLite for ACID persistence, and a local Ollama daemon over loopback HTTP (`127.0.0.1:11434`). Avoid microservices, message queues, and external database servers.
* **Consequences:** Minimizes memory overhead so a quantized local LLM fits comfortably within 16 GB RAM alongside the OS and synthetic lab target, while allowing self-contained, reproducible experiment databases. Trade-off: single-writer SQLite concurrency limits high-throughput multi-node scaling, which is out of scope for this research prototype.

## ADR-002: Structural Separation of LLM Hypotheses and Verifiable Claims
* **Status:** Accepted and **Implemented** (`models.py`, `storage.py`)
* **Context:** Unconstrained LLM VAPT agents frequently conflate speculative hypotheses with confirmed vulnerabilities.
* **Decision:** Model `Hypothesis` (`status = PROPOSED | DISCARDED | PROMOTED_TO_CLAIM`) and `Claim` (`status = UNVERIFIED | VERIFIED_PRESENT | REFUTED | INDETERMINATE_MISSING_EVIDENCE | INVALIDATED_STALE`) as separate entities and database tables, with `model_confidence` restricted to `Hypothesis`.
* **Consequences:** Guarantees by construction that an LLM cannot directly insert a verified finding. Requires an explicit promotion and deterministic verification step.

## ADR-003: Non-Evidential Treatment of Model Confidence
* **Status:** Accepted and **Implemented** (`lifecycle.py`)
* **Context:** LLM probability/confidence estimates do not establish ground truth in security testing.
* **Decision:** Exclude `Hypothesis.model_confidence` entirely from `verify_claim_deterministically`.
* **Consequences:** Enables direct experimental comparison between high-confidence unverified hypotheses and evidence-verified claims without polluting verification outcomes.

## ADR-004: Explicit Separation of Refuted vs. Missing-Evidence Outcomes
* **Status:** Accepted and **Implemented** (`models.py`, `lifecycle.py`, `config.py`)
* **Context:** Treating failed, timed-out, or missing probes as "vulnerability absent" creates silent false negatives.
* **Decision:** Require explicit valid negative evidence (`finding_observed == false`) for `REFUTED`, and emit `INDETERMINATE_MISSING_EVIDENCE` whenever evidence is absent, stale, invalidated, malformed, or conflicting (`treat_missing_evidence_as_absent: false`).
* **Consequences:** Prevents silent false negatives and preserves negative/conflicting experimental outcomes for evaluation.

## ADR-005: Asset-Bound Evidence and Explicit Cross-Asset Rejection
* **Status:** Accepted and **Implemented** (`models.py`, `lifecycle.py`, `storage.py`); `AssetRecord` registry **Proposed**
* **Context:** Multi-host or multi-service lab targets under one `target_id` risk cross-asset evidence confusion when probes share the same `observation_type`.
* **Decision:** Bind `asset_id` on `EvidenceRecord`, `Hypothesis`, and `Claim`. Pool verification ignores evidence from mismatched assets (recording excluded assets in the rationale), and explicit `candidate_evidence_ids` bindings to another asset or target raise `EvidenceIntegrityError`.
* **Consequences:** Prevents cross-asset false verification. Future work will add an `AssetRecord` table linking `asset_id` directly to `TargetScope.allowed_hosts`.

## ADR-006: Selective Component-Scoped State Invalidation
* **Status:** Accepted and **Implemented** (`lifecycle.py`, `storage.py`); re-verification queue **Proposed**
* **Context:** Blindly invalidating an entire target's evidence on a single-service patch destroys valid observations for unchanged components; conversely, ignoring state changes allows stale findings.
* **Decision:** Track `TargetStateSnapshot.components` per epoch and optional `component` keys on `EvidenceRecord` and `Claim`. On `advance_state_epoch`, compute `changed_components` and invalidate only evidence/claims bound to changed components or unscoped (`component=None`), while keeping unchanged-component claims valid.
* **Consequences:** Preserves valid evidence across unaffected services while remaining conservatively safe-by-default for unscoped (`component=None`) records.

## ADR-007: Strict JSON Canonical Digests and Scope Hardening
* **Status:** Accepted and **Implemented** (`models.py`, `config.py`); full-envelope hashing **Proposed**
* **Context:** Coercing non-JSON Python types via `default=str` caused hash/SQLite mismatches, and suffix-only hostname checks allowed path/SSRF bypasses.
* **Decision:** Enforce strict JSON (`allow_nan=False`) in `compute_canonical_sha256`, enforce strict DNS hostname regex + RFC1918/loopback/ULA checks in `is_isolated_or_synthetic_host`, and apply the same host check to `LlmSettings.base_url`.
* **Consequences:** Eliminates serialization divergence and blocks external/cloud-metadata URLs in configuration and target registration.

## ADR-008: No Arbitrary Shell Execution by LLMs
* **Status:** Accepted and **Implemented** at policy/config layer (`config.py`, `default.yaml`); deterministic probe runner **Proposed**
* **Context:** Allowing an LLM to generate and execute arbitrary shell commands creates unacceptable safety risks on the host and target.
* **Decision:** Lock `allow_llm_shell_execution: false` in `PolicySettings` and restrict future observation collection to typed, deterministic Python probe functions targeting explicitly authorized lab hosts.
* **Consequences:** Constrains expressiveness to implemented probe types, trading arbitrary command flexibility for deterministic safety and reproducibility.
