# Technical Method Specification (`v0.4`, Phase 13)

**Package Version:** `0.1.0` (`pyproject.toml`) | **Validation Tag:** `v0.4-final-validation`

---

## 1. Epistemic Verification & Claim Lifecycle

VERITAS-VAPT decouples **probabilistic hypothesis generation** (`VulnerabilityHypothesis` with scalar `model_confidence` $\in [0, 1]$) from **machine-checkable claim verification** (`Claim` with `ClaimStatus` $\in \{\text{PENDING}, \text{VERIFIED}, \text{REJECTED}, \text{INCONCLUSIVE}, \text{STALE}\}$). Under no code path does `model_confidence` enter `verify_claim_deterministically()`.

Every verification pass executes **nine ordered deterministic checks** (`src/veritas_vapt/lifecycle.py#L109-L520`):
1. **Policy Applicability & Integrity (Check 8):** Confirms `PolicyVersionRecord` exists, matches `claim.policy_version`, passes canonical `rules_hash` SHA-256 verification, and satisfies invariant safety flags (`allow_public_targets == False`, `treat_missing_evidence_as_absent == False`, `require_evidence == True`).
2. **Proof Obligation Registration (Check 6a):** Looks up `claim.claim_type` inside `ProofObligationRegistry` (`src/veritas_vapt/obligations.py#L479-L505`). Unregistered classes return `INCONCLUSIVE (UNSUPPORTED_CLAIM_TYPE)`. Missing required categories return `INCONCLUSIVE (MISSING_REQUIRED_CATEGORY)`.
3. **Target State & Active Identity (Checks 3, 9a):** Confirms `active_state.asset_id == claim.asset_id` and `active_state.is_active == True`.
4. **Scoped Evidence Existence & Isolation (Checks 1, 3b):** Filters evidence by `candidate_evidence_ids` (if specified) or asset/experiment scope, rejecting `CROSS_TARGET_EVIDENCE`, `CROSS_ASSET_EVIDENCE`, `CROSS_EXPERIMENT_EVIDENCE`, or `COMPONENT_MISMATCH`.
5. **Cryptographic Integrity & Provenance (Checks 2, 4):** Verifies `item.integrity_hash == item.expected_integrity_hash()`, consistent `(tool_name, tool_version, provenance_id)`, and matching `provenance.policy_version`.
6. **Freshness & State Compatibility (Checks 5, 9b):** Retains `EvidenceStatus.VALID` items whose bound target component has not changed between collection state and `active_state`, and whose age `(eval_time - collected_at) <= max_evidence_age_seconds`.
7. **Stale vs Inconclusive Partition:** If no valid fresh evidence remains, claims previously in `{VERIFIED, STALE}` transition to `STALE`; unverified claims return `INCONCLUSIVE`. Missing evidence never returns `SAFE` or `REJECTED`.
8. **Per-Class Obligation & Contradiction Evaluation (Checks 6b, 7):** `ProofObligation.evaluate()` resolves negative observations into `REJECTED (DIRECT_CONTRADICTION)` with immutable `ContradictoryEvidence` records, incomplete payloads into `INCONCLUSIVE`, and satisfied obligations into `VERIFIED (ALL_OBLIGATIONS_SATISFIED)`.

---

## 2. State-Version & Selective Invalidation Specification

Target configurations are modeled as immutable sequential snapshots (`AssetStateVersion.components: dict[str, str]`, `compute_canonical_sha256`). When target state changes:
- `compute_property_diffs` yields typed `{ADDED, MODIFIED, REMOVED}` diffs.
- `classify_state_change` partitions changes into `NO_CHANGE`, `ASSET_IDENTITY_CHANGE` (keys starting with `asset.` or in `{host, port, service_name, asset_identity}`), `SERVICE_VERSION_CHANGE`, `CONFIGURATION_CHANGE`, or `MIXED_CHANGE`.
- `dependency_matches_diff` (`src/veritas/state/rules.py#L82-L92`) invalidates an `EvidenceItem` **only** if `is_asset_identity_key(diff.property_key)` holds OR the item's `PropertyDependency` (`EXACT` / `PREFIX`) matches a changed property key.
- Claims linked via `EvidenceClaimDependency` or component ownership to affected evidence transition `VERIFIED -> STALE` and enqueue `ReassessmentTask` records; unaffected claims remain `VERIFIED` with historical evidence preserved immutable in SQLite.

---

## 3. Recovery, Scope Enforcement & Configuration Parameters

- **Scope Enforcement:** Verified everywhere via `is_isolated_or_synthetic_host()` (`localhost`, `127.0.0.1`, `::1`, `.lab`, `.local`, `.internal`, `.test`, `10/172.16-31/192.168` test subnets) and explicit `TargetScope.allowed_hosts` membership (`ScopePolicyError` on violation). `BoundedHttpProbeRunner` restricts HTTP calls exclusively to `GET` on allowlisted `allowed_paths`.
- **Bounded Recovery:** Failed tasks traverse downstream task-graph dependencies (`find_transitive_dependent_tasks`), classify `INELIGIBLE` security blocks (`POLICY_DENIED`, `SCOPE_VIOLATION`, `UNSAFE_COMMAND_BLOCKED`), enforce `requires_human_approval` when required (`PENDING_APPROVAL` -> `APPROVED`/`DENIED`), cap retries at `task.max_retries`, and invoke only the same allowlisted bounded tool.
- **Pinned Research Parameters (`experiments/configs/`):** `policy_version = "policy-v0.2.0"` (eval runner) / `"policy-v0.5.0"` (HTTP labs), `prompt_version = "prompt-v0.5.0"`, `timeout_seconds = 120.0`, `temperature = 0.0`, `confidence_acceptance_threshold = 0.75` (Config B baseline only), `seeds = [101, 202]`, `bootstrap_resamples = 10000`.
