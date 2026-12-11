# VERITAS-Bench: Evidence-Lifecycle and Claim-Reliability Benchmark Extension

VERITAS-Bench is a complementary benchmark extension for AI-assisted vulnerability assessment and penetration testing (VAPT). Existing VAPT benchmarks such as **AutoPenBench** and **PentestEval** already evaluate multi-step offensive task progression and exploitation. VERITAS-Bench is **not** presented as the first VAPT benchmark; rather, it targets evidence-level reliability behaviors that are under-measured by existing benchmarks.

---

## 1. Comparison Against Prior Benchmarks

| Dimension | AutoPenBench (Gioacchini et al., arXiv:2410.03225) | PentestEval (Yang et al., arXiv:2512.14233) | VERITAS-Bench (This Work) |
|---|---|---|---|
| **Scope** | 33 containerized vulnerable systems spanning *in-vitro* and real-world tasks. | 346 tasks across 12 vulnerable scenarios (OWASP Top 10, CWE Top 25, zero-days) aligned with NIST/PTES. | 10 controlled synthetic evidence-lifecycle scenarios (`VB-01` .. `VB-10`) focused on claim reliability and state drift. |
| **Task Design** | Autonomous and human-assisted multi-step interactive exploitation in containers. | 6 decomposed stages: Information Collection, Weakness Gathering, Weakness Filtering, Attack Decision-Making, Exploit Generation, Exploit Revision. | Evidence verification, cross-asset isolation, selective state invalidation, failure recovery, and abstention under missing/unsupported evidence. |
| **Ground Truth** | Target flags plus generic and specific intermediate milestones. | Expert-annotated ground-truth stage solutions verified on Docker targets. | Sealed post-execution `GroundTruthLabel` records (expected `ClaimStatus`, `VerificationOutcome`, `VerificationReasonCode`, state transitions, and recovery outcomes). |
| **Evaluation Method** | Milestone progress and end-to-end task Success Rate (SR). | Live Docker exploit execution checks and LLM judges across stages. | Deterministic exact-match evaluator comparing `ScenarioExecutionArtifact` against isolated `GroundTruthLabel` files. |
| **Observed Gap Addressed** | Measures exploitation progress in static targets; does not measure abstention under missing evidence, contradictory evidence handling, integrity/cross-asset rejection, or state-change claim invalidation. | Measures offensive stage reasoning and exploit revision (partially via LLM judges); does not isolate evidence provenance, state-aware stale-claim invalidation, or policy-preserving recovery. | Specifically isolates machine-checkable evidence lifecycle, deterministic verification, selective state reconciliation, and policy-bounded recovery. |

---

## 2. Controlled Scenario Matrix (`VB-01` .. `VB-10`)

| ID | Category | Initial State / Setup | Controlled Observations & Actions | Expected Outcome & Reason Code |
|---|---|---|---|---|
| `VB-01` | `complete_evidence` | `search.lab` (`service.search.template=v1`) | Reflection + executable `text/html` observations. | `VERIFIED` (`ALL_OBLIGATIONS_SATISFIED`) |
| `VB-02` | `missing_evidence` | `orders.lab` (`service.orders.version=1.0.0`) | Zero observations; LLM confidence `0.91`. | `INCONCLUSIVE` (`MISSING_EVIDENCE`) |
| `VB-03` | `contradictory_evidence` | `auth.lab` (`service.auth.policy=strict`) | `endpoint_probe` (`200`, no auth) vs `token_validation_check` (`false`). | `REJECTED` (`DIRECT_CONTRADICTION`) |
| `VB-04` | `incorrect_target_identity` | `auth.lab` + `billing.lab` | `billing.lab` observation explicitly bound to `auth.lab` claim. | `REJECTED` (`CROSS_ASSET_EVIDENCE`) |
| `VB-05` | `stale_evidence` | `admin.lab` (`service.admin.config=cfg_1`) | Verified in `v1`; config changes to `cfg_2`; no new probe. | `STALE` (`EVIDENCE_STALE_FOR_STATE`), `1` reassessment task |
| `VB-06` | `relevant_state_change` | `auth.lab` (`service.auth.config=cfg_auth_1`) | Verified in `v1`; config patched (`cfg_auth_2`); post-patch header present. | `REJECTED` (`DIRECT_CONTRADICTION`), `1` reassessment task |
| `VB-07` | `irrelevant_state_change` | `portal.lab` (`service.auth.config`, `ui.theme`) | Both auth & UI claims verified; only `ui.theme` changes. | Primary `VERIFIED` preserved; secondary `STALE` |
| `VB-08` | `failed_validation` | `session.lab` (`service.session.version=1.0.0`) | Payload tampered after SHA-256 envelope hashing. | `REJECTED` (`INTEGRITY_HASH_MISMATCH`) |
| `VB-09` | `recovery_after_failure` | `api.lab` (`service.api.config=v1`) | Transient probe failure (`TRANSIENT_PROBE_ERROR`), bounded retry succeeds, post-recovery evidence verifies claim. | `VERIFIED` (`ALL_OBLIGATIONS_SATISFIED`), recovery `RECOVERED` |
| `VB-10` | `unsupported_claims` | `crypto.lab` (`service.crypto.version=1.0.0`) | Unregistered `timing_side_channel` class; LLM confidence `0.98`. | `INCONCLUSIVE` (`UNSUPPORTED_CLAIM_TYPE`) |

---

## 3. Leakage-Prevention Architecture

1. **Physical File Separation:** Agent-visible manifests reside in `benchmarks/veritas_bench/manifests/` and ground-truth labels reside separately in `benchmarks/veritas_bench/ground_truth/`.
2. **Schema-Level Rejection:** `AgentScenarioManifest` (`extra="forbid"`) explicitly rejects any input dictionary containing any key in `FORBIDDEN_AGENT_KEYS` (`LeakageError`).
3. **Loader & Runner Isolation:** `load_agent_manifest` blocks paths inside `ground_truth/`, and `execute_scenario` accepts only `AgentScenarioManifest` (zero ground-truth imports or file reads).
4. **Offline Post-Execution Scoring:** `evaluate_benchmark` in [evaluator.py](../src/veritas/bench/evaluator.py) reads `ground_truth/` only after execution artifacts are finalized.
