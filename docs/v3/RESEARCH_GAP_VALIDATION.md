# Research Gap Validation & Narrowed Novelty Positioning (`v0.3.0`)

**Status:** **PARTIALLY COMPLETED** (Validated against 12 peer-reviewed venues, 1 NIST standard, and 6 arXiv preprints; subject to final institutional database export before journal submission)

---

## 1. Honest Overlap Assessment & Revised Contribution Scope

Comparing VERITAS-VAPT directly against newly audited 2024–2026 literature requires narrowing broad claims into defensible specifics:

| Potential Broad Claim (Unrevised) | Closest Overlapping Prior Work | Revised, Scientifically Defensible Claim for Q1 Manuscript |
|---|---|---|
| *"Novel provenance-grounded LLM vulnerability assessment"* | **`ProveRAG`** (IEEE Access '25) and **`VEX-Bench`** (EMNLP '26) already prove provenance-grounded retrieval and iterative verification in NVD/CWE and VEX supply-chain analysis. | **Narrowed Claim:** VERITAS-VAPT contributes a *runtime HTTP/probe evidence lifecycle* combining deterministic per-class `ProofObligation` gates with host/state/experiment identity checks and property-dependency invalidation, evaluated specifically against epistemic errors (missing, tampered, cross-asset, and stale observations). |
| *"First stateful LLM penetration testing pipeline"* | **`RESTler`** (ICSE '19) models stateful API testing; **`PentestGPT`** (USENIX '24) & **`PentestAgent`** (ASIA CCS '25) track multi-turn offensive states. | **Narrowed Claim:** Unlike stateful fuzzing (request-sequence generation) or offensive task-tree state tracking, VERITAS-VAPT introduces *target-configuration state reconciliation* (`AssetStateVersion` + `PropertyDependency`) so cosmetic configuration changes preserve verified claims while component-relevant patches selectively invalidate only dependent claims into `STALE`. |
| *"New benchmark superior to Cybench/CVE-Bench"* | **`Cybench`** (ICLR '25), **`CVE-Bench`** (ICML '25), **`AutoPenBench`**, **`PentestEval`**, **`CAIBench`**, **`AIware '26`** evaluate multi-stage real-target exploit capability. | **Narrowed Claim:** VERITAS-Bench v2 + `EXP-EXT-V3` do **not** replace execution-based exploit benchmarks; they function as a *complementary epistemic-reliability testbed* measuring abstention (`INCONCLUSIVE`), contradiction rejection (`REJECTED`), and state-drift invalidation where exploit benchmarks score static single-snapshot capture rates. |

---

## 2. Explicit Epistemic Boundaries Remaining Open

1. **Not a Completed Systematic Literature Review (SLR):** While Stage 16 added verified peer-reviewed venues across IEEE CSR, IEEE Access, IEEE/ACM ICSE, ACM CCS, ACM ARES, ACM ASIA CCS, ACM AIware, ICLR, ICML, EMNLP, USENIX Security, and NIST SP 800-115, subscriber-gated IEEE Xplore / ScienceDirect / SpringerLink full-query CSV/RIS screening logs with inter-rater exclusion counts remain incomplete.
2. **Real-World Generalizability:** Controlled experiments isolate `qwen2.5:3b` and `llama3.2:1b` on synthetic manifests and two deliberately vulnerable local apps (`SyntheticLabHttpServer` + Docker container and `ExternalPortalAppServer`), leaving multi-host real enterprise networks and larger 7B–70B models as future work.
