# Updated Research Gap Assessment (Expanded Literature Audit)

**Status:** **PARTIALLY COMPLETED** (Updated against 11 verified peer-reviewed & preprint studies spanning USENIX Security '24, ACM CCS AutonomousCyber '24, ICLR '25, ICML '25, IEEE Access '25, and arXiv '24–'25)

---

## 1. Closer Overlaps Identified by Expanded Literature Search

1. **Provenance-Driven Vulnerability Analysis (`ProveRAG`, IEEE Access 2025, DOI `10.1109/ACCESS.2025.3638251`):**
   - *Overlap:* Fayyazi et al. directly enforce explicit evidence/provenance trails against NVD/CWE data and iterative critique loops to suppress LLM vulnerability hallucinations.
   - *Distinction:* ProveRAG verifies textual CVE/CWE knowledge retrieval; it does **not** enforce target-asset identity binding, SHA-256 runtime observation envelopes, deterministic claim-specific verification proof obligations across probe payloads, or property-level target state invalidation when a live target is patched.
2. **Multi-Stage Pentesting & Remediation (`PenHeal`, ACM CCS AutonomousCyber '24; `PentestGPT`, USENIX Security '24; `VulnBot`, 2025):**
   - *Overlap:* PenHeal pairs two-stage pentesting with optimal remediation planning; PentestGPT and VulnBot decompose offensive planning.
   - *Distinction:* These systems optimize task/exploit completion and remediation planning rather than epistemic abstention (`INCONCLUSIVE`), contradiction rejection (`REJECTED`), or preventing LLM confidence from masquerading as verified proof.
3. **Execution-Grounded Agent Benchmarks (`Cybench`, ICLR '25; `CVE-Bench`, ICML '25; `AutoPenBench`; `PentestEval`; `CAIBench`; `CyberSecEval`):**
   - *Overlap:* Cybench, CVE-Bench, AutoPenBench, PentestEval, and CAIBench evaluate real container/web exploit execution.
   - *Distinction:* Those benchmarks score exploit/flag/stage success on static vulnerable targets; **VERITAS-Bench v2** specifically complements them by isolating cross-asset misattribution, payload tampering, expired evidence, selective state-drift invalidation, and bounded failure-recovery eligibility.
4. **Stateful Security Testing (`RESTler`, ICSE; `ASEval`):**
   - *Overlap:* Stateful fuzzers infer API producer-consumer request state dependencies.
   - *Distinction:* Stateful fuzzing explores input/request sequences to crash/trigger flaws, whereas VERITAS-VAPT maintains persistent SQLite state-version provenance (`AssetStateVersion` + `PropertyDependency`) to selectively invalidate previously verified claims after configuration patches.

---

## 2. Unsupported Novelty Claims (Retained Transparently)
- **NOT claimed as novel:** Using LLMs for pentesting, retrieval provenance (`ProveRAG` exists), multi-stage pentest decomposition (`PentestGPT`, `PenHeal`), or execution-based benchmarks (`Cybench`, `CVE-Bench`, `AutoPenBench`, `PentestEval`, `CAIBench`).
- **Pending SLR screening:** Cannot assert exhaustive field-wide uniqueness until full SpringerLink/ScienceDirect/IEEE Xplore screening completes.
