# Updated Related Work Analysis (`v0.3.0`)

**Status:** **PARTIALLY COMPLETED** (Expanded with `5` newly verified peer-reviewed venues — ACM ARES '24, IEEE CSR '24, ACM ASIA CCS '25, ACM AIware '26, EMNLP '26 — plus exact ICSE '19 `RESTler` DOI and NIST SP 800-115; full subscriber portal screening for SpringerLink / ScienceDirect exports remains open)

---

## 1. Taxonomy Across Verified Prior Art

### A. LLM-Assisted Penetration Testing Systems
- **`PentestGPT` (Deng et al., USENIX Security '24)** demonstrated task-tree decomposition to prevent context drift during interactive pentesting.
- **`PenHeal` (Huang & Zhu, ACM CCS AutonomousCyber '24)** introduced two-stage autonomous pentesting and countermeasure recommendation, while **`PENTEST-AI` (Bianou & Batogna, IEEE CSR '24)** mapped MITRE ATT&CK stages across specialized agents.
- **`PentestAgent` (Shen et al., ACM ASIA CCS '25)** incorporated tool-use agents across reconnaissance, vulnerability analysis, and exploitation, while **`Shennina` (Karagiannis et al., ACM ARES '24)** and **`VulnBot` (Kong et al., 2025)** examined attack-graph / multi-agent validation and automation.
- **Common Limitation Relative to VERITAS:** These frameworks optimize attack-path discovery or exploit execution completion (`pass/fail`), rather than treating model confidence separately from deterministic proof obligations, recording immutable target-state provenance, or selectively invalidating verified claims after partial patches.

### B. Security Agent Evaluation & Stage-Level Benchmarks
- **`Cybench` (Zhang et al., ICLR '25)** and **`CVE-Bench` (Zhu et al., ICML '25)** evaluate capability on real CTF and CVE-reproduced vulnerable web apps; **`AutoPenBench` (2024)**, **`PentestEval` (2025)**, **`CAIBench` (2025)**, and **`Do Agents Dream of Root Shells?` (Al-Kaswan et al., ACM AIware '26)** add milestone and partial-credit scoring.
- **`CyberSecEval 2` (2024)** and **`CyberSOCEval` (2025)** measure model safety/offensive assistance and SOC triage.
- **Common Limitation:** Benchmarks assume static vulnerable container snapshots during evaluation and rarely measure cross-asset misattribution, evidence tampering, expired observations, selective state invalidation, or explicit abstention (`INCONCLUSIVE`).

### C. Provenance-Grounded Vulnerability & Exploitability Verification
- **`ProveRAG` (Fayyazi et al., IEEE Access '25, DOI `10.1109/ACCESS.2025.3638251`)** uses retrieval provenance and self-critique loops to reduce LLM hallucinations when analyzing static CVE/NVD/CWE documents.
- **`VEX-Bench` (Shi et al., EMNLP '26, DOI `10.48550/arXiv.2609.08040`)** benchmarks LLM agents assessing exploitability of software supply-chain vulnerabilities for VEX triage.
- **Overlap & Distinction:** `ProveRAG` and `VEX-Bench` demonstrate strong prior work in textual/supply-chain vulnerability verification and provenance. **VERITAS-VAPT therefore narrows its claim strictly to live/runtime VAPT claim verification**: cryptographically binding `EvidenceItem` payloads to target host identity, active `AssetStateVersion` hashes, tool execution provenance, and property-level invalidation rules rather than static knowledge-base or SBOM text retrieval.

### D. Stateful Security Testing & Methodology Standards
- **`RESTler` (Atlidakis, Godefroid & Polishchuk, IEEE/ACM ICSE '19, DOI `10.1109/ICSE.2019.00083`)** and **`CheckMate` (Trippel et al., MICRO '18)** model stateful request/microarchitectural producer-consumer dependencies for automated bug discovery.
- **`NIST SP 800-115` (Scarfone et al., 2008)** establishes baseline repeatable technical testing methodology without machine-checkable state-invalidation data models for probabilistic LLM assistants.
- **Distinction:** Stateful fuzzers infer API call sequences to discover inputs that trigger crashes; VERITAS tracks persistent asset property mutations (`PropertyDiff`) to drive post-verification invalidation and bounded re-assessment decisions.
