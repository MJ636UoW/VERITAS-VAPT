# Research Gap and Novelty Risk Assessment

## 1. Overlapping Ideas with Verified Prior Work
- **AI-assisted VAPT benchmarking:** Both `AutoPenBench` (`arXiv:2410.03225`) and `PentestEval` (`arXiv:2512.14233`) benchmark AI agents across structured VAPT scenarios with ground-truth validation. VERITAS-Bench is explicitly a complementary lifecycle extension and **not** the first VAPT benchmark.
- **Decomposed reasoning stages:** Stage decomposition appears in `PentestEval`; VERITAS-VAPT specifically isolates hypothesis generation vs. deterministic verification vs. state reconciliation vs. bounded recovery.

## 2. Candidate Distinguishable Contributions (Subject to Wider Search)
Based on comparison against the two verified benchmarks (and strictly provisional until a full database search finishes):
1. Strict epistemic separation between unverified `VulnerabilityHypothesis` confidence (`model_confidence`) and deterministic `ClaimStatus` transitions (`VERIFIED`, `REJECTED`, `INCONCLUSIVE`, `STALE`) governed by claim-specific proof obligations and 21 explicit `VerificationReasonCode`s.
2. Property-level target-state dependency mapping (`PropertyDependency`: `EXACT`, `PREFIX`, `ANY_PROPERTY`) preventing over-invalidation of unaffected verified claims (`VB-07`) while invalidating affected claims (`VB-05`, `VB-06`).
3. Policy-preserving recovery eligibility scoping (`RecoveryEligibility`) prohibiting tool substitution, scope expansion, and arbitrary LLM shell commands.

## 3. Novelty Claims NOT YET Supported
- Cannot claim novelty against the broader autonomous security-agent, formal verification, or SOAR/remediation literature until systematic screening across IEEE Xplore, ACM DL, USENIX, NDSS, CCS, and Google Scholar completes.
- Cannot claim empirical superiority of VERITAS-VAPT on live LLMs or live containerized targets until `live_ollama` and real target experiments are executed.
