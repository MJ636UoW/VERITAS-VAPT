# Literature Comparison & Prior-Work Alignment (`v0.4`, Phase 14)

**Status:** COMPLETED (`v0.4-final-validation`)  
**Scope Notice:** VERITAS-VAPT does **not** claim to be a completed PRISMA systematic literature review across paywalled IEEE/ScienceDirect/Springer databases. Bibliographic entries below preserve verified venue, year, authors, and DOI/URL identifiers; unverifiable secondary works remain excluded.

---

## 1. Newly Verified 2026 Assurance & Architecture Works (Requested Audit)

| Work | Verified Authors & Venue / Source | Year | Identifier / Status | Core Focus | Comparison with VERITAS-VAPT (`src/veritas_vapt/` & `src/veritas/`) |
|---|---|---|---|---|---|
| **Barbosa (2026)** *From Capability to Assurance in Autonomous Penetration-Testing Harnesses: A Framework and Reference Implementation* | Joas Antonio dos Santos Barbosa (et al.), arXiv preprint `[cs.CR]` | 2026 (Sep) | `arXiv:2609.22664` (**Preprint**, verified via search) | Shifts evaluation from CTF/PoC capability to runtime harness assurance via 5 formal properties: evidence grounding, non-destructive claim reduction, computed severity, enforced authorization, tamper-evident accountability; audits NeuroSploit. | Strong conceptual alignment on *harness-enforced assurance*. **VERITAS Difference:** VERITAS-VAPT implements per-class deterministic `ProofObligation` gates with explicit `INCONCLUSIVE`/`STALE`/`REJECTED` epistemic separation, property-dependency invalidation under target configuration drift, and dependency-aware recovery, alongside deterministic-only Control `F`. |
| **Kirk et al. (2026)** *The Autonomous Penetration Intelligence Stack: A Systematic Review of AI Agents for Penetration Testing* | Ava Nicole Kirk, Omar Flores, Aprajita, Khalil Dajani, and Nabeel Alzahrani; *Journal of Cybersecurity and Privacy* (MDPI), Vol. 6, Issue 6, Art. 218 | 2026 (Dec 1) | `10.3390/jcp6060218` (**Peer-reviewed journal**, verified via search) | PRISMA-informed review of 111 studies introducing **APIS** (Control Plane, Execution Plane, Assurance Plane across 10 layers); identifies state loss, hallucinated verification, and error cascade failure modes. | Directly validates the failure taxonomy motivating VERITAS-VAPT (`state loss -> StateReconciliationEngine`, `hallucinated verification -> ProofObligationRegistry`, `error cascade -> RecoveryEngine`). **Remaining VERITAS Gap:** VERITAS currently covers bounded web/config inspection primitives (`6` claim classes), not multi-host post-exploitation or lateral movement stages of APIS. |
| **Cloud Security Alliance (2026)** *Autonomous Pentest Assurance Standard (APAS)* | Cloud Security Alliance (CSA) Industry Standard | 2026 (Nov 4) | `cloudsecurityalliance.org` (**Technical Standard**, verified via search) | Establishes assurance reporting requirements for autonomous pentest systems: claims hold strictly within declared scopes/environments, tool capability bounds, and documented untested limitations. | VERITAS-VAPT aligns natively through `TargetScope` allowlists, `PolicyVersionRecord` canonical `rules_hash`, fail-closed `UNSUPPORTED_CLAIM_TYPE` abstention, and explicit disclosure of synthetic vs held-out failure limits (e.g., `MUT-03`). |

---

## 2. Bibliographic Metadata Resolution Update (`v0.3 -> v0.4`)

- **Fixed Author List (`deason2025cybersoceval`):** Resolved full co-author roster for *CyberSOCEval: Benchmarking LLMs Capabilities for Malware Analysis and Threat Intelligence Reasoning* (`arXiv:2509.20166`, 2025): Lauren Deason, Adam Bali, Ciprian Bejean, Diana Bolocan, James Crnkovich, Ioana Croitoru, Krishna Durai, Chase Midler, Calin Miron, David Molnar, Brad Moon, Bruno Ostarcevic, Alberto Peltea, Matt Rosenberg, Catalin Sandu, Arthur Saputkin, Sagar Shah, Daniel Stan, Ernest Szocs, Shengye Wan, Spencer Whitman, Sven Krasser, and Joshua Saxe.
- **Retained Unchanged Core Corpus:** Existing verified `references_v3.bib` entries (`deng2024pentestgpt`, `huang2024penheal`, `karagiannis2024shennina`, `bianou2024pentestai`, `shen2025pentestagent`, `zhang2025cybench`, `zhu2025cvebench`, `fayyazi2025proverag`, `alkaswan2026root`, `shi2026vexbench`, `atlidakis2019restler`, `trippel2018checkmate`, `scarfone2008nist800115`, `gioacchini2024autopenbench`, `yang2025pentesteval`, `kong2025vulnbot`, `sanzgomez2025caibench`, `bhatt2024cyberseceval2`) preserved alongside the 3 newly added 2026 references in `docs/v4/references_v4.bib`.

---

## 3. Honest Dimension-by-Dimension Comparison

| Comparison Dimension | Barbosa (2026) | Kirk et al. / APIS (2026) | CSA APAS (2026) | VERITAS-VAPT (`v0.4`) |
|---|---|---|---|---|
| **Evidence Grounding / Anti-Hallucination** | Artifact-backed P1 grounding | Executable verification requirement | Evidence reliability rules | Canonical SHA-256 `EvidenceItem` + 9-check `verify_claim_deterministically` + ID subset guards |
| **Abstention on Incomplete / Unsupported Claims** | Claim reduction (P2) | Epistemic check principle | Must state what was not tested | Explicit 4-way status (`VERIFIED`/`REJECTED`/`INCONCLUSIVE`/`STALE`) |
| **State Reconciliation & Selective Invalidation** | Single-run harness audit | Identifies temporal state loss gap | Scope & environment preconditions | Implemented `AssetStateVersion` + `PropertyDiff` + `PropertyDependency` selective invalidation |
| **Dependency-Aware Recovery** | Not formalized | Architectural requirement | Not specified | Implemented `RecoveryEngine` (DAG BFS, eligibility, human approval, retry bounds) |
| **Independent Real-Target Evaluation** | NeuroSploit on target | Literature synthesis (111 papers) | Standard (no benchmark) | Synthetic (`VB-01..24`, `EXT-01..08`), Docker synthetic (`exp_docker_lab_v3`), plus frozen held-out OWASP Mutillidae II (`7/8`, exposing probe brittleness) |
