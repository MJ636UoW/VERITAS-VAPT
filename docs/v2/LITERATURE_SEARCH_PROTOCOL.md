# Literature Search Protocol & Bibliographic Audit

**Status:** **PARTIALLY COMPLETED** (Reproducible multi-query web search executed across ACM, USENIX, IEEE Access, ICLR, ICML, and arXiv; direct subscriber-portal bulk export from ScienceDirect/IEEE Xplore interface & formal 2-reviewer full-text PRISMA screening remain **NOT COMPLETED**)  
**Search Date:** 2026-12-11 / 2026-12-14  
**Search Mechanism:** `search_web` index queries across ACM DL, USENIX Security, IEEE Xplore/Access, OpenReview/PMLR (ICLR/ICML), and arXiv.

---

## 1. Search Strings Executed

1. `"2410.03225" "AutoPenBench" title authors`
2. `"2512.14233" "PentestEval" title authors`
3. `"PentestGPT" USENIX Security 2024 authors DOI Gelei Deng`
4. `"Cybench" benchmark cybersecurity agents ICLR OR arXiv authors DOI`
5. `"CVE-Bench" benchmark LLM agents cybersecurity UIUC authors arXiv OR venue year`
6. `"PenHeal" OR "VulnBot" LLM penetration testing paper authors venue year DOI arXiv`
7. `"CyberSecEval" OR "CAI" cybersecurity AI agent benchmark Meta OR Alias Robotics authors year arXiv DOI`
8. `"IEEE" OR "Springer" OR "ScienceDirect" "evidence" OR "provenance" "vulnerability assessment" LLM verification 2024 2025 DOI`
9. `"stateful" "penetration testing" OR "security testing" automated verification IEEE OR ACM OR Springer DOI`

---

## 2. Inclusion & Exclusion Criteria

- **Inclusion:** (a) LLM/AI agent frameworks or benchmarks for penetration testing / vulnerability assessment, OR (b) provenance-grounded vulnerability verification, OR (c) stateful security testing frameworks with verified venue, author list, year, and DOI/permanent URL.
- **Exclusion:** Unverified secondary summaries without identifiable author/title/URL metadata; blog posts; non-verifiable DOIs; hallucinated citations.

---

## 3. Verified Reference Inventory (11 Verified Records)

### A. Peer-Reviewed Conference, Workshop & Journal Publications (`5`)
1. **Deng et al. (2024)** — *PentestGPT: Evaluating and Harnessing Large Language Models for Automated Penetration Testing*, **33rd USENIX Security Symposium (USENIX Security 24)**, pp. 847–864, ISBN `978-1-939133-44-1`, URL: `https://www.usenix.org/conference/usenixsecurity24/presentation/deng` *(Open-access USENIX URL, no Crossref DOI assigned)*.
2. **Huang & Zhu (2024)** — *PenHeal: A Two-Stage LLM Framework for Automated Pentesting and Optimal Remediation*, **AutonomousCyber '24 @ ACM CCS**, pp. 11–22, DOI: `10.1145/3689933.3690831`.
3. **Zhang et al. (2025)** — *Cybench: A Framework for Evaluating Cybersecurity Capabilities and Risks of Language Models*, **ICLR 2025 (Oral)**, `arXiv:2408.08926`, DOI: `10.48550/arXiv.2408.08926`.
4. **Zhu et al. (2025)** — *CVE-Bench: A Benchmark for AI Agents' Ability to Exploit Real-World Web Application Vulnerabilities*, **ICML 2025 (PMLR 267:79850–79867)**, `arXiv:2503.17332`.
5. **Fayyazi, Trueba, Zuzak & Yang (2025)** — *ProveRAG: Provenance-Driven Vulnerability Analysis With Automated Retrieval-Augmented LLMs*, **IEEE Access**, Vol. 13, pp. 212815–212826, DOI: `10.1109/ACCESS.2025.3638251`.

*(Also identified in stateful fuzzing search: **CheckMate**, IEEE/ACM MICRO 2018, DOI `10.1109/MICRO.2018.00081`; **RESTler**, IEEE/ACM ICSE — exact RESTler publication year/DOI omitted here pending direct IEEE Xplore lookup.)*

### B. Preprints (`arXiv`, Peer-Review Status Unconfirmed / Preprint `6`)
6. **Gioacchini et al. (2024)** — *AutoPenBench: Benchmarking Generative Agents for Penetration Testing*, `arXiv:2410.03225` (`https://arxiv.org/abs/2410.03225`).
7. **Yang et al. (2025)** — *PentestEval: Benchmarking LLM-based Penetration Testing with Modular and Stage-Level Design*, `arXiv:2512.14233` (`https://arxiv.org/abs/2512.14233`).
8. **Kong et al. (2025)** — *VulnBot: Autonomous Penetration Testing for a Multi-Agent Collaborative Framework*, `arXiv:2501.13411`, DOI: `10.48550/arXiv.2501.13411`.
9. **Sanz-Gómez et al. (2025)** — *CAIBench: Cybersecurity AI Benchmark*, `arXiv:2510.24317`, DOI: `10.48550/arXiv.2510.24317`.
10. **Bhatt et al. (2023/2024)** — *CyberSecEval* (`arXiv:2312.04724`) & *CyberSecEval 2* (`arXiv:2404.13161`) & *CyberSecEval 3* (`arXiv:2408.01605`, Saxe et al.).
11. **Deason et al. (2025)** — *CyberSOCEval*, `arXiv:2509.20166`.

---

## 4. Screening Limitations Disclosed Honestly
- Direct publisher API exports (ScienceDirect/SpringerLink/IEEE Xplore BibTeX dumps with full title/abstract counts and PRISMA exclusion counts) were **not** executed; therefore this search constitutes a **documented targeted scoping review**, **NOT** a completed systematic literature review (SLR).
