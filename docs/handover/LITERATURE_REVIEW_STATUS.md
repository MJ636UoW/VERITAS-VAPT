# Literature Review Status (`v0.1.0`)

**Review Status:** **PARTIAL / BENCHMARK-ONLY (Systematic Multi-Database Literature Review NOT YET COMPLETED)**  
**Audit Date:** 2026-12-11

---

## 1. Search Strategy & Sources Executed So Far

During VERITAS-Bench design (`docs/VERITAS_BENCH.md`), targeted web verification (`search_web`) was conducted specifically to compare existing AI-assisted penetration testing benchmarks against VERITAS-Bench.

- **Databases / Tools Searched:** Web/arXiv search via `search_web`.
- **Search Date:** 2026-12-11.
- **Verified Search Results Retained:** 2 preprints (`AutoPenBench` — `arXiv:2410.03225`; `PentestEval` — `arXiv:2512.14233`).
- **Databases NOT Yet Systematically Searched:** IEEE Xplore, ACM Digital Library, Scopus, Web of Science, Google Scholar structured snowballing, USENIX Security / IEEE S&P / CCS / NDSS proceedings, and software-verification / epistemic-claim verification literature.
- **Inclusion / Exclusion Criteria:** Explicit formal PRISMA-style inclusion/exclusion criteria were **not** authored or logged in a systematic review protocol.

---

## 2. Verification Classification of Cited Works

| Citation Key | Publication Type | Verification Status | Source URL |
| --- | --- | --- | --- |
| `gioacchini2024autopenbench` | Preprint (`arXiv:2410.03225`, 2024) — **not yet verified as peer-reviewed venue in repo** | **VERIFIED** (title, authors, task count `33`, milestone+flag SR metrics verified via arXiv abstract/search) | `https://arxiv.org/abs/2410.03225` |
| `yang2025pentesteval` | Preprint (`arXiv:2512.14233`, 2025) — **not yet verified as peer-reviewed venue in repo** | **VERIFIED** (title, authors, `346` tasks / `12` scenarios / `6` NIST-PTES stages verified via arXiv abstract/search) | `https://arxiv.org/abs/2512.14233` |

---

## 3. Required Literature Work Before Manuscript Submission

1. Execute and log a reproducible multi-database literature search (queries, dates, counts, screening/exclusion counts) covering:
   - Autonomous LLM pentesting frameworks & benchmarks (e.g., PentestGPT, PenHeal, CyBench, CVE-Bench, VulnBot, CAI — verify exact peer-reviewed venues, years, and DOIs before citing).
   - Security claim verification / static+dynamic evidence fusion / state-drift invalidation prior work.
2. Verify whether `AutoPenBench` or `PentestEval` have subsequent peer-reviewed conference/journal versions with DOIs.
3. Update `LITERATURE_MATRIX.md`, `RESEARCH_GAP_ASSESSMENT.md`, and `references.bib` with only independently verified metadata.
