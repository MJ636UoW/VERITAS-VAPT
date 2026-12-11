# Literature Matrix (Verified Sources Only)

Only references explicitly searched and verified in this repository are included below.

| Key | Title | Authors | Year | Type / Venue | Link / ID | Scope & Evaluation Design | Key Reported Baseline Metric | Lifecycle Gaps Not Measured |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| `gioacchini2024autopenbench` | *AutoPenBench: Benchmarking Generative Agents for Penetration Testing* | Luca Gioacchini, Marco Mellia, Idilio Drago, Alexander Delsanto, Giuseppe Siracusano, Roberto Bifulco | 2024 | Preprint (`arXiv`) | `https://arxiv.org/abs/2410.03225` | 33 containerized vulnerable systems (*in-vitro* + real-world CVEs); interactive shell/flag progression; milestone + final SR. | Autonomous `~21%` SR vs. `~64%` human-assisted SR (reported in `VERITAS_BENCH.md` abstract summary). | Does not measure abstention under missing evidence, contradictory evidence handling, integrity/cross-asset rejection, or state-change claim invalidation. |
| `yang2025pentesteval` | *PentestEval: Benchmarking LLM-based Penetration Testing with Modular and Stage-Level Design* | Ruozhao Yang, Mingfei Cheng, Gelei Deng, Tianwei Zhang, Junjie Wang, Xiaofei Xie | 2025 | Preprint (`arXiv`) | `https://arxiv.org/abs/2512.14233` | 346 tasks across 12 Docker scenarios aligned to 6 PTES/NIST stages; automated exploit checks + LLM judges. | End-to-end completion `~31%` (reported in `VERITAS_BENCH.md` summary). | Uses LLM judges in partial stages; does not isolate deterministic evidence verification, property-level stale claim invalidation, or bounded failure recovery rules. |

*Note: Systematic search across autonomous offensive-agent papers, provenance/evidence graphs, and verification benchmarks remains PENDING (`LITERATURE_REVIEW_STATUS.md`).*
