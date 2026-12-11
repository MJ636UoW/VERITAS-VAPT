# Related Work Notes (Verified Preprints Only)

## 1. AutoPenBench (Gioacchini et al., 2024, Preprint `arXiv:2410.03225`)
- **Summary:** Containerized generative-agent penetration testing benchmark covering 33 systems (*in-vitro* and real-world scenarios) evaluated using intermediate milestones and final target capture flags (autonomous and human-assisted settings).
- **Strengths:** Realistic multi-step Docker execution and structured milestone progression.
- **Differences from VERITAS-VAPT:** Evaluates exploitation progression rather than epistemic evidence lifecycle properties (missing evidence abstention, cross-asset evidence rejection, tamper detection, or property-level state invalidation).

## 2. PentestEval (Yang et al., 2025, Preprint `arXiv:2512.14233`)
- **Summary:** Stage-level benchmark decomposition spanning 346 tasks across 12 vulnerable scenarios aligned to 6 PTES/NIST penetration testing stages, scored with automated exploit verification and LLM judges.
- **Strengths:** Fine-grained diagnostic isolation across six pentesting reasoning stages on real vulnerable containers.
- **Differences from VERITAS-VAPT:** Focuses on offensive planning/exploit generation and relies partially on LLM judges rather than deterministic claim-specific proof obligations, target state-version dependency reconciliation, or bounded same-tool recovery accounting.

## 3. Unsearched / Pending Related Areas
- Multi-agent LLM pentesting frameworks (PentestGPT, PenHeal, VulnBot, etc.), static/dynamic provenance verification frameworks, and peer-reviewed benchmark surveys require a full multi-database systematic search before finalizing the manuscript Related Work section.
