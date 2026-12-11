# Known and Research Limitations (`v0.1.0` Consolidated)

This document consolidates current system limitations alongside preserved historical Milestone 1 notes (see `KNOWN_LIMITATIONS_MILESTONE1.md` and `RESEARCH_LIMITATIONS.md`).

1. **Simulated LLM Loopback Stub Instead of Live `qwen2.5:3b` (`CRITICAL FOR PAPER`):** Local Ollama (`127.0.0.1:11434`) returned `ConnectionRefusedError [WinError 10061]`; Configs B–E ran under `seeded_local_ollama_stub`. Live model latency, GPU VRAM consumption (`0.0 MiB` delta under stub), and real quantized hallucination rates are **unmeasured**.
2. **Unimplemented FastAPI REST API & Live Probe Harness (`CRITICAL FOR LIVE DEPLOYMENT`):** No HTTP REST API endpoints (`api.py`/`main.py`), live HTTP scanner probes, or containerized vulnerable target harness exist yet; benchmark observations replay deterministic manifests.
3. **Underpowered Intermediate Ablation Comparisons ($N = 10$):** Under valid scenario-level clustering (`N = 10` scenarios), `E vs A/B` reaches Holm-adjusted significance (`p = 0.0234`), whereas `D vs C` (`Holm p = 0.50`) and `E vs D` (`p = 1.00`, 1 scenario `VB-09`) require additional independent scenarios.
4. **Recovery Manifest Coverage:** `VB-01`–`VB-10` includes only a successful eligible recovery (`VB-09`); policy denials, scope rejections, approval gates, and recovery failures exist only in unit tests (`tests/test_recovery_engine.py`).
5. **Closed Proof-Obligation Registry (6 Vulnerability Classes):** Unsupported classes (`VB-10`: `timing_side_channel`) default to `INCONCLUSIVE (UNSUPPORTED_CLAIM_TYPE)` until a deterministic obligation is implemented.
6. **Rule-Based Dependency Authoring:** Selective invalidation (`StateReconciliationEngine`) depends on accurate `PropertyDependency` metadata provided during observation ingestion.
7. **Literature Review Scope:** Only 2 verified arXiv preprints (`AutoPenBench`, `PentestEval`) have been audited; broad multi-database screening remains unexecuted.
8. **Minor Secondary Test & Doc Drift:** 4 secondary helpers (`configure_logging`, `outcome_to_claim_status`, `get_schema_version`, `list_invalidation_events`) lack standalone unit tests; `docs/ARCHITECTURE.md` still labels components 8–10 `(Partial)`/`(Proposed)`.
