# Known Limitations & Remaining Publication Blockers (`v0.4`, Phases 14–18)

## 1. Methodological & Technical Limitations Remaining

1. **Benchmark Circularity (`VB-01..VB-24`):** All `24` primary ablation scenarios (`VB-01..VB-24`) were co-designed in-repo alongside VERITAS-VAPT's verifier and state rules (`BENCHMARK_INDEPENDENCE_AUDIT.md`). High synthetic exact match (`1.0000` in Configs E and F) demonstrates *specification conformance*, not unconstrained real-world pentest superiority.
2. **Non-Causal LLM Role in Configs C–E:** Config `F` (`0` LLM calls, `10.29 ms` mean runtime) matches Config `E` (`130` LLM calls, `18,914 ms` mean runtime) across all verification, state reconciliation, and recovery outcomes (`AI_CONTRIBUTION_AUDIT.md`). Thus VERITAS-VAPT currently demonstrates **deterministic guardrail reliability** rather than LLM reasoning gains inside C–E.
3. **Probe-Adapter Synthetic Coupling (`MUT-03` False Negative):** Frozen `BoundedHttpProbeRunner` (`probe_runner.py#L221`) looks for `"SYNTHETIC_DEBUG_EXPOSED"`, causing a `1/8` failure (`REJECTED`) on OWASP Mutillidae II's real plaintext `/passwords/accounts.txt` leak. Furthermore, `HttpProbeSpec` only supports single query parameters and bounded `GET` requests, excluding POST workflows, authenticated sessions, and complex multi-step exploits.
4. **Statistical Power on `D vs C` and `E vs D`:** With `N = 24` scenarios and `k = 6` discordant scenario pairs, `D vs C` and `E vs D` (`Metric 1` `raw p = 0.03125`) become `Holm p = 0.0625` (> `0.05`) under `m = 6` multiple-testing adjustment (`FINAL_STATISTICAL_ANALYSIS.md`). Under `Metric 2` (`k = 4` and `k = 2`), both are non-significant (`Holm p = 0.25` and `0.50`).
5. **Simulated Recovery Callbacks:** Benchmark recovery runs (`VB-09, 17..21`) invoke mock `TaskExecutor` callables; live host patch rollout / service restarts during active recovery loops remain future work.
6. **Raw LLM String Archival Gap & Incomplete SLR Portal Exports:** Historical `v0.2`/`v0.3` raw JSONL stored error-type counts (`llm_malformed_count`, `llm_hallucinated_ref_count`, `llm_timeout_count`) without archiving verbatim unparsed token strings. Paywalled IEEE/ScienceDirect/Springer full PRISMA CSV/RIS exclusion logs were not exported.

## 2. Journal Submission Readiness Assessment

- **What IS Publishable Now (With Narrowed Scope):** A rigorously documented **evidence-lifecycle architecture and assurance benchmark paper** centering on deterministic epistemic safety (`Config F` vs LLM-only `Config B`), state-aware invalidation, selective claim preservation, and honest held-out transfer evaluation (`OWASP Mutillidae II` `7/8` showing real failure mode `MUT-03`), alongside **Barbosa (2026)**, **Kirk et al. (2026)**, and **CSA APAS (2026)**.
- **Blocking Items Before Q1 Empirical Penetration-Testing Submission:**
  1. Expanding generalized non-synthetic HTTP probe extractors (fixing `MUT-03`-class sentinel coupling after `v0.4` freeze) and re-evaluating on additional unseen open-source targets (e.g., OWASP Juice Shop / DVWA).
  2. Demonstrating an **active closed-loop agent configuration** where LLM hypothesis generation discovers *new candidate claims/routes* before deterministic verification — tested explicitly against deterministic Config `F` to measure whether grounded AI navigation yields added value over fixed heuristics.
