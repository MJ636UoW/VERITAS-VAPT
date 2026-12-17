# Known Limitations (`v0.4-final-validation`)

This document consolidates VERITAS-VAPT's verified technical, statistical, and methodological limitations. Detailed publication blockers appear in [REMAINING_PUBLICATION_BLOCKERS.md](file:///d:/VAPT_PAPER/docs/v4/REMAINING_PUBLICATION_BLOCKERS.md).

1. **Co-Designed Synthetic Benchmark (`VB-01..VB-24`):** Scenarios verify implemented invariants cleanly (`1.0000` in Configs E and F), but share ground-truth taxonomy and design origins with VERITAS (`BENCHMARK_INDEPENDENCE_AUDIT.md`).
2. **Non-Causal Advisory LLM Integration (`Configs C–E`):** Zero accuracy, precision, recall, or manual-triage gain over deterministic `Config F` (`table_v4_4_e_vs_f_comparison.csv`).
3. **Probe-Adapter Synthetic Marker Coupling (`MUT-03`):** `BoundedHttpProbeRunner` requires `"SYNTHETIC_DEBUG_EXPOSED"` for `endpoint_probe`, rejecting real unauthenticated credential leakage (`200 OK`) on OWASP Mutillidae II (`7/8` held-out match).
4. **Statistical Power at `N = 24`:** Stepwise gains `D vs C` and `E vs D` (`+0.25` Metric 1) remain exploratory (`Holm p = 0.0625` for `k = 6`). Zero-width `[1.0, 1.0]` bootstrap CIs reflect deterministic repeatability on synthetic tasks, not real-world bounds.
5. **Simulated Recovery Executors:** Benchmark retry scenarios (`VB-09, 17..21`) use simulated callbacks rather than live host remediation.
6. **Limited Protocol & Vulnerability Scope:** Bounded HTTP `GET` checks only; supports `6` proof-obligation classes (`obligations.py`); single-query-parameter URLs only; raw LLM token strings not persisted inside historical `raw_runs.jsonl`.
