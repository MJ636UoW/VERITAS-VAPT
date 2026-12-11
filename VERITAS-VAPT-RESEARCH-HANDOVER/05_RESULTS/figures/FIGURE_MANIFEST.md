# Figure Manifest (`05_RESULTS/figures/`)

## Generated Experimental Figures (PNG, 180 DPI)
1. `fig1_reliability_ablation.png` — Configs A–E comparison on Benchmark Exact Match Rate, Unsupported Claim Rate, Stale Decision Rate, and Evidence Coverage (with 95% scenario cluster-bootstrap CIs).
2. `fig2_verification_vs_detection.png` — Side-by-side separation of Evidence Verification Precision/Recall vs. Confirmed Vulnerability Detection Precision/Recall and Undetermined Overclaiming.
3. `fig3_latency_and_recovery.png` — Mean LLM Latency / Total Runtime (`seeded_local_ollama_stub`) alongside Eligible Recovery Rate and Manual Triage Burden.

Source script preserved: `plots.py` (`generate_ablation_plots`).

## Embedded Architecture & Workflow Diagrams (Mermaid in `02_ARCHITECTURE/`)
- Overall 10-component architecture diagram: `02_ARCHITECTURE/ARCHITECTURE.md`
- Trust boundary sequence diagrams: `02_ARCHITECTURE/DATA_FLOW.md`
- Claim status transition state diagram: `02_ARCHITECTURE/VERIFICATION_ENGINE.md`

## Pending Vector Renders
- Standalone exported `.svg` / `.pdf` architecture & benchmark-distribution vector figures: **PENDING** (render from preserved Mermaid / Matplotlib sources during manuscript typesetting).
