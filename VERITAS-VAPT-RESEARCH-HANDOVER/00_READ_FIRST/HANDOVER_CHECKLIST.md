# Research Handover Quality & Integrity Checklist

- [x] **Original Repository Preserved:** `src/`, `tests/`, `benchmarks/`, `experiments/`, and `releases/` remain intact and unmodified; handover builds into dedicated `VERITAS-VAPT-RESEARCH-HANDOVER/`.
- [x] **Fresh Test Execution Recorded:** `.venv\Scripts\python.exe -m pytest -v` executed at `2026-12-11T12:26:26Z` – `12:30:02Z`: **49 executed, 49 passed, 0 failed, 0 skipped**.
- [x] **Raw Data Preserved Separately:** `03_DATASETS/raw/` (`scenario_manifests.jsonl`, `observations.jsonl`, `claims.jsonl`, `verification_outcomes.jsonl`, `state_changes.jsonl`, `recovery_events.jsonl`, `raw_runs.jsonl`) stored separately from `03_DATASETS/processed/` and `05_RESULTS/tables/`.
- [x] **Ground-Truth Isolation Preserved:** `03_DATASETS/ground_truth/` kept physically separate from agent manifests; verified zero oracle keys in public dataset streams.
- [x] **Synthetic & Stub Inference Clearly Labelled:** Dataset cards, experiment register, and manuscript map state explicitly that scenarios are synthetic `*.lab` manifests and Configs B–E ran under `seeded_local_ollama_stub`.
- [x] **Failed/Negative Results Retained:** `INCONCLUSIVE` (`62`), `REJECTED` (`55`), and `STALE` (`20`) claim records preserved in raw JSONL & processed tables; underpowered `p`-values (`D vs C`, `E vs D`) retained verbatim.
- [x] **Machine-Readable CSV Tables + Per-Table READMEs:** 5 CSV tables exported directly from stored experimental data with individual `*_README.md` documentation.
- [x] **Figures + Script + Manifest Included:** 3 existing PNG plots + `plots.py` + `FIGURE_MANIFEST.md` (unrendered diagrams marked pending; zero invented figures).
- [x] **Literature Review Audited Without Fabricated Citations:** Only 2 verified arXiv preprints included (`AutoPenBench`, `PentestEval`); missing systematic database search explicitly flagged.
- [x] **No Secrets, PII, or Sensitive Paths/Targets Included:** Excluded `.env`, `.venv/`, `__pycache__/`, `.git/`, personal emails, private credentials, and unauthorized public targets; automated secret/leakage scan verified clean; `SHA256SUMS.txt` generated across all included files.
