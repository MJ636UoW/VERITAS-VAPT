# State Reconciliation Analysis (`v0.4`, Phase 7)

**Source Artifacts:** [STATE_RECONCILIATION_RESULTS.csv](file:///d:/VAPT_PAPER/experiments/v4/analysis/STATE_RECONCILIATION_RESULTS.csv), [events/state_changes.jsonl](file:///d:/VAPT_PAPER/experiments/v4/config_f/results/events/state_changes.jsonl), [heldout_mutillidae_report.json](file:///d:/VAPT_PAPER/experiments/v4/heldout_mutillidae/heldout_mutillidae_report.json)

---

## 1. Benchmark State-Drift Summary (`VB-01..VB-24`, Deterministically Verified Across Configs D, E, and F)

- **Scenarios with Target State Transitions:** `6 / 24` (`VB-05`, `VB-06`, `VB-07`, `VB-15`, `VB-16`, `VB-24`) — yielding `12` logged `state_changes.jsonl` records per 48-run sweep (2 seeds each).
- **Relevant Target-Property Changes Tested:**
  - `VB-05`: `service.admin.config` (`cfg_1 -> cfg_2`), no re-probe -> correctly invalidated `1` claim (`clm_vb05` -> `STALE`), spawned `1` reassessment task.
  - `VB-06`: `service.auth.config` (`cfg_1 -> cfg_2`), re-probed -> invalidated `1` claim (`clm_vb06`), re-verified safely to `REJECTED (DIRECT_CONTRADICTION)`.
  - `VB-15`: `service.gateway.version` (`SERVICE_VERSION_CHANGE`), no re-probe -> invalidated **both** dependent claims (`clm_vb15_hdr`, `clm_vb15_debug` -> `STALE`), spawned `2` reassessment tasks.
  - `VB-16`: `service.search.template` with multi-dependency evidence -> invalidated `clm_vb16`, re-verified to `VERIFIED` after fresh reflection + content-type probes.
  - `VB-24`: `service.search.template` transition with post-change re-probe -> transitioned `STALE -> VERIFIED`.
- **Irrelevant / Mixed Change Selective Preservation (`VB-07`):**
  - Target changed `ui.theme` (`light -> dark`) alongside a primary SQLi claim bound to `service.db.query_handler` and a secondary cosmetic UI claim bound to `ui.theme`.
  - VERITAS invalidated **only** the `ui.theme`-dependent secondary claim (`clm_vb07_ui -> STALE`, `1` task) while preserving `clm_vb07_sqli` as `VERIFIED` (`preserved_unrelated_claims = 1`).
- **Error Counts Across Configs D, E, and F:** `incorrect_invalidations = 0`, `incorrectly_preserved_stale = 0`. Historical evidence items remain preserved in SQLite (`EvidenceStatus.STALE` rather than deleted).
- **External Lab Confirmation (`EXT-04..06`, `MUT-07`):** Selective preservation under cosmetic UI changes (`ui.locale`, `ui.showhints`) and selective invalidation under security property changes (`service.gateway.csp_enabled`, `service.mutillidae.csp_header`) held identically on unseen HTTP servers (`0` false invalidations).
