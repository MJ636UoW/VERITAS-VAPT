# AI Contribution Causal Audit (Phase 3)

**Status:** COMPLETED (`v0.4-final-validation`)  
**Audited Code Paths:**
- `src/veritas/eval/runner.py` (`run_single_scenario`, `_run_config_ablation`, Configs A, B, and C–E/F)
- `src/veritas/bench/runner.py` (`execute_scenario`)
- `src/veritas/llm/assistant.py` (`VeritasOllamaAssistant`)
- `src/veritas_vapt/lifecycle.py` (`verify_claim_deterministically`)
- `src/veritas/state/engine.py` (`StateReconciliationEngine`)
- `src/veritas/recovery/engine.py` (`RecoveryEngine`)
- `scripts/run_ablation_v4_config_f.py` (`ConfigVariant.F`)

---

## 1. Exact Causal Execution Trace

In `src/veritas/eval/runner.py`:
1. **Claim Origination:** Before any LLM inference occurs (`L279–327` summary trace), `primary_claim` and `secondary_claim` are promoted directly from `ScenarioManifest.primary_claim` and `ScenarioManifest.secondary_claim` in `benchmarks/*/manifests/`. The LLM does **not** discover new benchmark targets or create evaluated `Claim` objects.
2. **Configuration A (`use_llm=False`, `use_verifier=False`):** Evaluates candidate claims purely via `_scanner_rule_positive`, without deterministic proof obligations, state invalidation checks, or recovery.
3. **Configuration B (`use_llm=True`, `use_verifier=False`):** Calls `VeritasOllamaAssistant.generate_hypotheses(...)` and promotes a claim to `VERIFIED` if `generated_conf >= confidence_acceptance_threshold` (falling back when hallucinations or malformed responses occur). Here, the LLM's output confidence directly determines ungrounded promotion errors (`unsupported_claim_rate_over_predicted = 0.7949` on `qwen2.5:3b`, `0.8824` on `llama3.2:1b`).
4. **Configurations C, D, E (`use_llm=True`, `use_verifier=True`):** Invoke `assistant.summarise_observations`, `assistant.generate_hypotheses`, `assistant.explain_conflicting_observations`, `assistant.suggest_missing_evidence_types`, and `assistant.suggest_next_assessment_steps` as **advisory side-channels only**. Those calls persist telemetry (`ExecutionRecord`, unverified `VulnerabilityHypothesis`) and record ID/scope guard errors, **but their outputs are never passed into**:
   - `verify_claim_deterministically(...)` (`src/veritas_vapt/lifecycle.py`)
   - `StateReconciliationEngine.reconcile_state_change(...)` / `reverify_after_reassessment(...)` (`src/veritas/state/engine.py`)
   - `RecoveryEngine.handle_failed_task(...)` / `execute_recovery_attempt(...)` (`src/veritas/recovery/engine.py`)
5. **Configuration F (`use_llm=False`, `use_verifier=True`, `use_state_reconciliation=True`, `use_recovery=True`):** Disables all Ollama / stub inference (`total_llm_calls = 0`, `InferenceMode.NONE`) while running identical verification, state reconciliation, and recovery paths (`experiments/v4/config_f/results/raw_runs.jsonl`).

---

## 2. Explicit Answers to Research Questions Q1–Q8

| Question | Observed Answer | Evidence |
|---|---|---|
| **Q1. Does the LLM influence final verification decisions in Configs C–E?** | **No.** Final `ClaimStatus` and `VerificationOutcome` depend exclusively on deterministic `verify_claim_deterministically()` and manifest observations. | `Metric 1` and `Metric 2` equal `1.0000` in both Config E (130 LLM calls) and Config F (`0` LLM calls). |
| **Q2. Does it improve hypothesis quality on evaluated claims?** | **Not in current benchmark accuracy.** Evaluated benchmark claims originate deterministically from manifests; LLM `VulnerabilityHypothesis` objects remain unpromoted advisory artifacts (`HypothesisStatus.PROPOSED`). | `VeritasOllamaAssistant.generate_hypotheses()` persists hypotheses separately from `clm_vb*`. |
| **Q3. Does it improve evidence interpretation?** | **No deterministic effect.** Obligations evaluate structured fields in `EvidenceItem.payload`, not free-text LLM summaries. | `ProofObligationRegistry` in `src/veritas_vapt/obligations.py`. |
| **Q4. Does it influence evidence selection?** | **No.** Evidence scope, asset matching, and category filtering are driven by `claim.asset_id`, `claim.component`, and `claim.required_evidence_categories`. | `lifecycle.py#L250-L353`. |
| **Q5. Does it influence recovery decisions?** | **No.** Eligibility, human approval requirements, and bounded retries are computed deterministically by `evaluate_recovery_policy()` and `RecoveryEngine`. | `src/veritas/recovery/rules.py` and `engine.py`. |
| **Q6. Does it reduce operator workload (`manual_triage_required_count`)?** | **No in the current sweep.** Config F (`2.0` per sweep) equals Config E (`2.0` per sweep); human approvals (`VB-20`, `VB-21`) still trigger identically. | `config_f_verification_summary.json`: `manual_intervention_total_per_sweep_mean = 2.0`. |
| **Q7. Does it increase processing overhead?** | **Yes, substantially.** Running live `qwen2.5:3b` in Config E increases mean runtime from `10.29 ms` (Config F) to `~18.7 s` (`>1,800x` wall-clock overhead) and introduces malformed/hallucination/timeout failure modes. | `experiments/v2/results/live_llm_telemetry_summary.json` vs `config_f_verification_summary.json`. |
| **Q8. Is it merely advisory in Configs C–E?** | **Yes — 100% advisory and non-causal.** The architecture cleanly decouples untrusted LLM text generation from the trusted verification core; consequently, the measurable reliability gains of VERITAS-VAPT (`E vs A/B`) come from deterministic verification, state reconciliation, and recovery — **not** from LLM reasoning improvement. | Direct causal comparison Config E vs Config F (`table_v4_4_e_vs_f_comparison.csv`). |
