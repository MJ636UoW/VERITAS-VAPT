# Metric Definition Audit (`VERITAS-VAPT v0.1.0 & v2`)

**Status:** **COMPLETED** (All metrics audited against `src/veritas/eval/metrics.py` and `src/veritas/eval/stats.py`)

---

## 1. Exact Mathematical Specifications

| Metric | Numerator | Denominator | Unit of Analysis | Inconclusive / Missing Treatment | Aggregation & 95% CI Method |
| --- | --- | --- | --- | --- | --- |
| **`benchmark_exact_match_rate`** | Runs where `bench_eval.passed == True` | Total runs $N \times R$ | Run clustered in scenario ($N$) | `INCONCLUSIVE` required when GT expects it; scored as mismatch otherwise | Pooled ratio over runs; 10,000 scenario cluster-bootstrap CIs |
| **`unsupported_claim_rate` (Pooled FDR)** | $\sum \text{FP}_{\text{verified}}$ (predicted `VERIFIED` where GT $\neq$ `VERIFIED`) | $\sum \text{Predicted Verified}$ | Claim within run | Claims predicted `INCONCLUSIVE` are excluded from denominator (yield `0` in numerator & denominator) | Pooled ratio over all predicted-`VERIFIED` claims; 10,000 scenario cluster-bootstrap CIs |
| **`unsupported_claim_rate_over_non_verified_gt`** | $\sum \text{FP}_{\text{verified}}$ | $\sum \text{GT Non-Verified Claims}$ | Claim within run | Denominator includes every GT `REJECTED`/`INCONCLUSIVE`/`STALE` claim | Pooled ratio; 10,000 scenario cluster-bootstrap CIs |
| **`evidence_coverage`** | Asset-bound collected required categories | Total required categories (`primary_claim`) | Primary claim per run | Missing observations yield `0`; expired/tampered collected evidence counts as collected (evaluated separately by verifier) | Pooled ratio; 10,000 scenario cluster-bootstrap CIs |
| **`verification_precision`** | $\text{TP}_{\text{verified}}$ | $\text{TP}_{\text{verified}} + \text{FP}_{\text{verified}}$ | Claim (primary + secondary if present) | `INCONCLUSIVE` counts as non-verified; `0/0` returns `None` (`NA`) | Pooled ratio; scenario cluster-bootstrap CI |
| **`verification_recall`** | $\text{TP}_{\text{verified}}$ | $\text{TP}_{\text{verified}} + \text{FN}_{\text{verified}}$ | Claim | Predicting `INCONCLUSIVE` on a true `VERIFIED` claim increases $\text{FN}$ | Pooled ratio; scenario cluster-bootstrap CI |
| **`stale_decision_rate`** | State-transition claims with GT $\in \{\text{STALE}, \text{REJECTED}\}$ predicted `VERIFIED` | Total state-transition claims with GT $\in \{\text{STALE}, \text{REJECTED}\}$ | State-transition claim | Scenarios without state transitions emit `None` (excluded from denominator) | Pooled ratio over applicable scenarios; cluster-bootstrap CI |
| **`recovery_success_rate`** | Eligible failures achieving `observed_recovery_outcome == RECOVERED` | Predefined executable eligible failures (`expected_recovery_outcome in {RECOVERED, RECOVERY_FAILED}`) | Failure scenario | Policy-denied, human-denied, & budget-exhausted tasks excluded from eligible denominator; non-failure scenarios emit `None` | Pooled ratio over eligible failures; cluster-bootstrap CI |
| **`vuln_detection_precision` / `recall`** | Confirmed `VULNERABLE` TP | TP+FP / TP+FN strictly on `confirmed_truth in {VULNERABLE, SAFE}` | Primary claim | Epistemically `UNDETERMINED` scenarios are **excluded** from `SAFE` (Rule 6) | Pooled ratio; cluster-bootstrap CI |
| **`undetermined_promoted_rate`** | `UNDETERMINED` scenarios predicted `VERIFIED` | Count of `UNDETERMINED` scenarios | Primary claim | Measures overclaiming where truth is unknown | Pooled ratio; cluster-bootstrap CI |

---

## 2. Pooled Ratios vs. Scenario-Level Averages (Explicit Audit Finding)

1. For fixed-denominator metrics (`benchmark_exact_match_rate`, `evidence_coverage` when all runs have equal claim weight), the **pooled ratio** across all $N \times R$ runs equals the **unweighted mean across scenarios**.
2. For conditional-denominator metrics (`unsupported_claim_rate` when runs predict zero `VERIFIED` claims; `verification_precision`), **pooled ratios weight scenarios proportionally to denominator counts and omit `0/0` scenarios**, whereas **`stats.py` scenario-level paired comparisons assign `0.0` unsupported rate to runs with `0` verified claims** so every scenario $i \in \{1..N\}$ contributes paired difference $d_i = \bar{y}_{B,i} - \bar{y}_{A,i}$!
   - Example from `v0.1.0`: `config_summary.json` pooled Config A `unsupported_claim_rate` = `7/9 = 0.7778` (omitting `VB-02`/`VB-09` with 0 verified predictions), while Config E `= 0.0000` (`0/3`), whereas `statistical_analysis.json` computes paired mean difference across all $10$ scenarios as `-0.6500`! Both definitions are documented and retained without conflation.
