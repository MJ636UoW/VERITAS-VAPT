# Dataset Card: VERITAS-VAPT & VERITAS-Bench Research Dataset (`v0.1.0`)

## 1. Dataset Summary

- **Dataset Name:** `veritas-vapt-dataset`
- **Dataset Version:** `0.1.0`
- **Release Tag:** `v0.1.0`
- **Maintainer / Creator:** `MJ636UoW`
- **Code License:** `MIT` ([LICENSE](LICENSE))
- **Data License:** `CC-BY-4.0` ([LICENSE-DATA](LICENSE-DATA))
- **Repository:** `https://github.com/MJ636UoW/VERITAS-VAPT`

This dataset captures machine-checkable vulnerability assessment lifecycle records produced by **VERITAS-VAPT** across the 10 controlled synthetic **VERITAS-Bench** scenarios (`VB-01`–`VB-10`) under five ablation configurations (`A` through `E`) and five random seeds (`101, 202, 303, 404, 505`, yielding 250 total runs).

To prevent benchmark contamination, **public agent inputs and lifecycle logs** (`veritas-vapt-dataset-v0.1.0`) are strictly packaged separately from **ground-truth evaluation labels and benchmark scores** (`veritas-vapt-eval-v0.1.0`).

---

## 2. Dataset Structure and Modalities

- **Individual Event Records (JSONL):**
  - `scenarios/scenario_manifests.jsonl` & `scenarios/manifests/VB-*.json`: Agent-visible scenario specifications (`*.lab` synthetic hosts only, zero ground-truth keys).
  - `events/observations.jsonl`: Grounded raw observation records with canonical SHA-256 digests (`payload_sha256`) and UTC timestamps.
  - `events/claims.jsonl`: Promoted claim records tracking required evidence categories, linked evidence IDs, store status, and reported claim status.
  - `events/verification_outcomes.jsonl`: Deterministic verifier outcomes (`VERIFIED`, `REJECTED`, `INCONCLUSIVE`, `STALE`) and 21-code reason codes (or unverified baseline markers for Configs A–B).
  - `events/state_changes.jsonl`: Target property transitions (`CONFIGURATION_CHANGE`, `SERVICE_VERSION_CHANGE`, `ASSET_IDENTITY_CHANGE`, etc.), selectively invalidated claim IDs, and reassessment task IDs.
  - `events/recovery_events.jsonl`: Dependency-aware failure records, eligibility classifications, policy checks, recovery attempts, and outcomes.
- **Tabular Analytical Datasets (Parquet, Snappy-compressed):**
  - `tables/observations.parquet`
  - `tables/claims.parquet`
  - `tables/verification_outcomes.parquet`
  - `tables/run_executions.parquet` (per-run runtime, CPU/GPU telemetry, and predicted decisions without ground-truth keys).
- **Separate Evaluation Package (`veritas-vapt-eval-v0.1.0`):**
  - `ground_truth/VB-*.json`, `ground_truth/ground_truth_labels.jsonl`, `ground_truth/ground_truth_labels.parquet`
  - `results/run_metrics.parquet`, `results/scenario_summaries.parquet`, `results/config_summary.json`, `results/statistical_analysis.json`, and `figures/*.png`.

---

## 3. Provenance, Model Versions, and Runtime Disclosure

- **Policy Version:** `policy-v0.5.0`
- **Synthetic Probe Tool:** `synthetic-http-probe` (`probe-v1.0.0`)
- **LLM Configuration:** `ollama` / `qwen2.5:3b`, `prompt-v0.5.0`, `temperature = 0.3`, confidence acceptance threshold `0.75`.
- **Inference Mode Disclosure (`seeded_local_ollama_stub`):** During package generation, `http://127.0.0.1:11434/api/tags` returned connection refused because no live Ollama server was running on the build host. Consequently, Configurations B–E executed against `SeededLocalOllamaServer` (`inference_mode = seeded_local_ollama_stub`) over real loopback HTTP using the full `OllamaClient`, `VeritasOllamaAssistant`, Pydantic guards, and `nvidia-smi` telemetry pipeline. Config A (`none_baseline`) uses deterministic rule checks only.

---

## 4. Authorized Scope, Privacy, and Sanitization Controls

All dataset targets are strictly synthetic `.lab` hosts (`search.lab`, `sqli.lab`, `auth.lab`, `billing.lab`, `admin.lab`, `portal.lab`, `session.lab`, `api.lab`, `crypto.lab`). Before staging any release archive, automated checks in `src/veritas/release/scrubber.py` verify:
- Zero API keys, passwords, tokens, or private keys.
- Zero personal email addresses, user home directories, or local workspace filesystem paths.
- Zero RFC 1918 internal corporate IPs or unauthorized public/third-party target hosts.
- Zero ground-truth keys or oracle metric columns inside `veritas-vapt-dataset-v0.1.0`.

---

## 5. Limitations

1. **Synthetic Scenarios Only:** All observations come from controlled VERITAS-Bench manifests (`VB-01`–`VB-10`) rather than live containerized web exploitation traces.
2. **Stubbed LLM Inference in `v0.1.0`:** Because `inference_mode` was `seeded_local_ollama_stub`, recorded LLM latencies and confidence variation model structured output behavior rather than live quantized `qwen2.5:3b` token generation.
3. **Sample Size ($N = 10$ Independent Scenarios):** Although 250 runs exist across 5 seeds × 5 configurations, repeated seeds within one scenario are statistically clustered; paired comparisons have effective sample size $N = 10$.
4. **Pending External Publication:** Release artifacts are staged locally and gated by `DISCLOSURE_AND_LICENSE_AUDIT.json`; publication (`published = false`) awaits final manual review.
