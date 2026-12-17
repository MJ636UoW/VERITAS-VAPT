# Final Experiment Register (`v0.1` to `v0.4`)

All historical raw runs remain unmodified in separate directories. Total cumulative ablation runs across `v0.1`–`v0.4`: **`1,018` runs** (`250 + 240 + 240 + 240 + 48`), including **`576` live local Ollama runs** (`B–E` × `3` series × `48` runs = `576`) plus `24` live container/lab scenarios across `v0.2`–`v0.4`.

| Experiment ID | Version | Scope / Target | Model / Inference Mode | Scenarios × Seeds (Runs) | Raw Path | Key Finding |
|---|---|---|---|---:|---|---|
| `veritas_ablation_v1` | `v0.1.0` | Initial `VB-01..10` | `qwen2.5:3b` (`seeded_stub` B–E) + `none` (A) | `10 × 5` (`250` runs) | `experiments/results/raw_runs.jsonl` | Initial baseline prototype; stub LLM replaced in `v0.2` |
| `veritas_ablation_v2` | `v0.2.0` | Expanded `VB-01..24` | Live Ollama `qwen2.5:3b` (`B–E`: `192` live, `418` calls) | `24 × 2` (`240` runs) | `experiments/v2/results/raw_runs.jsonl` | `E = 1.000` M1/M2 vs `B = 0.0417` M1 (`Holm p = 0.0003`) |
| `exp_live_lab_v2` | `v0.2.0` | Local `SyntheticLabHttpServer` | Live `qwen2.5:3b` (`127.0.0.1`) | `3` claims, 2 states | `experiments/v2/live_lab/live_lab_report.json` | Initial HTTP GET probe + SHA-256 verification check |
| `veritas_ablation_v3_replication` | `v0.3.0` | Clean replication of `v0.2.0` | Live Ollama `qwen2.5:3b` (`192` live, `418` calls) | `24 × 2` (`240` runs) | `experiments/v3/replication/results/raw_runs.jsonl` | Exact metric replication (`C=0.50`, `D=0.75`, `E=1.00`, `0` unsup) |
| `veritas_ablation_v3_llama32_1b` | `v0.3.0` | Cross-model diversity (`VB-01..24`) | Live Ollama `llama3.2:1b` (`192` live, `418` calls) | `24 × 2` (`240` runs) | `experiments/v3/model_llama32_1b/results/raw_runs.jsonl` | `B` worsened (`0.0208` M1, `123/418` errors); `E` M1 `1.00`, Strict Op `0.9792` (`47/48`) |
| `exp_docker_lab_v3` | `v0.3.0` | Container `synthetic_vuln_app` (`127.0.0.1:18089`) | Live `qwen2.5:3b` advisory | `4` claims (`v1 -> v2`) | `experiments/v3/docker_lab/docker_lab_report.json` | Exposed fail-closed abstention on `insecure_session_cookie` key mismatch |
| `exp_external_val_v3` | `v0.3.0` | Second synthetic portal (`ExternalPortalAppServer`) | Live `qwen2.5:3b` advisory | `8` scenarios (`EXT-01..08`) | `experiments/v3/external_validation/external_validation_report.json` | `8/8` (`1.00`) vs `2/8` unverified baseline |
| **`veritas_ablation_v4_config_f`** | **`v0.4.0`** | Deterministic control (`VB-01..24`) | **`NONE` (`0` LLM calls)** | `24 × 2` (**`48` runs**) | `experiments/v4/config_f/results/raw_runs.jsonl` | **`F = 1.000` M1/M2/Strict Op** at `10.29 ms` mean runtime (`E - F = 0.000` accuracy delta) |
| **`exp_heldout_mutillidae_v4`** | **`v0.4.0`** | Independent open-source **OWASP Mutillidae II** (`127.0.0.1:8888`) | Deterministic frozen (`0` LLM) | `8` scenarios (`MUT-01..08`) | `experiments/v4/heldout_mutillidae/heldout_mutillidae_report.json` | **`7/8` (`0.875`)**; exposed genuine `MUT-03` false negative from synthetic body sentinel |
