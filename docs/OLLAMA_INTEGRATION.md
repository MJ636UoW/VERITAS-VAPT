# VERITAS-VAPT Local Ollama Integration

Local LLM integration is implemented in `src/veritas/llm/` ([models.py](../src/veritas/llm/models.py), [prompts.py](../src/veritas/llm/prompts.py), [telemetry.py](../src/veritas/llm/telemetry.py), [client.py](../src/veritas/llm/client.py), [assistant.py](../src/veritas/llm/assistant.py)), configured via [config/default.yaml](../config/default.yaml).

---

## 1. Configured Model, Runtime, and Observed Hardware Configuration

| Parameter | Observed / Configured Value | Notes |
|---|---|---|
| Runtime | `ollama` (local loopback REST API only) | Configured at `http://127.0.0.1:11434` (`ScopePolicyError` on non-local hosts). |
| Initial Model | `qwen2.5:3b` | Configured in [config/default.yaml](../config/default.yaml). |
| Prompt Version | `prompt-v0.5.0` | Tracked alongside canonical `prompt_sha256` per task. |
| Quantization / Digest | *Pending live daemon query* | Local Ollama daemon (`127.0.0.1:11434`) returned `ConnectionRefusedError [WinError 10061]` during build; `OllamaClient.inspect_model_metadata` populates `quantization_level`, `parameter_size`, and `model_digest` from `/api/show` whenever Ollama is running. |
| Operating System | `Windows-11-10.0.26300-SP0` | Observed via Python `platform.platform()`. |
| CPU | `AMD64 Family 25 Model 80 Stepping 0, AuthenticAMD` (`16` logical CPUs) | Observed via Python `platform.processor()` and `os.cpu_count()`. |
| GPU | `NVIDIA GeForce RTX 3060 Laptop GPU` (`6144 MiB` VRAM, driver `596.36`) | Observed via `nvidia-smi` (`0 MiB` used, `0 %` utilization at idle). |

Every experiment run records `OllamaModelMetadata` and `HardwareTelemetry` (`wall_latency_ms`, `process_cpu_time_ms`, `process_cpu_utilization_pct`, `gpu_vram_used_before_mib`, `gpu_vram_used_after_mib`, `gpu_utilization_pct`, `ollama_total_duration_ms`, `ollama_eval_duration_ms`, `ollama_prompt_eval_count`, `ollama_eval_count`) directly from runtime measurements.

---

## 2. Permitted Capabilities vs. Enforced Prohibitions

### Permitted (`VeritasOllamaAssistant`)
1. `summarise_observations` -> `ObservationSummaryOutput`
2. `generate_hypotheses` -> `HypothesisBatchOutput` persisted strictly as `VulnerabilityHypothesis(status = PROPOSED)`
3. `suggest_missing_evidence_types` -> `MissingEvidenceSuggestionOutput`
4. `explain_conflicting_observations` -> `ConflictExplanationOutput`
5. `suggest_next_assessment_steps` -> `NextStepSuggestionOutput`

### Prohibited (Enforced in Code)
* **Cannot verify claims:** Pydantic `extra="forbid"` rejects unexpected verification fields (such as `"verified": true`), and `VeritasOllamaAssistant` never updates `Claim.verification_status` or writes `VerificationResult`.
* **Cannot override deterministic policy or expand scope:** `OllamaClient` rejects non-local URLs, and `suggest_next_assessment_steps` rejects any `target_host` outside `TargetScope.allowed_hosts` (`LlmOutcomeStatus.POLICY_REJECTED`).
* **Cannot invent observation or evidence IDs:** Grounding guards verify every cited `observation_id`, `evidence_id`, and `claim_id` against the input context (`LlmOutcomeStatus.HALLUCINATED_REFERENCE`).
* **Cannot execute arbitrary commands:** `suggest_next_assessment_steps` rejects any `action_type` outside `ALLOWED_BOUNDED_ACTIONS` (`LlmOutcomeStatus.POLICY_REJECTED`), and no model output is ever passed to a shell or `subprocess`.

---

## 3. Graceful Failure Handling

| Failure Condition | `LlmOutcomeStatus` | Stored `ExecutionStatus` |
|---|---|---|
| Ollama offline / unreachable | `UNAVAILABLE` | `FAILED` |
| Request exceeds `timeout_seconds` | `TIMEOUT` | `FAILED` |
| Non-JSON text or invalid HTTP envelope | `MALFORMED_OUTPUT` | `FAILED` |
| Missing required fields or forbidden extra fields | `VALIDATION_ERROR` | `FAILED` |
| Cited ID absent from grounded context | `HALLUCINATED_REFERENCE` | `REJECTED_BY_POLICY` |
| Disallowed `action_type` or out-of-scope `target_host` | `POLICY_REJECTED` | `REJECTED_BY_POLICY` |
