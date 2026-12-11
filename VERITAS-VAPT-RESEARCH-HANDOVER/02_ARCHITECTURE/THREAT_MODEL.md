# VERITAS-VAPT Threat Model

## 1. Security Scope and Protected Assets

VERITAS-VAPT operates on synthetic or explicitly authorized isolated security labs. The threat model protects two classes of assets:

1. **System & Host Safety Assets:** The Windows workstation, local network, and external/public systems (preventing unauthorized scanning, SSRF, or arbitrary shell execution).
2. **Epistemic & Research Integrity Assets:** Evidence records, state epochs, claim statuses, verification audit logs, and provenance metadata (preventing hallucinated findings, stale evidence leakage, or cross-asset misattribution).

---

## 2. Trust Boundaries

| Boundary | Untrusted / External Input | Trusted Guard |
|---|---|---|
| Config & Scope Boundary | Operator YAML files, target hostnames, LLM URLs | `load_config`, `PolicySettings`, `TargetScope`, `is_isolated_or_synthetic_host` (**Implemented**) |
| LLM Output Boundary | Local Ollama generated text, JSON, confidence scores | Structured parser (Proposed) -> `Hypothesis` (`PROPOSED` only); `verify_claim_deterministically` ignores `model_confidence` (**Implemented**) |
| Probe & Target Boundary | Synthetic target HTTP responses, headers, error strings | Deterministic probe adapters without shell execution (Proposed); `EvidenceRecord` schema & SHA-256 (**Implemented**) |
| Storage & Verifier Boundary | Evidence pools, explicit `candidate_evidence_ids`, state updates | `VeritasStore` SQLite transactions, `verify_claim_deterministically` (**Implemented**) |

---

## 3. Threat Scenarios and Mitigations

### T1. Arbitrary Shell Execution via LLM Output
* **Vector:** Prompt injection in a target HTTP response or model hallucination outputs shell commands (`curl`, `rm`, PowerShell).
* **Impact:** Host compromise or unintended scanning outside lab boundaries.
* **Controls:**
  * *Implemented:* `PolicySettings.allow_llm_shell_execution` is locked to `Literal[False]`; zero `subprocess`, `os.system`, or `eval` calls exist in `src/veritas_vapt/`.
  * *Proposed:* Tool dispatch layer permits only an explicit allowlist of typed Python HTTP/probe functions; never invokes a shell.

### T2. Unrestricted Scanning of Public or Cloud Metadata Targets (SSRF / Scope Escape)
* **Vector:** Malicious or misconfigured hostname/IP such as `example.com`, `8.8.8.8`, `0.0.0.0`, `169.254.169.254`, `evil.com/x.lab`, or `user@auth.lab`, or external `llm.base_url`.
* **Impact:** Unauthorized third-party scanning, cloud metadata exposure, or paid external API calls.
* **Controls:**
  * *Implemented:* `is_isolated_or_synthetic_host` enforces strict DNS syntax (`_HOSTNAME_RE`), allows only `localhost` / `.local` / `.internal` / `.lab` / `.synthetic` / `.test` or loopback/RFC1918/ULA IPs, rejects `0.0.0.0`, link-local, multicast, and paths/userinfo. `LlmSettings.base_url` requires an isolated/local host. `PolicySettings.allow_public_targets` is locked to `Literal[False]`.
  * *Proposed:* Runtime probe dispatcher re-checks resolved IP addresses (DNS rebinding protection) before opening sockets and enforces `TargetScope.allowed_hosts` per request.

### T3. Hallucinated Vulnerability Promoted as Verified Finding
* **Vector:** Local LLM outputs a confident hypothesis (`model_confidence = 0.99`) with no supporting tool observation.
* **Impact:** False-positive vulnerability reports corrupting VAPT results and benchmark metrics.
* **Controls:**
  * *Implemented:* `Hypothesis` and `Claim` are structurally separate; `promote_hypothesis_to_claim` creates an `UNVERIFIED` claim; `verify_claim_deterministically` never inspects `model_confidence` and returns `INDETERMINATE_MISSING_EVIDENCE` when evidence is absent.

### T4. Cross-Asset or Cross-Target Evidence Misattribution
* **Vector:** Evidence collected on `billing.lab` (or Target 2) is matched against or explicitly passed to verify a claim for `auth.lab` (or Target 1).
* **Impact:** False verification on an untested asset or silent masking of an actual vulnerability.
* **Controls:**
  * *Implemented:* `verify_claim_deterministically` filters pool queries by `(target_id, asset_id, component)` and raises `EvidenceIntegrityError` when explicit `candidate_evidence_ids` belong to a different `target_id`, `asset_id`, or `component`.
  * *Proposed:* First-class `AssetRecord` table binding `asset_id` to validated hosts/ports in `TargetScope.allowed_hosts`.

### T5. Stale Evidence Reuse After Target Patch or State Change
* **Vector:** Target is patched or reconfigured (`auth_service` or `billing_service` updated), but old observations are reused to claim a vulnerability still exists or is absent.
* **Impact:** Stale-claim leakage and unreliable remediation verification.
* **Controls:**
  * *Implemented:* `advance_state_epoch` deactivates the prior epoch (`idx_one_active_epoch`), marks affected/unscoped `VALID` evidence `STALE`, downgrades dependent claims to `INVALIDATED_STALE`, and blocks recording new `VALID` evidence into inactive epochs (`EvidenceIntegrityError`). `verify_claim_deterministically` independently checks component consistency across epochs.

### T6. Evidence Tampering or Non-Deterministic Serialization
* **Vector:** Modified JSON payload in SQLite, `NaN`/non-JSON values causing hash vs. storage divergence, or mismatched `source_tool` provenance.
* **Impact:** Compromised audit integrity.
* **Controls:**
  * *Implemented:* `compute_canonical_sha256` uses strict JSON (`allow_nan=False`), `verify_claim_deterministically` re-computes `payload_sha256` before accepting evidence (`EvidenceIntegrityError`), and `EvidenceRecord` enforces `source_tool == provenance.tool_name`.
  * *Proposed:* Full-envelope SHA-256 hash covering `(target_id, asset_id, component, state_epoch_id, observation_type, payload, provenance)` and read-only SQLite file permissions during post-run evaluation.

### T7. Missing Evidence Treated as Proof of Security
* **Vector:** Probe fails, times out, or returns partial data; system reports "no vulnerability".
* **Impact:** False-negative reporting.
* **Controls:**
  * *Implemented:* `PolicySettings.treat_missing_evidence_as_absent = Literal[False]`; `VerificationOutcome` distinguishes `REFUTED` (explicit valid negative observation `finding_observed: false`) from `INDETERMINATE_MISSING_EVIDENCE` (missing, stale, malformed, or conflicting evidence).

### T8. Denial of Service / Resource Exhaustion on 16 GB Windows Host
* **Vector:** Oversized LLM context, concurrent model loads, or unbounded probe loops exhausting 16 GB RAM / GPU VRAM.
* **Impact:** Process crash or incomplete experiment logs.
* **Controls:**
  * *Implemented:* `LlmSettings.timeout_seconds` bounded (`1 <= timeout <= 600`); single-node SQLite avoids multi-service memory overhead.
  * *Proposed:* Single-flight Ollama request lock, maximum prompt/response size limits, and bounded per-run probe quotas.
