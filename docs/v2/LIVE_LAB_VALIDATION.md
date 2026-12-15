# Controlled Live Lab Validation Report (`exp_live_lab_v2`)

**Status:** **PARTIALLY COMPLETED** (Local Python HTTP synthetic target lab & bounded HTTP probes **COMPLETED** with live `qwen2.5:3b`; Docker Desktop container engine **BLOCKED** because `//./pipe/dockerDesktopLinuxEngine` is not running)  
**Artifact Output:** `experiments/v2/live_lab/live_lab_report.json` & `experiments/v2/live_lab/live_lab_v2.db`

---

## 1. Environment & Scope Enforcement

- **Implementation Modules:** `src/veritas/lab/app.py` (`SyntheticLabHttpServer`), `src/veritas/lab/probe_runner.py` (`BoundedHttpProbeRunner`, `HttpProbeSpec`).
- **Docker Container Packaging:** Authored under `labs/synthetic_vuln_app/` (`Dockerfile`, `docker-compose.yml`, `server.py`), **NOT EXECUTED** (`docker version` failed to connect to `npipe:////./pipe/dockerDesktopLinuxEngine`).
- **Security Controls Verified (`tests/test_v2_bench_and_live_lab.py`):**
  - Arbitrary shell commands disallowed; HTTP `GET` only against allowlisted paths (`/health`, `/search`, `/login`, `/debug`, `/admin`).
  - `ScopePolicyError` verified against unauthorized public hosts (`http://example.com`) and non-allowlisted paths (`/etc/passwd`).
  - Proxy bypass prevented (`ProxyHandler({})` restricts traffic strictly to loopback `127.0.0.1`).

---

## 2. Executed End-to-End Live HTTP Probe Experiment (`exp_live_lab_v2`)

Executed via `.\.venv\Scripts\python.exe scripts\run_live_lab_validation.py`:
- **Target:** `127.0.0.1:49679` (`authorized_by = "veritas-research-validation"`, tool `veritas-bounded-http-probe` `http-probe-v1.0.0`, policy `policy-v0.5.0`).
- **Phase 1 (`v1_vulnerable`, `version_number = 1`, `state_hash = bbfc7518...`, `4` real HTTP `GET` probes):**
  - `clm_lab_xss` (`GET /search?q=veritas<xss>99`): **`VERIFIED`** (`ALL_OBLIGATIONS_SATISFIED`)
  - `clm_lab_xfo` (`GET /login`, absent `X-Frame-Options`): **`VERIFIED`** (`ALL_OBLIGATIONS_SATISFIED`)
  - `clm_lab_debug` (`GET /debug`, HTTP 200 sensitive body): **`VERIFIED`** (`ALL_OBLIGATIONS_SATISFIED`)
- **Live `qwen2.5:3b` Hypothesis Analysis over Real HTTP Probe Payloads:**
  - `summarise_observations`: `SUCCEEDED` in `22,769.2 ms`
  - `generate_hypotheses`: `SUCCEEDED` in `21,113.5 ms` -> `"Potential XSS Vulnerability in Search Endpoint"` (`confidence = 0.95`)
- **Phase 2 (Selective Patch Transition `v1 -> v2_partial_patch`):**
  - Escaped HTML on `/search`, disabled `/debug` (`403`), changed `ui.theme` (`light -> dark`), left `/login` missing `X-Frame-Options` unchanged.
  - Selective state reconciliation invalidated **only** `clm_lab_xss` & `clm_lab_debug` -> `STALE`, while preserving `clm_lab_xfo` -> **`VERIFIED`** (`tasks = 2`).
- **Phase 3 (Selective Re-Probe of 2 Invalidated Endpoints, `3` HTTP `GET` probes):**
  - `clm_lab_xss` -> **`REJECTED`** (`DIRECT_CONTRADICTION`; `veritas&lt;xss&gt;99` no longer unescaped)
  - `clm_lab_debug` -> **`REJECTED`** (`DIRECT_CONTRADICTION`; HTTP `403`)
  - `clm_lab_xfo` -> remains **`VERIFIED`** (`ALL_OBLIGATIONS_SATISFIED`)

*(Note: Live-lab observations are stored cleanly under `experiments/v2/live_lab/` and never mixed into `veritas_ablation_v2` synthetic manifest datasets.)*
