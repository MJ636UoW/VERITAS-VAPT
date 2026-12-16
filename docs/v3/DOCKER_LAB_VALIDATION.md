# Docker-Based Isolated Lab Validation (`exp_docker_lab_v3`)

**Status:** **COMPLETED** (Containerized `labs/synthetic_vuln_app/` built, executed across `v1_vulnerable -> v2_partial_patch` under Docker Compose, and cleanly torn down)  
**Preservation Guarantee:** `v0.2.0` live-lab artifacts ([live_lab_report.json](file:///d:/VAPT_PAPER/experiments/v2/live_lab/live_lab_report.json) and `live_lab_v2.db`) remain untouched. All `v0.3.0` containerized artifacts live separately under [experiments/v3/docker_lab/](file:///d:/VAPT_PAPER/experiments/v3/docker_lab/docker_lab_report.json).

---

## 1. Root-Cause Resolution of the `v0.2.0` Docker Blocker & Packaging Fixes

In `v0.2.0`, Docker container execution failed at client handshake because `//./pipe/dockerDesktopLinuxEngine` was not listening. Root-cause diagnosis in Stage 16 revealed three concrete infrastructure & packaging defects fixed in `v0.3.0-validation`:

1. **Docker Desktop Lifecycle in Non-Interactive Shells:** `docker desktop start` launched `com.docker.backend.exe` as a child inside the calling Win32 Job Object and exited immediately after printing `Starting Docker Desktop`, causing Windows to terminate the backend process tree before subsequent CLI calls. Running `com.docker.backend.exe` (`Docker Desktop 4.83.0`, `Engine 29.6.2`, `linux/amd64` WSL 2) as an explicit background daemon resolved daemon availability.
2. **Missing Container Module & Loopback Bind in `v0.2.0` Packaging:** The prior [Dockerfile](file:///d:/VAPT_PAPER/labs/synthetic_vuln_app/Dockerfile) copied only `server.py`, which imported `veritas.lab.app` (absent from `python:3.12-slim`) and bound `127.0.0.1` inside the container (unreachable via Docker bridge NAT). We refactored [server.py](file:///d:/VAPT_PAPER/labs/synthetic_vuln_app/server.py) into a zero-dependency stdlib server supporting `LAB_STATE_PROFILE=v1_vulnerable | v2_partial_patch` and binding `0.0.0.0:8089` inside the container while restricting host exposure strictly to `127.0.0.1`.
3. **Windows Socket Binding Conflict on Host Port `8089`:** Initial container startup failed with `WinError 10013` (`listen tcp4 127.0.0.1:8089: bind: An attempt was made to access a socket in a way forbidden by its access permissions`). Remapping host loopback port binding in [docker-compose.yml](file:///d:/VAPT_PAPER/labs/synthetic_vuln_app/docker-compose.yml) to `"127.0.0.1:${LAB_HOST_PORT:-18089}:8089"` resolved the host socket collision (`18089` confirmed free).

---

## 2. Container Security Hardening & Scope Controls

Inspected verbatim via `docker inspect veritas-synthetic-lab`:
- **Container ID (Phase 1):** `5f37d33eb9ea765b4f75dbc86fd713630bdfc9c5f896c74ee091c40ba410e6ef`
- **Status:** `running`
- **Host Port Mapping:** `{"8089/tcp":[{"HostIp":"127.0.0.1","HostPort":"18089"}]}` (strictly localhost-only; zero `0.0.0.0` / public exposure)
- **Container Hardening:** `ReadonlyRootfs: true`, `CapDrop: ["ALL"]`, `no-new-privileges: true`, isolated bridge `synthetic_vuln_app_isolated_lab_net`.
- **Negative Scope Checks Verified Live:**
  - `public_host_blocked: True` (`http://example.com` rejected via `ScopePolicyError`)
  - `disallowed_path_blocked: True` (`/etc/passwd` rejected via `ScopePolicyError`; only bounded HTTP `GET` paths `/health`, `/search`, `/login`, `/debug`, `/admin` permitted; zero LLM shell execution).

---

## 3. Executed Two-State Container Lifecycle Validation (`v1_vulnerable` → `v2_partial_patch`)

Executed via [run_docker_lab_validation.py](file:///d:/VAPT_PAPER/scripts/run_docker_lab_validation.py), storing `8` SHA-256 integrity-hashed `EvidenceItem` records in [docker_lab_v3.db](file:///d:/VAPT_PAPER/experiments/v3/docker_lab/docker_lab_v3.db) and [docker_lab_report.json](file:///d:/VAPT_PAPER/experiments/v3/docker_lab/docker_lab_report.json):

| Claim ID | Claim Type | Target Component | Phase 1 (`v1_vulnerable`, State v1) | Post-Patch Invalidation (`v1 -> v2_partial_patch`) | Phase 3 Re-Probe (`v2_partial_patch`, State v2) |
|---|---|---|---|---|---|
| `clm_dkr_xss` | `reflected_xss` | `service.web.xss_escaped` | **`VERIFIED`** (`ALL_OBLIGATIONS_SATISFIED`) | **`STALE`** (invalidated) | **`REJECTED`** (`DIRECT_CONTRADICTION`) |
| `clm_dkr_debug` | `exposed_debug_endpoint` | `service.admin.debug_enabled` | **`VERIFIED`** (`ALL_OBLIGATIONS_SATISFIED`) | **`STALE`** (invalidated) | **`REJECTED`** (`DIRECT_CONTRADICTION`) |
| `clm_dkr_xfo` | `missing_security_header` | `service.auth.x_frame_options` | **`VERIFIED`** (`ALL_OBLIGATIONS_SATISFIED`) | **`VERIFIED`** (preserved; unchanged) | **`VERIFIED`** (`ALL_OBLIGATIONS_SATISFIED`) |
| `clm_dkr_cookie` | `insecure_session_cookie` | `service.session.cookie_http_only` | **`INCONCLUSIVE`** (`UNSUPPORTED_CLAIM_TYPE`) | **`INCONCLUSIVE`** | **`INCONCLUSIVE`** (`UNSUPPORTED_CLAIM_TYPE`) |

- **Live `qwen2.5:3b` Advisory Analysis:** `summarise_observations` succeeded in `38,902.65 ms` and `generate_hypotheses` succeeded in `19,866.64 ms` (`Potential HTTP Reflection Vulnerability`, confidence `0.85`).
- **Evidence Provenance Preserved (`8` items):** All `5` Phase-1 probes (`target_state_version=1`, UTC `2026-12-16T01:53:33Z`) and `3` selective Phase-3 re-probes (`target_state_version=2`, UTC `2026-12-16T01:54:48Z`) carry distinct `execution_id`, `observation_id`, `tool_version=http-probe-v1.0.0`, `authorized_by=veritas-research-validation-v3`, and `integrity_hash`.

### Honest Finding Exposed During Docker Validation
Registering `clm_dkr_cookie` with `claim_type = "insecure_session_cookie"` alongside `cookie_flag_check` HTTP probes empirically demonstrated strict claim-type registry matching: `ClaimVerificationEngine` registers `InsecureCookieObligation` under `"insecure_cookie"` ([obligations.py](file:///d:/VAPT_PAPER/src/veritas_vapt/obligations.py#L363)), not `"insecure_session_cookie"`. Rather than coercing aliases or crashing, VERITAS deterministically abstained with `INCONCLUSIVE (UNSUPPORTED_CLAIM_TYPE)` — confirming safe fail-closed behavior while highlighting claim-type naming strictness between LLM hypothesis labels and deterministic obligation keys.
