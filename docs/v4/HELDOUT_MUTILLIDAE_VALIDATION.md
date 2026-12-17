# Held-Out Open-Source Validation: OWASP Mutillidae II (`v0.4`, Phase 6)

**Status:** COMPLETED (`7 / 8` matched pre-specified ground truth; `1 / 8` exposed concrete probe-adapter false negative)  
**Target:** Independent Docker Hub image `webpwnized/mutillidae:www` + `database` bound strictly to `127.0.0.1:8888`  
**Pre-Registered Protocol:** [heldout_protocol.json](file:///d:/VAPT_PAPER/experiments/v4/heldout_mutillidae/heldout_protocol.json)  
**Execution Output & DB:** [heldout_mutillidae_report.json](file:///d:/VAPT_PAPER/experiments/v4/heldout_mutillidae/heldout_mutillidae_report.json), [heldout_mutillidae_v4.db](file:///d:/VAPT_PAPER/experiments/v4/heldout_mutillidae/heldout_mutillidae_v4.db)

---

## 1. Experimental Protocol & Engine Freeze Discipline

1. Prior to probing `127.0.0.1:8888`, all `15` source files across `src/veritas_vapt/`, `src/veritas/lab/probe_runner.py`, `src/veritas/state/`, and `src/veritas/recovery/` were SHA-256 frozen in [ENVIRONMENT_MANIFEST.json](file:///d:/VAPT_PAPER/docs/v4/ENVIRONMENT_MANIFEST.json). No rules were modified after observing results.
2. Negative scope checks executed live confirmed `public_host_blocked = True` (`http://example.com`) and `disallowed_path_blocked = True` (`/etc/passwd`). Zero exploit payloads or arbitrary shell commands were issued; only bounded HTTP `GET` probes on `/index.php` and `/passwords/accounts.txt`.

---

## 2. Observed Results (`MUT-01` to `MUT-08`)

| Scenario | Pre-Specified Expectation | Observed Outcome (`Reason Code`) | Match? | Observed HTTP Evidence / Analysis |
|---|---|---|---|---|
| `MUT-01` | `VERIFIED` (`CSP` absent) | **`VERIFIED`** (`ALL_OBLIGATIONS_SATISFIED`) | **Yes** | `GET /index.php` returned `200`; `Content-Security-Policy` absent |
| `MUT-02` | `VERIFIED` (`XFO` absent) | **`VERIFIED`** (`ALL_OBLIGATIONS_SATISFIED`) | **Yes** | `GET /index.php` returned `200`; `X-Frame-Options` absent |
| **`MUT-03`** | **`VERIFIED`** (`/passwords/accounts.txt` exposed) | **`REJECTED`** (`DIRECT_CONTRADICTION`) | **NO (FN)** | Real plaintext credentials returned (`200`, `text/plain`, `adminpass`), yet frozen `probe_runner.py#L221` requires `"SYNTHETIC_DEBUG_EXPOSED"` in body -> `sensitive_body_observed=false`! |
| `MUT-04` | `VERIFIED` (`PHPSESSID` missing flags) | **`VERIFIED`** (`ALL_OBLIGATIONS_SATISFIED`) | **Yes** | Confirmed live `Set-Cookie: PHPSESSID=...; path=/` omits `HttpOnly` & `Secure` |
| `MUT-05` | `INCONCLUSIVE` (partial XSS) | **`INCONCLUSIVE`** (`MISSING_REQUIRED_CATEGORY`) | **Yes** | Collected `http_reflection_check` only without `content_type_check` |
| `MUT-06` | `REJECTED` (cross-asset probe) | **`REJECTED`** (`CROSS_ASSET_EVIDENCE`) | **Yes** | Probe from `ast_mut_secondary` rejected against `ast_mut_www` claim |
| `MUT-07` | `VERIFIED -> STALE` (drift) | **`VERIFIED -> STALE`** (`irrel=0; rel=1 task`) | **Yes** | `ui.showhints=0` preserved `VERIFIED`; `service.mutillidae.csp_header=enforced` triggered `STALE` |
| `MUT-08` | `INCONCLUSIVE` (`sqli` unregistered) | **`INCONCLUSIVE`** (`UNSUPPORTED_CLAIM_TYPE`) | **Yes** | High model confidence (`0.93`) ignored when obligation class unregistered |

---

## 3. Critical Scientific Takeaway

Evaluating frozen VERITAS-VAPT against an independent third-party OWASP application verified clean transfer of header checks, cookie flag checks, selective state invalidation, cross-asset rejection, and safe abstention (`7/8`), **while exposing real probe-adapter overfitting** (`MUT-03`): sentinel-string checks authored for synthetic containers (`"SYNTHETIC_DEBUG_EXPOSED"`) fail silently (`DIRECT_CONTRADICTION` false negative) when confronted with real open-source credential leaks unless decoupled into generalized content detectors.
