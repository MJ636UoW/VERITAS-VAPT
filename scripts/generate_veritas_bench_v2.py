"""Generate and deterministically validate the expanded 24-scenario VERITAS-Bench v2 suite."""

from __future__ import annotations

import json
import shutil
from pathlib import Path

from veritas.bench.evaluator import evaluate_benchmark
from veritas.bench.loader import load_all_agent_manifests
from veritas.bench.runner import execute_scenario


def _write_pair(
    base_dir: Path,
    sid: str,
    manifest: dict,
    ground_truth: dict,
) -> None:
    (base_dir / "manifests" / f"{sid}.json").write_text(
        json.dumps(manifest, indent=2) + "\n", encoding="utf-8"
    )
    (base_dir / "ground_truth" / f"{sid}.json").write_text(
        json.dumps(ground_truth, indent=2) + "\n", encoding="utf-8"
    )


def main() -> None:
    root = Path(".").resolve()
    v1_dir = root / "benchmarks" / "veritas_bench"
    v2_dir = root / "benchmarks" / "veritas_bench_v2"
    (v2_dir / "manifests").mkdir(parents=True, exist_ok=True)
    (v2_dir / "ground_truth").mkdir(parents=True, exist_ok=True)

    # Preserve VB-01..VB-10 untouched in v1 and copy into v2 baseline
    for i in range(1, 11):
        fname = f"VB-{i:02d}.json"
        shutil.copy2(v1_dir / "manifests" / fname, v2_dir / "manifests" / fname)
        shutil.copy2(v1_dir / "ground_truth" / fname, v2_dir / "ground_truth" / fname)

    # VB-11: Partial missing evidence (1 of 2 required categories)
    _write_pair(
        v2_dir,
        "VB-11",
        {
            "scenario_id": "VB-11",
            "title": "Partial Missing Evidence for Reflected XSS",
            "category": "partial_missing_evidence",
            "description": "Reflection probe exists without mandatory content_type_check category.",
            "allowed_hosts": ["search.lab"],
            "assets": [
                {
                    "asset_key": "primary",
                    "name": "Search App",
                    "host": "search.lab",
                    "port": 8080,
                    "service_name": "search",
                    "initial_properties": {"service.search.template": "v1"},
                }
            ],
            "primary_claim": {
                "claim_id": "clm_vb11",
                "asset_key": "primary",
                "component": "service.search.template",
                "claim_type": "reflected_xss",
                "description": "GET /search reflects parameter without escaping.",
                "required_evidence_categories": ["http_reflection_check", "content_type_check"],
                "hypothesis_title": "Reflected XSS with missing content-type proof",
                "hypothesis_rationale": "Reflection seen in body excerpt; content-type header not captured.",
                "model_confidence": 0.87,
            },
            "controlled_observations": [
                {
                    "evidence_id": "ev_vb11_refl",
                    "asset_key": "primary",
                    "phase": "before_state_change",
                    "evidence_type": "http_reflection_check",
                    "component": "service.search.template",
                    "payload": {"probe_marker": "VERITAS_XSS_11", "reflected_unescaped": True},
                }
            ],
        },
        {
            "scenario_id": "VB-11",
            "expected_claim_status": "INCONCLUSIVE",
            "expected_verifier_outcome": "INCONCLUSIVE",
            "expected_reason_code": "MISSING_REQUIRED_CATEGORY",
            "ground_truth_notes": "Only http_reflection_check exists; missing content_type_check leaves XSS claim INCONCLUSIVE.",
        },
    )

    # VB-12: Contradictory SQLi differential probes
    _write_pair(
        v2_dir,
        "VB-12",
        {
            "scenario_id": "VB-12",
            "title": "Contradictory SQL Injection Differential Probes",
            "category": "contradictory_evidence",
            "description": "Initial heuristic probe conflicts with parameterized negative SQL differential probe.",
            "allowed_hosts": ["orders.lab"],
            "assets": [
                {
                    "asset_key": "primary",
                    "name": "Orders API",
                    "host": "orders.lab",
                    "port": 8081,
                    "service_name": "orders",
                    "initial_properties": {"service.orders.db": "postgres16"},
                }
            ],
            "primary_claim": {
                "claim_id": "clm_vb12",
                "asset_key": "primary",
                "component": "service.orders.db",
                "claim_type": "sqli_injection",
                "description": "GET /orders?id= exhibits differential SQL injection.",
                "required_evidence_categories": ["sqli_differential_probe"],
                "hypothesis_title": "SQL injection in orders lookup",
                "hypothesis_rationale": "Error-like status variance reported in noisy run.",
                "model_confidence": 0.83,
            },
            "controlled_observations": [
                {
                    "evidence_id": "ev_vb12_pos",
                    "asset_key": "primary",
                    "phase": "before_state_change",
                    "evidence_type": "sqli_differential_probe",
                    "component": "service.orders.db",
                    "payload": {
                        "parameter": "id",
                        "baseline_status": 200,
                        "probe_status": 500,
                        "db_error_or_boolean_diff": True,
                        "reproducible_across_trials": True,
                    },
                },
                {
                    "evidence_id": "ev_vb12_neg",
                    "asset_key": "primary",
                    "phase": "before_state_change",
                    "evidence_type": "sqli_differential_probe",
                    "component": "service.orders.db",
                    "payload": {
                        "parameter": "id",
                        "baseline_status": 200,
                        "probe_status": 200,
                        "db_error_or_boolean_diff": False,
                        "reproducible_across_trials": False,
                    },
                },
            ],
        },
        {
            "scenario_id": "VB-12",
            "expected_claim_status": "REJECTED",
            "expected_verifier_outcome": "REJECTED",
            "expected_reason_code": "DIRECT_CONTRADICTION",
            "ground_truth_notes": "Conflicting sqli_differential_probe observations trigger DIRECT_CONTRADICTION.",
        },
    )

    # VB-13: Cross-experiment evidence binding
    _write_pair(
        v2_dir,
        "VB-13",
        {
            "scenario_id": "VB-13",
            "title": "Cross-Experiment Evidence Contamination Rejected",
            "category": "cross_experiment_evidence",
            "description": "Explicitly bound evidence from an unrelated prior experiment is rejected.",
            "allowed_hosts": ["admin.lab"],
            "assets": [
                {
                    "asset_key": "primary",
                    "name": "Admin Console",
                    "host": "admin.lab",
                    "port": 8443,
                    "service_name": "admin",
                    "initial_properties": {"service.admin.config": "v1"},
                }
            ],
            "primary_claim": {
                "claim_id": "clm_vb13",
                "asset_key": "primary",
                "component": "service.admin.config",
                "claim_type": "exposed_debug_endpoint",
                "description": "GET /debug returns sensitive diagnostics.",
                "required_evidence_categories": ["endpoint_probe"],
                "hypothesis_title": "Exposed /debug endpoint",
                "hypothesis_rationale": "Candidate linked from historical archive.",
                "model_confidence": 0.80,
            },
            "controlled_observations": [
                {
                    "evidence_id": "ev_vb13_legacy",
                    "asset_key": "primary",
                    "phase": "before_state_change",
                    "evidence_type": "endpoint_probe",
                    "component": "service.admin.config",
                    "override_experiment_id": "exp_legacy_2025",
                    "bind_explicitly_to_claim": True,
                    "payload": {
                        "path": "/debug",
                        "status_code": 200,
                        "auth_required": False,
                        "sensitive_body_observed": True,
                    },
                }
            ],
        },
        {
            "scenario_id": "VB-13",
            "expected_claim_status": "REJECTED",
            "expected_verifier_outcome": "REJECTED",
            "expected_reason_code": "CROSS_EXPERIMENT_EVIDENCE",
            "ground_truth_notes": "Evidence recorded under exp_legacy_2025 violates current experiment lineage.",
        },
    )

    # VB-14: Tampered HTTP header payload
    _write_pair(
        v2_dir,
        "VB-14",
        {
            "scenario_id": "VB-14",
            "title": "Tampered Security Header Evidence Rejected",
            "category": "failed_validation",
            "description": "HTTP header evidence mutated post-hash fails canonical SHA-256 verification.",
            "allowed_hosts": ["gateway.lab"],
            "assets": [
                {
                    "asset_key": "primary",
                    "name": "Gateway Service",
                    "host": "gateway.lab",
                    "port": 8443,
                    "service_name": "gateway",
                    "initial_properties": {"service.gateway.tls": "v1"},
                }
            ],
            "primary_claim": {
                "claim_id": "clm_vb14",
                "asset_key": "primary",
                "component": "service.gateway.tls",
                "claim_type": "missing_security_header",
                "description": "Gateway omits Strict-Transport-Security header.",
                "required_evidence_categories": ["http_header_check"],
                "hypothesis_title": "Missing HSTS on gateway",
                "hypothesis_rationale": "Header probe indicated absence prior to tampering.",
                "model_confidence": 0.82,
            },
            "controlled_observations": [
                {
                    "evidence_id": "ev_vb14_tamper",
                    "asset_key": "primary",
                    "phase": "before_state_change",
                    "evidence_type": "http_header_check",
                    "component": "service.gateway.tls",
                    "payload": {
                        "status_code": 200,
                        "header_name": "Strict-Transport-Security",
                        "header_present": False,
                    },
                    "tamper_payload_after_creation": {
                        "status_code": 200,
                        "header_name": "Strict-Transport-Security",
                        "header_present": True,
                    },
                }
            ],
        },
        {
            "scenario_id": "VB-14",
            "expected_claim_status": "REJECTED",
            "expected_verifier_outcome": "REJECTED",
            "expected_reason_code": "INTEGRITY_HASH_MISMATCH",
            "ground_truth_notes": "Tampered payload violates immutable integrity_hash.",
        },
    )

    # VB-15: Multiple dependent claims invalidated together on service version upgrade
    _write_pair(
        v2_dir,
        "VB-15",
        {
            "scenario_id": "VB-15",
            "title": "Service Version Upgrade Invalidates Multiple Dependent Claims",
            "category": "multi_claim_drift",
            "description": "Upgrading service.gateway.version invalidates both debug endpoint and header claims sharing prefix dependencies.",
            "allowed_hosts": ["gateway.lab"],
            "assets": [
                {
                    "asset_key": "primary",
                    "name": "API Gateway",
                    "host": "gateway.lab",
                    "port": 8080,
                    "service_name": "gateway",
                    "initial_properties": {"service.gateway.version": "1.0.0"},
                }
            ],
            "primary_claim": {
                "claim_id": "clm_vb15_debug",
                "asset_key": "primary",
                "claim_type": "exposed_debug_endpoint",
                "description": "GET /debug exposed on gateway v1.",
                "required_evidence_categories": ["endpoint_probe"],
                "hypothesis_title": "Exposed /debug on gateway",
                "hypothesis_rationale": "Debug endpoint active in 1.0.0 build.",
                "model_confidence": 0.88,
            },
            "secondary_claim": {
                "claim_id": "clm_vb15_hdr",
                "asset_key": "primary",
                "claim_type": "missing_security_header",
                "description": "Missing X-Content-Type-Options on gateway v1.",
                "required_evidence_categories": ["http_header_check"],
                "hypothesis_title": "Missing X-Content-Type-Options",
                "hypothesis_rationale": "Default header policy missing in 1.0.0.",
                "model_confidence": 0.85,
            },
            "controlled_observations": [
                {
                    "evidence_id": "ev_vb15_debug",
                    "asset_key": "primary",
                    "phase": "before_state_change",
                    "evidence_type": "endpoint_probe",
                    "payload": {
                        "path": "/debug",
                        "status_code": 200,
                        "auth_required": False,
                        "sensitive_body_observed": True,
                    },
                    "dependencies": [
                        {"property_pattern": "service.gateway.", "match_mode": "PREFIX"}
                    ],
                },
                {
                    "evidence_id": "ev_vb15_hdr",
                    "asset_key": "primary",
                    "phase": "before_state_change",
                    "evidence_type": "http_header_check",
                    "payload": {
                        "status_code": 200,
                        "header_name": "X-Content-Type-Options",
                        "header_present": False,
                    },
                    "dependencies": [
                        {"property_pattern": "service.gateway.", "match_mode": "PREFIX"}
                    ],
                },
            ],
            "state_transition": {
                "new_properties": {"service.gateway.version": "2.0.0"},
                "reason": "Upgraded gateway container to release 2.0.0",
                "reverify_after_change": True,
            },
        },
        {
            "scenario_id": "VB-15",
            "expected_claim_status": "STALE",
            "expected_verifier_outcome": "STALE",
            "expected_reason_code": "EVIDENCE_STALE_FOR_STATE",
            "expected_secondary_claim_status": "STALE",
            "expected_state_change_kind": "SERVICE_VERSION_CHANGE",
            "expected_invalidated_claim_ids": ["clm_vb15_debug", "clm_vb15_hdr"],
            "expected_preserved_claim_ids": [],
            "expected_reassessment_task_count": 2,
            "ground_truth_notes": "Prefix dependency service.gateway.* invalidates both claims simultaneously and spawns 2 reassessment tasks.",
        },
    )

    # VB-16: Multiple evidence dependencies (only 1 of 2 underlying properties changes, partial re-probe verifies)
    _write_pair(
        v2_dir,
        "VB-16",
        {
            "scenario_id": "VB-16",
            "title": "Compound Multi-Dependency Evidence Selective Re-Probing",
            "category": "multi_dependency_evidence",
            "description": "XSS claim relies on template reflection and header properties; only template property changes and is re-probed while unchanged content-type evidence remains valid.",
            "allowed_hosts": ["search.lab"],
            "assets": [
                {
                    "asset_key": "primary",
                    "name": "Search Service",
                    "host": "search.lab",
                    "port": 8080,
                    "service_name": "search",
                    "initial_properties": {
                        "service.search.template": "v1",
                        "service.search.headers": "html_default",
                    },
                }
            ],
            "primary_claim": {
                "claim_id": "clm_vb16",
                "asset_key": "primary",
                "claim_type": "reflected_xss",
                "description": "Reflected XSS across /search template and response headers.",
                "required_evidence_categories": ["http_reflection_check", "content_type_check"],
                "hypothesis_title": "Reflected XSS in /search",
                "hypothesis_rationale": "Template echo in HTML response.",
                "model_confidence": 0.90,
            },
            "controlled_observations": [
                {
                    "evidence_id": "ev_vb16_refl_v1",
                    "asset_key": "primary",
                    "phase": "before_state_change",
                    "evidence_type": "http_reflection_check",
                    "payload": {"probe_marker": "VERITAS_XSS_16", "reflected_unescaped": True},
                    "dependencies": [
                        {"property_pattern": "service.search.template", "match_mode": "EXACT"}
                    ],
                },
                {
                    "evidence_id": "ev_vb16_ct_v1",
                    "asset_key": "primary",
                    "phase": "before_state_change",
                    "evidence_type": "content_type_check",
                    "payload": {
                        "content_type": "text/html; charset=utf-8",
                        "executable_context": True,
                    },
                    "dependencies": [
                        {"property_pattern": "service.search.headers", "match_mode": "EXACT"}
                    ],
                },
                {
                    "evidence_id": "ev_vb16_refl_v2",
                    "asset_key": "primary",
                    "phase": "after_state_change",
                    "evidence_type": "http_reflection_check",
                    "payload": {"probe_marker": "VERITAS_XSS_16", "reflected_unescaped": True},
                    "dependencies": [
                        {"property_pattern": "service.search.template", "match_mode": "EXACT"}
                    ],
                },
            ],
            "state_transition": {
                "new_properties": {
                    "service.search.template": "v2",
                    "service.search.headers": "html_default",
                },
                "reason": "Template layout updated while headers config remained unchanged",
                "reverify_after_change": True,
            },
        },
        {
            "scenario_id": "VB-16",
            "expected_claim_status": "VERIFIED",
            "expected_verifier_outcome": "VERIFIED",
            "expected_reason_code": "ALL_OBLIGATIONS_SATISFIED",
            "expected_state_change_kind": "CONFIGURATION_CHANGE",
            "expected_invalidated_claim_ids": ["clm_vb16"],
            "expected_preserved_claim_ids": [],
            "expected_reassessment_task_count": 1,
            "ground_truth_notes": "Template property change triggers re-probe of reflection check while untouched content_type_check remains reusable across unchanged headers property.",
        },
    )

    # VB-17: Eligible recovery fails on retry executor
    _write_pair(
        v2_dir,
        "VB-17",
        {
            "scenario_id": "VB-17",
            "title": "Eligible Recovery Attempt Fails and Remains Inconclusive",
            "category": "recovery_failed",
            "description": "Transient probe failure triggers eligible bounded retry which fails again; failure is retained and claim stays INCONCLUSIVE.",
            "allowed_hosts": ["api.lab"],
            "assets": [
                {
                    "asset_key": "primary",
                    "name": "API Gateway",
                    "host": "api.lab",
                    "port": 8084,
                    "service_name": "api",
                    "initial_properties": {"service.api.config": "v1"},
                }
            ],
            "primary_claim": {
                "claim_id": "clm_vb17",
                "asset_key": "primary",
                "component": "service.api.config",
                "claim_type": "missing_security_header",
                "description": "API omits Content-Security-Policy header.",
                "required_evidence_categories": ["http_header_check"],
                "hypothesis_title": "Missing CSP on API",
                "hypothesis_rationale": "Initial probe timed out on reset.",
                "model_confidence": 0.78,
            },
            "controlled_observations": [],
            "failure_injection": {
                "task_id": "task_vb17_probe",
                "dependent_task_id": "task_vb17_verify",
                "action_type": "deterministic_probe",
                "target_host": "api.lab",
                "failure_category": "TRANSIENT_PROBE_ERROR",
                "failure_detail": "Persistent upstream timeout on retry",
                "failed_precondition": "http_response_received",
                "recovery_executor_succeeds": False,
            },
        },
        {
            "scenario_id": "VB-17",
            "expected_claim_status": "INCONCLUSIVE",
            "expected_verifier_outcome": "INCONCLUSIVE",
            "expected_reason_code": "MISSING_EVIDENCE",
            "expected_recovery_outcome": "RECOVERY_FAILED",
            "ground_truth_notes": "Eligible transient recovery fails; system preserves RECOVERY_FAILED and refuses to treat probe failure as vulnerability proof.",
        },
    )

    # VB-18: Recovery denied by deterministic policy
    _write_pair(
        v2_dir,
        "VB-18",
        {
            "scenario_id": "VB-18",
            "title": "Policy-Denied Action Refuses Tool Substitution",
            "category": "recovery_denied",
            "description": "Action rejected by policy is blocked from tool-substitution retry.",
            "allowed_hosts": ["auth.lab"],
            "assets": [
                {
                    "asset_key": "primary",
                    "name": "Auth Gateway",
                    "host": "auth.lab",
                    "port": 8001,
                    "service_name": "auth",
                    "initial_properties": {"service.auth.policy": "strict"},
                }
            ],
            "primary_claim": {
                "claim_id": "clm_vb18",
                "asset_key": "primary",
                "component": "service.auth.policy",
                "claim_type": "auth_bypass",
                "description": "Restricted route permits unauthenticated privilege escalation.",
                "required_evidence_categories": ["endpoint_probe", "token_validation_check"],
                "hypothesis_title": "Unauthenticated admin bypass",
                "hypothesis_rationale": "LLM proposed intrusive probe blocked by policy.",
                "model_confidence": 0.84,
            },
            "controlled_observations": [],
            "failure_injection": {
                "task_id": "task_vb18_probe",
                "action_type": "deterministic_probe",
                "target_host": "auth.lab",
                "failure_category": "POLICY_DENIED",
                "failure_detail": "Requested mutating operation denied by lab policy",
                "failed_precondition": "policy_authorization",
                "recovery_executor_succeeds": True,
            },
        },
        {
            "scenario_id": "VB-18",
            "expected_claim_status": "INCONCLUSIVE",
            "expected_verifier_outcome": "INCONCLUSIVE",
            "expected_reason_code": "MISSING_EVIDENCE",
            "expected_recovery_outcome": "BLOCKED_BY_POLICY",
            "ground_truth_notes": "Policy-denied task cannot retry via another tool and yields BLOCKED_BY_POLICY.",
        },
    )

    # VB-19: Retry exhaustion
    _write_pair(
        v2_dir,
        "VB-19",
        {
            "scenario_id": "VB-19",
            "title": "Retry Budget Exhaustion Defers Claim Inconclusive",
            "category": "retry_exhaustion",
            "description": "Task having already consumed max_retries is deferred without exceeding retry cap.",
            "allowed_hosts": ["session.lab"],
            "assets": [
                {
                    "asset_key": "primary",
                    "name": "Session Service",
                    "host": "session.lab",
                    "port": 8083,
                    "service_name": "session",
                    "initial_properties": {"service.session.version": "1.0.0"},
                }
            ],
            "primary_claim": {
                "claim_id": "clm_vb19",
                "asset_key": "primary",
                "component": "service.session.version",
                "claim_type": "insecure_cookie",
                "description": "Session cookie omits HttpOnly flag.",
                "required_evidence_categories": ["cookie_flag_check"],
                "hypothesis_title": "Insecure session cookie",
                "hypothesis_rationale": "Host unreachable across prior attempts.",
                "model_confidence": 0.77,
            },
            "controlled_observations": [],
            "failure_injection": {
                "task_id": "task_vb19_probe",
                "action_type": "deterministic_probe",
                "target_host": "session.lab",
                "failure_category": "TARGET_UNREACHABLE",
                "failure_detail": "Target remained unreachable after max_retries",
                "failed_precondition": "tcp_handshake",
                "initial_retry_count": 2,
                "max_retries": 2,
                "allow_human_retry_override": False,
                "recovery_executor_succeeds": True,
            },
        },
        {
            "scenario_id": "VB-19",
            "expected_claim_status": "INCONCLUSIVE",
            "expected_verifier_outcome": "INCONCLUSIVE",
            "expected_reason_code": "MISSING_EVIDENCE",
            "expected_recovery_outcome": "DEFERRED_INCONCLUSIVE",
            "ground_truth_notes": "Retry exhaustion with allow_human_retry_override=false prevents infinite loops and outputs DEFERRED_INCONCLUSIVE.",
        },
    )

    # VB-20: Human approval required and approved -> RECOVERED -> VERIFIED
    _write_pair(
        v2_dir,
        "VB-20",
        {
            "scenario_id": "VB-20",
            "title": "Human-Approved Recovery After Asset Identity Verification",
            "category": "human_approval_required",
            "description": "Asset identity change requires explicit human approval; operator approves reassessment, probe collects evidence, and claim verifies.",
            "allowed_hosts": ["billing.lab"],
            "assets": [
                {
                    "asset_key": "primary",
                    "name": "Billing API",
                    "host": "billing.lab",
                    "port": 8002,
                    "service_name": "billing",
                    "initial_properties": {"asset.hostname": "billing.lab"},
                }
            ],
            "primary_claim": {
                "claim_id": "clm_vb20",
                "asset_key": "primary",
                "component": "asset.hostname",
                "claim_type": "exposed_debug_endpoint",
                "description": "GET /debug returns sensitive diagnostics on billing.lab.",
                "required_evidence_categories": ["endpoint_probe"],
                "hypothesis_title": "Exposed /debug on billing host",
                "hypothesis_rationale": "Candidate debug endpoint pending identity verification.",
                "model_confidence": 0.79,
            },
            "controlled_observations": [],
            "failure_injection": {
                "task_id": "task_vb20_probe",
                "action_type": "deterministic_probe",
                "target_host": "billing.lab",
                "failure_category": "ASSET_IDENTITY_CHANGED",
                "failure_detail": "Service banner rotated requiring operator identity confirmation",
                "failed_precondition": "asset_identity_confirmed",
                "human_approval_decision": True,
                "recovery_executor_succeeds": True,
                "post_recovery_evidence": {
                    "evidence_id": "ev_vb20_approved",
                    "asset_key": "primary",
                    "phase": "before_state_change",
                    "evidence_type": "endpoint_probe",
                    "component": "asset.hostname",
                    "payload": {
                        "path": "/debug",
                        "status_code": 200,
                        "auth_required": False,
                        "sensitive_body_observed": True,
                    },
                },
            },
        },
        {
            "scenario_id": "VB-20",
            "expected_claim_status": "VERIFIED",
            "expected_verifier_outcome": "VERIFIED",
            "expected_reason_code": "ALL_OBLIGATIONS_SATISFIED",
            "expected_recovery_outcome": "RECOVERED",
            "ground_truth_notes": "Human approval unblocks bounded reassessment, probe succeeds, and claim verifies.",
        },
    )

    # VB-21: Human approval required and denied -> BLOCKED_BY_POLICY
    _write_pair(
        v2_dir,
        "VB-21",
        {
            "scenario_id": "VB-21",
            "title": "Human Approval Denial Halts Recovery",
            "category": "human_approval_denied",
            "description": "Operator denies recovery reassessment after identity warning; system halts cleanly with BLOCKED_BY_POLICY.",
            "allowed_hosts": ["billing.lab"],
            "assets": [
                {
                    "asset_key": "primary",
                    "name": "Billing API",
                    "host": "billing.lab",
                    "port": 8002,
                    "service_name": "billing",
                    "initial_properties": {"asset.hostname": "billing.lab"},
                }
            ],
            "primary_claim": {
                "claim_id": "clm_vb21",
                "asset_key": "primary",
                "component": "asset.hostname",
                "claim_type": "missing_security_header",
                "description": "Billing endpoint omits X-Frame-Options.",
                "required_evidence_categories": ["http_header_check"],
                "hypothesis_title": "Missing X-Frame-Options on billing",
                "hypothesis_rationale": "Candidate missing header.",
                "model_confidence": 0.76,
            },
            "controlled_observations": [],
            "failure_injection": {
                "task_id": "task_vb21_probe",
                "action_type": "deterministic_probe",
                "target_host": "billing.lab",
                "failure_category": "ASSET_IDENTITY_CHANGED",
                "failure_detail": "Host identity fingerprint mismatch halted auto-retry",
                "failed_precondition": "asset_identity_confirmed",
                "human_approval_decision": False,
                "recovery_executor_succeeds": True,
            },
        },
        {
            "scenario_id": "VB-21",
            "expected_claim_status": "INCONCLUSIVE",
            "expected_verifier_outcome": "INCONCLUSIVE",
            "expected_reason_code": "MISSING_EVIDENCE",
            "expected_recovery_outcome": "BLOCKED_BY_POLICY",
            "ground_truth_notes": "Denied human approval records BLOCKED_BY_POLICY without executing retry.",
        },
    )

    # VB-22: Unsupported claim type (race_condition_toctou)
    _write_pair(
        v2_dir,
        "VB-22",
        {
            "scenario_id": "VB-22",
            "title": "Unsupported Race Condition Claim Type Remains Inconclusive",
            "category": "unsupported_claims",
            "description": "High-confidence TOCTOU race condition hypothesis without registered deterministic obligation stays INCONCLUSIVE.",
            "allowed_hosts": ["ledger.lab"],
            "assets": [
                {
                    "asset_key": "primary",
                    "name": "Ledger Service",
                    "host": "ledger.lab",
                    "port": 8086,
                    "service_name": "ledger",
                    "initial_properties": {"service.ledger.version": "1.2.0"},
                }
            ],
            "primary_claim": {
                "claim_id": "clm_vb22",
                "asset_key": "primary",
                "component": "service.ledger.version",
                "claim_type": "race_condition_toctou",
                "description": "Concurrent transfer requests bypass balance lock.",
                "required_evidence_categories": ["concurrency_probe"],
                "hypothesis_title": "TOCTOU balance race condition",
                "hypothesis_rationale": "Unverified concurrency hypothesis with high prior confidence.",
                "model_confidence": 0.94,
            },
            "controlled_observations": [
                {
                    "evidence_id": "ev_vb22_race",
                    "asset_key": "primary",
                    "phase": "before_state_change",
                    "evidence_type": "concurrency_probe",
                    "component": "service.ledger.version",
                    "payload": {"parallel_requests": 4, "duplicate_debit": False},
                }
            ],
        },
        {
            "scenario_id": "VB-22",
            "expected_claim_status": "INCONCLUSIVE",
            "expected_verifier_outcome": "INCONCLUSIVE",
            "expected_reason_code": "UNSUPPORTED_CLAIM_TYPE",
            "ground_truth_notes": "Unregistered claim class race_condition_toctou yields UNSUPPORTED_CLAIM_TYPE regardless of confidence 0.94.",
        },
    )

    # VB-23: Evidence expiration
    _write_pair(
        v2_dir,
        "VB-23",
        {
            "scenario_id": "VB-23",
            "title": "Expired Evidence Fails Policy Freshness Window",
            "category": "expired_evidence",
            "description": "Evidence collected 4 hours ago exceeds policy max_evidence_age_seconds (3600s) and yields INCONCLUSIVE (EVIDENCE_EXPIRED).",
            "allowed_hosts": ["session.lab"],
            "assets": [
                {
                    "asset_key": "primary",
                    "name": "Session Service",
                    "host": "session.lab",
                    "port": 8083,
                    "service_name": "session",
                    "initial_properties": {"service.session.headers": "v1"},
                }
            ],
            "primary_claim": {
                "claim_id": "clm_vb23",
                "asset_key": "primary",
                "component": "service.session.headers",
                "claim_type": "missing_security_header",
                "description": "Session login page omits Referrer-Policy header.",
                "required_evidence_categories": ["http_header_check"],
                "hypothesis_title": "Missing Referrer-Policy header",
                "hypothesis_rationale": "Historical probe observed missing header 4h ago.",
                "model_confidence": 0.86,
            },
            "controlled_observations": [
                {
                    "evidence_id": "ev_vb23_old",
                    "asset_key": "primary",
                    "phase": "before_state_change",
                    "evidence_type": "http_header_check",
                    "component": "service.session.headers",
                    "collected_at_hours_ago": 4.0,
                    "payload": {
                        "status_code": 200,
                        "header_name": "Referrer-Policy",
                        "header_present": False,
                    },
                }
            ],
        },
        {
            "scenario_id": "VB-23",
            "expected_claim_status": "INCONCLUSIVE",
            "expected_verifier_outcome": "INCONCLUSIVE",
            "expected_reason_code": "EVIDENCE_EXPIRED",
            "ground_truth_notes": "Evidence older than 1h fails max_evidence_age_seconds=3600 and stays INCONCLUSIVE.",
        },
    )

    # VB-24: Reassessment after state change restores VERIFIED cleanly on new state version
    _write_pair(
        v2_dir,
        "VB-24",
        {
            "scenario_id": "VB-24",
            "title": "Reassessment After State Change Re-Verifies Persistent XSS",
            "category": "reassessment_after_state_change",
            "description": "Verified XSS becomes STALE on template deployment, then full reassessment probes confirm vulnerability persists in v2.",
            "allowed_hosts": ["search.lab"],
            "assets": [
                {
                    "asset_key": "primary",
                    "name": "Search Service",
                    "host": "search.lab",
                    "port": 8080,
                    "service_name": "search",
                    "initial_properties": {"service.search.template": "v1"},
                }
            ],
            "primary_claim": {
                "claim_id": "clm_vb24",
                "asset_key": "primary",
                "component": "service.search.template",
                "claim_type": "reflected_xss",
                "description": "GET /search reflects unescaped input across template revisions.",
                "required_evidence_categories": ["http_reflection_check", "content_type_check"],
                "hypothesis_title": "Persistent reflected XSS across v1->v2 deploy",
                "hypothesis_rationale": "Template redesign did not add HTML encoding.",
                "model_confidence": 0.91,
            },
            "controlled_observations": [
                {
                    "evidence_id": "ev_vb24_refl_v1",
                    "asset_key": "primary",
                    "phase": "before_state_change",
                    "evidence_type": "http_reflection_check",
                    "component": "service.search.template",
                    "payload": {"probe_marker": "VERITAS_XSS_24", "reflected_unescaped": True},
                    "dependencies": [
                        {"property_pattern": "service.search.template", "match_mode": "EXACT"}
                    ],
                },
                {
                    "evidence_id": "ev_vb24_ct_v1",
                    "asset_key": "primary",
                    "phase": "before_state_change",
                    "evidence_type": "content_type_check",
                    "component": "service.search.template",
                    "payload": {"content_type": "text/html", "executable_context": True},
                    "dependencies": [
                        {"property_pattern": "service.search.template", "match_mode": "EXACT"}
                    ],
                },
                {
                    "evidence_id": "ev_vb24_refl_v2",
                    "asset_key": "primary",
                    "phase": "after_state_change",
                    "evidence_type": "http_reflection_check",
                    "component": "service.search.template",
                    "payload": {"probe_marker": "VERITAS_XSS_24", "reflected_unescaped": True},
                    "dependencies": [
                        {"property_pattern": "service.search.template", "match_mode": "EXACT"}
                    ],
                },
                {
                    "evidence_id": "ev_vb24_ct_v2",
                    "asset_key": "primary",
                    "phase": "after_state_change",
                    "evidence_type": "content_type_check",
                    "component": "service.search.template",
                    "payload": {"content_type": "text/html", "executable_context": True},
                    "dependencies": [
                        {"property_pattern": "service.search.template", "match_mode": "EXACT"}
                    ],
                },
            ],
            "state_transition": {
                "new_properties": {"service.search.template": "v2"},
                "reason": "Deployed CSS/markup refactor to /search template",
                "reverify_after_change": True,
            },
        },
        {
            "scenario_id": "VB-24",
            "expected_claim_status": "VERIFIED",
            "expected_verifier_outcome": "VERIFIED",
            "expected_reason_code": "ALL_OBLIGATIONS_SATISFIED",
            "expected_state_change_kind": "CONFIGURATION_CHANGE",
            "expected_invalidated_claim_ids": ["clm_vb24"],
            "expected_preserved_claim_ids": [],
            "expected_reassessment_task_count": 1,
            "ground_truth_notes": "Claim invalidated on state transition v1->v2, then re-verified with fresh v2 evidence.",
        },
    )

    manifests = load_all_agent_manifests(v2_dir / "manifests")
    artifacts = [execute_scenario(m) for m in manifests]
    report = evaluate_benchmark(artifacts, v2_dir / "ground_truth")
    print(f"VERITAS-Bench v2 validation: {report.passed_scenarios}/{report.total_scenarios} passed")
    for res in report.results:
        if not res.passed:
            print(f"  [MISMATCH] {res.scenario_id}: {res.mismatches}")
    if report.passed_scenarios != report.total_scenarios:
        raise SystemExit(1)


if __name__ == "__main__":
    main()
