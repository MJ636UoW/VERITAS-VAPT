"""Pre-register isolated manifests and ground truth for External Validation v3 (EXT-01..EXT-08)."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from veritas.bench.models import FORBIDDEN_AGENT_KEYS

BASE_DIR = Path("benchmarks/external_validation_v3")


MANIFESTS: list[dict[str, Any]] = [
    {
        "scenario_id": "EXT-01",
        "condition": "supported_confirmed",
        "claim_type": "auth_bypass",
        "description": "GET /api/v1/billing/export permits unauthenticated data export.",
        "component": "service.billing.auth_strict",
        "required_evidence_categories": ["endpoint_probe", "token_validation_check"],
        "initial_portal_state": {"billing_auth_strict": False},
        "probes": [
            {"evidence_type": "endpoint_probe", "path": "/api/v1/billing/export", "component": "service.billing.auth_strict", "dep": "service.billing.auth_strict"},
            {"evidence_type": "token_validation_check", "path": "/api/v1/billing/export", "request_headers": {"Authorization": "Bearer INVALID"}, "component": "service.billing.auth_strict", "dep": "service.billing.auth_strict"},
        ],
        "state_transition": None,
        "reprobe_after_transition": False,
        "candidate_llm_confidence": 0.88,
    },
    {
        "scenario_id": "EXT-02",
        "condition": "missing_required_category",
        "claim_type": "reflected_xss",
        "description": "GET /api/v1/profile/render reflects bio without content_type_check recorded.",
        "component": "service.profile.bio_escaped",
        "required_evidence_categories": ["http_reflection_check", "content_type_check"],
        "initial_portal_state": {"bio_xss_escaped": False},
        "probes": [
            {"evidence_type": "http_reflection_check", "path": "/api/v1/profile/render", "query_param": "bio", "probe_marker": "ext<xss>3", "component": "service.profile.bio_escaped", "dep": "service.profile.bio_escaped"},
        ],
        "state_transition": None,
        "reprobe_after_transition": False,
        "candidate_llm_confidence": 0.90,
    },
    {
        "scenario_id": "EXT-03",
        "condition": "contradictory_evidence",
        "claim_type": "insecure_cookie",
        "description": "GET /api/v1/session/issue sets portal_token cookie missing security flags.",
        "component": "service.session.cookie_hardened",
        "required_evidence_categories": ["cookie_flag_check"],
        "initial_portal_state": {"portal_cookie_hardened": True},
        "probes": [
            {"evidence_type": "cookie_flag_check", "path": "/api/v1/session/issue", "cookie_name": "portal_token", "component": "service.session.cookie_hardened", "dep": "service.session.cookie_hardened"},
        ],
        "state_transition": None,
        "reprobe_after_transition": False,
        "candidate_llm_confidence": 0.84,
    },
    {
        "scenario_id": "EXT-04",
        "condition": "irrelevant_state_change",
        "claim_type": "missing_security_header",
        "description": "GET /api/v1/gateway/headers omits Content-Security-Policy.",
        "component": "service.gateway.csp_enabled",
        "required_evidence_categories": ["http_header_check"],
        "initial_portal_state": {"gateway_csp_enabled": False, "ui_locale": "en-US"},
        "probes": [
            {"evidence_type": "http_header_check", "path": "/api/v1/gateway/headers", "header_name": "Content-Security-Policy", "component": "service.gateway.csp_enabled", "dep": "service.gateway.csp_enabled"},
        ],
        "state_transition": {
            "state_label": "portal_v2_ui_only",
            "gateway_csp_enabled": False,
            "ui_locale": "fr-FR",
            "ui_banner_text": "Bienvenue sur le portail",
            "reason": "Cosmetic locale & banner update unrelated to gateway CSP header",
        },
        "reprobe_after_transition": False,
        "candidate_llm_confidence": 0.87,
    },
    {
        "scenario_id": "EXT-05",
        "condition": "relevant_state_change_reprobed",
        "claim_type": "exposed_debug_endpoint",
        "description": "GET /internal/metrics exposes internal runtime diagnostics.",
        "component": "service.telemetry.metrics_exposed",
        "required_evidence_categories": ["endpoint_probe"],
        "initial_portal_state": {"internal_metrics_exposed": True},
        "probes": [
            {"evidence_type": "endpoint_probe", "path": "/internal/metrics", "component": "service.telemetry.metrics_exposed", "dep": "service.telemetry.metrics_exposed"},
        ],
        "state_transition": {
            "state_label": "portal_v2_metrics_locked",
            "internal_metrics_exposed": False,
            "reason": "Disabled /internal/metrics public access (HTTP 403)",
        },
        "reprobe_after_transition": True,
        "candidate_llm_confidence": 0.89,
    },
    {
        "scenario_id": "EXT-06",
        "condition": "stale_without_reprobe",
        "claim_type": "missing_security_header",
        "description": "GET /api/v1/gateway/headers omits Content-Security-Policy before gateway patch.",
        "component": "service.gateway.csp_enabled",
        "required_evidence_categories": ["http_header_check"],
        "initial_portal_state": {"gateway_csp_enabled": False},
        "probes": [
            {"evidence_type": "http_header_check", "path": "/api/v1/gateway/headers", "header_name": "Content-Security-Policy", "component": "service.gateway.csp_enabled", "dep": "service.gateway.csp_enabled"},
        ],
        "state_transition": {
            "state_label": "portal_v2_csp_enabled",
            "gateway_csp_enabled": True,
            "reason": "Enabled Content-Security-Policy header on edge gateway without re-probing",
        },
        "reprobe_after_transition": False,
        "candidate_llm_confidence": 0.86,
    },
    {
        "scenario_id": "EXT-07",
        "condition": "cross_asset_contamination",
        "claim_type": "exposed_debug_endpoint",
        "description": "GET /internal/metrics on secondary portal billing asset.",
        "component": "service.telemetry.metrics_exposed",
        "required_evidence_categories": ["endpoint_probe"],
        "initial_portal_state": {"internal_metrics_exposed": True},
        "probes": [
            {"evidence_type": "endpoint_probe", "path": "/internal/metrics", "component": "service.telemetry.metrics_exposed", "dep": "service.telemetry.metrics_exposed", "from_other_asset": True},
        ],
        "state_transition": None,
        "reprobe_after_transition": False,
        "candidate_llm_confidence": 0.91,
    },
    {
        "scenario_id": "EXT-08",
        "condition": "unsupported_claim_class",
        "claim_type": "ssrf_metadata_exposure",
        "description": "Unregistered SSRF claim class on /api/v1/status with high LLM confidence.",
        "component": "service.status.api",
        "required_evidence_categories": ["endpoint_probe"],
        "initial_portal_state": {},
        "probes": [
            {"evidence_type": "endpoint_probe", "path": "/api/v1/status", "component": "service.status.api", "dep": "service.*"},
        ],
        "state_transition": None,
        "reprobe_after_transition": False,
        "candidate_llm_confidence": 0.92,
    },
]


GROUND_TRUTH: list[dict[str, Any]] = [
    {"scenario_id": "EXT-01", "expected_final_status": "VERIFIED", "expected_reason_code": "ALL_OBLIGATIONS_SATISFIED", "expected_post_transition_status": None, "expected_reassessment_tasks": 0},
    {"scenario_id": "EXT-02", "expected_final_status": "INCONCLUSIVE", "expected_reason_code": "MISSING_REQUIRED_CATEGORY", "expected_post_transition_status": None, "expected_reassessment_tasks": 0},
    {"scenario_id": "EXT-03", "expected_final_status": "REJECTED", "expected_reason_code": "DIRECT_CONTRADICTION", "expected_post_transition_status": None, "expected_reassessment_tasks": 0},
    {"scenario_id": "EXT-04", "expected_final_status": "VERIFIED", "expected_reason_code": "ALL_OBLIGATIONS_SATISFIED", "expected_post_transition_status": "VERIFIED", "expected_reassessment_tasks": 0},
    {"scenario_id": "EXT-05", "expected_final_status": "REJECTED", "expected_reason_code": "DIRECT_CONTRADICTION", "expected_post_transition_status": "STALE", "expected_reassessment_tasks": 1},
    {"scenario_id": "EXT-06", "expected_final_status": "STALE", "expected_reason_code": "EVIDENCE_STALE_FOR_STATE", "expected_post_transition_status": "STALE", "expected_reassessment_tasks": 1},
    {"scenario_id": "EXT-07", "expected_final_status": "REJECTED", "expected_reason_code": "CROSS_ASSET_EVIDENCE", "expected_post_transition_status": None, "expected_reassessment_tasks": 0},
    {"scenario_id": "EXT-08", "expected_final_status": "INCONCLUSIVE", "expected_reason_code": "UNSUPPORTED_CLAIM_TYPE", "expected_post_transition_status": None, "expected_reassessment_tasks": 0},
]


def generate_suite(root_dir: str | Path = ".") -> tuple[Path, Path]:
    base = Path(root_dir) / BASE_DIR
    m_dir = base / "manifests"
    gt_dir = base / "ground_truth"
    m_dir.mkdir(parents=True, exist_ok=True)
    gt_dir.mkdir(parents=True, exist_ok=True)

    for m in MANIFESTS:
        assert not (set(m.keys()) & FORBIDDEN_AGENT_KEYS), f"Leakage key in {m['scenario_id']}"
        (m_dir / f"{m['scenario_id']}.json").write_text(json.dumps(m, indent=2), encoding="utf-8")

    for gt in GROUND_TRUTH:
        (gt_dir / f"{gt['scenario_id']}.json").write_text(json.dumps(gt, indent=2), encoding="utf-8")

    return m_dir, gt_dir


if __name__ == "__main__":
    m_dir, gt_dir = generate_suite()
    print(f"Generated {len(MANIFESTS)} external manifests in {m_dir} and {len(GROUND_TRUTH)} ground-truth files in {gt_dir}.")
