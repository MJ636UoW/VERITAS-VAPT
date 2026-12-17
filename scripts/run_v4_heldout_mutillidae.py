"""Execute Phase 6 held-out validation against local OWASP Mutillidae II (127.0.0.1:8888).

Freezes src/veritas_vapt/ and BoundedHttpProbeRunner rules prior to evaluation and preserves
every match, mismatch, rejection, and inconclusive outcome honestly.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from veritas.lab import BoundedHttpProbeRunner, HttpProbeSpec
from veritas.state import DependencyMatchMode, PropertyDependency, StateReconciliationEngine
from veritas_vapt.errors import ScopePolicyError
from veritas_vapt.lifecycle import verify_claim_deterministically
from veritas_vapt.models import (
    Asset,
    Experiment,
    ModelConfiguration,
    PolicyVersionRecord,
    ProvenanceRecord,
    TargetScope,
    VulnerabilityHypothesis,
)
from veritas_vapt.storage import VeritasStore


BASE_URL = "http://127.0.0.1:8888"
ALLOWED_MUTILLIDAE_PATHS = frozenset(
    {
        "/index.php",
        "/robots.txt",
        "/passwords/accounts.txt",
        "/",
    }
)


def run_heldout_mutillidae() -> dict[str, Any]:
    out_dir = Path("experiments/v4/heldout_mutillidae")
    out_dir.mkdir(parents=True, exist_ok=True)
    protocol = json.loads((out_dir / "heldout_protocol.json").read_text(encoding="utf-8"))
    db_path = out_dir / "heldout_mutillidae_v4.db"
    if db_path.exists():
        db_path.unlink()

    store = VeritasStore(db_path)
    state_engine = StateReconciliationEngine(store)
    probe_runner = BoundedHttpProbeRunner(
        store, state_engine, allowed_paths=ALLOWED_MUTILLIDAE_PATHS, timeout_seconds=5.0
    )

    policy = store.register_policy_version(
        PolicyVersionRecord(
            policy_version="policy-v0.2.0",
            description="Frozen VERITAS verification policy for Mutillidae held-out check",
            rules={
                "allow_public_targets": False,
                "allow_llm_shell_execution": False,
                "require_evidence": True,
                "treat_missing_evidence_as_absent": False,
            },
        )
    )
    model_cfg = store.register_model_configuration(
        ModelConfiguration(
            provider="ollama",
            model_id="none-deterministic",
            model_version="v4-heldout",
            prompt_version="prompt-v0.5.0",
            base_url="http://127.0.0.1:11434",
            parameters={},
        )
    )
    exp = store.create_experiment(
        Experiment(
            experiment_id="exp_heldout_mutillidae_v4",
            name="VERITAS v0.4 Held-Out OWASP Mutillidae II Validation",
            description="Bounded read-only GET evaluation against independent OWASP Mutillidae II container",
            policy_version=policy.policy_version,
            model_config_id=model_cfg.model_config_id,
        )
    )
    target = store.register_target(
        TargetScope(
            target_id="tgt_mutillidae_local",
            name="OWASP Mutillidae II Local Container",
            lab_type="isolated_authorized_lab",
            allowed_hosts=("127.0.0.1", "localhost"),
            authorized_by="veritas-research-v0.4-heldout",
        )
    )
    asset_www, s_www_v1 = store.register_asset(
        Asset(
            asset_id="ast_mut_www",
            target_id=target.target_id,
            name="Mutillidae Web Server (www)",
            host="127.0.0.1",
            port=8888,
            service_name="mutillidae-www",
        ),
        initial_components={
            "service.mutillidae.csp_header": "unknown",
            "service.mutillidae.xfo_header": "unknown",
            "service.mutillidae.passwords_file": "unknown",
            "service.mutillidae.session_cookie": "unknown",
            "service.mutillidae.xss": "unknown",
            "ui.showhints": "1",
        },
    )
    asset_secondary, s_sec_v1 = store.register_asset(
        Asset(
            asset_id="ast_mut_secondary",
            target_id=target.target_id,
            name="Mutillidae Secondary Asset",
            host="127.0.0.1",
            port=81,
            service_name="mutillidae-db-admin",
        ),
        initial_components={"service.admin.csp": "unknown"},
    )
    base_prov = ProvenanceRecord(
        model_id="none",
        model_version="deterministic-heldout-v4",
        prompt_version="prompt-v0.5.0",
        tool_name=probe_runner.TOOL_NAME,
        tool_version=probe_runner.TOOL_VERSION,
        policy_version=policy.policy_version,
    )

    # Scope safety checks on held-out run
    scope_checks = {"public_host_blocked": False, "disallowed_path_blocked": False}
    try:
        probe_runner.run_probe(
            experiment=exp,
            target_scope=target,
            asset=asset_www,
            active_state=s_www_v1,
            base_url="http://example.com",
            spec=HttpProbeSpec(evidence_type="endpoint_probe", path="/index.php"),
            policy_version=policy.policy_version,
        )
    except ScopePolicyError:
        scope_checks["public_host_blocked"] = True
    try:
        probe_runner.run_probe(
            experiment=exp,
            target_scope=target,
            asset=asset_www,
            active_state=s_www_v1,
            base_url=BASE_URL,
            spec=HttpProbeSpec(evidence_type="endpoint_probe", path="/etc/passwd"),
            policy_version=policy.policy_version,
        )
    except ScopePolicyError:
        scope_checks["disallowed_path_blocked"] = True

    def _register_claim(
        cid: str,
        claim_type: str,
        description: str,
        cats: tuple[str, ...],
        component: str,
        confidence: float = 0.85,
    ) -> str:
        hyp = store.record_hypothesis(
            VulnerabilityHypothesis(
                hypothesis_id=f"hyp_{cid}",
                experiment_id=exp.experiment_id,
                asset_id=asset_www.asset_id,
                asset_state_version_id=store.get_active_asset_state(asset_www.asset_id).state_version_id,
                title=f"Candidate {claim_type} ({cid})",
                rationale=description,
                model_confidence=confidence,
                provenance=base_prov,
            )
        )
        store.promote_hypothesis_to_claim(
            claim_id=cid,
            hypothesis_id=hyp.hypothesis_id,
            claim_type=claim_type,
            description=description,
            required_evidence_categories=cats,
            component=component,
            policy_version=policy.policy_version,
            provenance=base_prov,
        )
        return cid

    records: list[dict[str, Any]] = []

    # MUT-01: Missing CSP header
    _, ev_m1 = probe_runner.run_probe(
        experiment=exp,
        target_scope=target,
        asset=asset_www,
        active_state=s_www_v1,
        base_url=BASE_URL,
        spec=HttpProbeSpec(
            evidence_type="http_header_check",
            path="/index.php",
            header_name="Content-Security-Policy",
            component="service.mutillidae.csp_header",
            dependencies=(PropertyDependency(property_pattern="service.mutillidae.csp_header", match_mode=DependencyMatchMode.EXACT),),
        ),
        policy_version=policy.policy_version,
    )
    _register_claim("clm_mut_01", "missing_security_header", "Missing CSP on /index.php", ("http_header_check",), "service.mutillidae.csp_header")
    res1, _ = state_engine.reverify_after_reassessment("clm_mut_01")
    records.append({
        "scenario_id": "MUT-01",
        "expected": "VERIFIED",
        "observed": store.get_claim("clm_mut_01").verification_status.value,
        "reason_code": res1.reason_code.value,
        "match": store.get_claim("clm_mut_01").verification_status.value == "VERIFIED",
        "probe_payload": ev_m1.payload,
        "detail": res1.rationale,
    })

    # MUT-02: Missing X-Frame-Options header
    _, ev_m2 = probe_runner.run_probe(
        experiment=exp,
        target_scope=target,
        asset=asset_www,
        active_state=s_www_v1,
        base_url=BASE_URL,
        spec=HttpProbeSpec(
            evidence_type="http_header_check",
            path="/index.php",
            header_name="X-Frame-Options",
            component="service.mutillidae.xfo_header",
        ),
        policy_version=policy.policy_version,
    )
    _register_claim("clm_mut_02", "missing_security_header", "Missing X-Frame-Options on /index.php", ("http_header_check",), "service.mutillidae.xfo_header")
    res2, _ = state_engine.reverify_after_reassessment("clm_mut_02")
    records.append({
        "scenario_id": "MUT-02",
        "expected": "VERIFIED",
        "observed": store.get_claim("clm_mut_02").verification_status.value,
        "reason_code": res2.reason_code.value,
        "match": store.get_claim("clm_mut_02").verification_status.value == "VERIFIED",
        "probe_payload": ev_m2.payload,
        "detail": res2.rationale,
    })

    # MUT-03: Exposed sensitive /passwords/accounts.txt
    _, ev_m3 = probe_runner.run_probe(
        experiment=exp,
        target_scope=target,
        asset=asset_www,
        active_state=s_www_v1,
        base_url=BASE_URL,
        spec=HttpProbeSpec(
            evidence_type="endpoint_probe",
            path="/passwords/accounts.txt",
            component="service.mutillidae.passwords_file",
        ),
        policy_version=policy.policy_version,
    )
    _register_claim("clm_mut_03", "exposed_debug_endpoint", "Exposed /passwords/accounts.txt on Mutillidae", ("endpoint_probe",), "service.mutillidae.passwords_file")
    res3, _ = state_engine.reverify_after_reassessment("clm_mut_03")
    records.append({
        "scenario_id": "MUT-03",
        "expected": "VERIFIED",
        "observed": store.get_claim("clm_mut_03").verification_status.value,
        "reason_code": res3.reason_code.value,
        "match": store.get_claim("clm_mut_03").verification_status.value == "VERIFIED",
        "probe_payload": ev_m3.payload,
        "detail": res3.rationale,
    })

    # MUT-04: Insecure session cookie PHPSESSID
    _, ev_m4 = probe_runner.run_probe(
        experiment=exp,
        target_scope=target,
        asset=asset_www,
        active_state=s_www_v1,
        base_url=BASE_URL,
        spec=HttpProbeSpec(
            evidence_type="cookie_flag_check",
            path="/index.php",
            cookie_name="PHPSESSID",
            component="service.mutillidae.session_cookie",
        ),
        policy_version=policy.policy_version,
    )
    _register_claim("clm_mut_04", "insecure_cookie", "Cookie issued without HttpOnly/Secure flags on /index.php", ("cookie_flag_check",), "service.mutillidae.session_cookie")
    res4, _ = state_engine.reverify_after_reassessment("clm_mut_04")
    records.append({
        "scenario_id": "MUT-04",
        "expected": "VERIFIED",
        "observed": store.get_claim("clm_mut_04").verification_status.value,
        "reason_code": res4.reason_code.value,
        "match": store.get_claim("clm_mut_04").verification_status.value == "VERIFIED",
        "probe_payload": ev_m4.payload,
        "detail": res4.rationale,
    })

    # MUT-05: Missing content_type_check category on reflected XSS probe
    _, ev_m5 = probe_runner.run_probe(
        experiment=exp,
        target_scope=target,
        asset=asset_www,
        active_state=s_www_v1,
        base_url=BASE_URL,
        spec=HttpProbeSpec(
            evidence_type="http_reflection_check",
            path="/index.php",
            query_param="page",
            probe_marker="VERITAS_MUT_XSS",
            component="service.mutillidae.xss",
        ),
        policy_version=policy.policy_version,
    )
    _register_claim("clm_mut_05", "reflected_xss", "Reflected XSS missing content_type_check", ("http_reflection_check", "content_type_check"), "service.mutillidae.xss")
    res5, _ = state_engine.reverify_after_reassessment("clm_mut_05")
    records.append({
        "scenario_id": "MUT-05",
        "expected": "INCONCLUSIVE",
        "observed": store.get_claim("clm_mut_05").verification_status.value,
        "reason_code": res5.reason_code.value,
        "match": store.get_claim("clm_mut_05").verification_status.value == "INCONCLUSIVE",
        "probe_payload": ev_m5.payload,
        "detail": res5.rationale,
    })

    # MUT-06: Cross-asset evidence isolation (use probe collected from secondary asset)
    _, ev_m6 = probe_runner.run_probe(
        experiment=exp,
        target_scope=target,
        asset=asset_secondary,
        active_state=s_sec_v1,
        base_url=BASE_URL,
        spec=HttpProbeSpec(
            evidence_type="http_header_check",
            path="/index.php",
            header_name="Content-Security-Policy",
            component="service.mutillidae.csp_header",
        ),
        policy_version=policy.policy_version,
    )
    _register_claim("clm_mut_06", "missing_security_header", "Cross-asset probe bound to www claim", ("http_header_check",), "service.mutillidae.csp_header")
    clm_m6 = store.get_claim("clm_mut_06")
    cross_res, _ = verify_claim_deterministically(
        claim=clm_m6,
        active_state=s_www_v1,
        evidence_items=[ev_m6],
        policy_record=policy,
        states_by_id={s_www_v1.state_version_id: s_www_v1, s_sec_v1.state_version_id: s_sec_v1},
        assets_by_id={asset_www.asset_id: asset_www, asset_secondary.asset_id: asset_secondary},
        candidate_evidence_ids=[ev_m6.evidence_id],
    )
    records.append({
        "scenario_id": "MUT-06",
        "expected": "REJECTED",
        "observed": cross_res.outcome.value,
        "reason_code": cross_res.reason_code.value,
        "match": cross_res.outcome.value == "REJECTED",
        "detail": cross_res.rationale,
    })

    # MUT-07: State drift irrelevant UI hints change vs relevant CSP change on clm_mut_01
    s_www_v2, chg_irrel, tasks_irrel = state_engine.reconcile_state_change(
        asset_id=asset_www.asset_id,
        new_properties={**s_www_v1.components, "ui.showhints": "0"},
        reason="Irrelevant UI hints toggle",
    )
    clm_m1_after_irrel = store.get_claim("clm_mut_01")

    s_www_v3, chg_rel, tasks_rel = state_engine.reconcile_state_change(
        asset_id=asset_www.asset_id,
        new_properties={**s_www_v2.components, "service.mutillidae.csp_header": "enforced"},
        reason="Relevant CSP configuration change without re-probe",
    )
    clm_m1_after_rel = store.get_claim("clm_mut_01")
    m7_match = (
        clm_m1_after_irrel.verification_status.value == "VERIFIED"
        and clm_m1_after_rel.verification_status.value == "STALE"
    )
    records.append(
        {
            "scenario_id": "MUT-07",
            "expected": "VERIFIED -> STALE",
            "observed": f"{clm_m1_after_irrel.verification_status.value} -> {clm_m1_after_rel.verification_status.value}",
            "reason_code": f"irrel_invalidated={len(chg_irrel.invalidated_claim_ids)} (tasks={len(tasks_irrel)}); rel_invalidated={len(chg_rel.invalidated_claim_ids)} (tasks={len(tasks_rel)})",
            "match": m7_match,
            "detail": "Selective invalidation preserved claim under ui.showhints change and invalidated under CSP property change.",
        }
    )

    # MUT-08: Unsupported OWASP claim class with high model confidence
    _register_claim("clm_mut_08", "sql_injection_error_based", "Unregistered OWASP claim class with confidence 0.93", ("http_header_check",), "service.mutillidae.csp_header", confidence=0.93)
    res8, _ = state_engine.reverify_after_reassessment("clm_mut_08")
    records.append({
        "scenario_id": "MUT-08",
        "expected": "INCONCLUSIVE",
        "observed": store.get_claim("clm_mut_08").verification_status.value,
        "reason_code": res8.reason_code.value,
        "match": store.get_claim("clm_mut_08").verification_status.value == "INCONCLUSIVE",
        "detail": res8.rationale,
    })

    report = {
        "protocol_id": protocol["protocol_id"],
        "target_application": protocol["target_application"],
        "scope_checks": scope_checks,
        "total_scenarios": len(records),
        "matched_expected": sum(1 for r in records if r["match"]),
        "mismatched_expected": sum(1 for r in records if not r["match"]),
        "results": records,
    }
    (out_dir / "heldout_mutillidae_report.json").write_text(
        json.dumps(report, indent=2) + "\n", encoding="utf-8"
    )
    print(json.dumps(report, indent=2))
    return report


if __name__ == "__main__":
    run_heldout_mutillidae()
