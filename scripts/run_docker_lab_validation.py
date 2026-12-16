"""Docker Compose containerized synthetic lab validation for VERITAS-VAPT v0.3.0.

Preserves v0.2.0 live_lab outputs in experiments/v2/live_lab/ untouched and stores
Docker-isolated validation artifacts separately under experiments/v3/docker_lab/.
"""

from __future__ import annotations

import json
import os
import subprocess
import time
import urllib.request
from pathlib import Path
from typing import Any

from veritas.lab import BoundedHttpProbeRunner, HttpProbeSpec
from veritas.llm import OllamaClient, VeritasOllamaAssistant
from veritas.state import PropertyDependency, StateReconciliationEngine
from veritas_vapt.errors import ScopePolicyError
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


COMPOSE_FILE = Path("labs/synthetic_vuln_app/docker-compose.yml")
HOST_PORT = 18089
BASE_URL = f"http://127.0.0.1:{HOST_PORT}"


def _run_docker_cmd(args: list[str], *, env_extra: dict[str, str] | None = None) -> dict[str, Any]:
    env = os.environ.copy()
    if env_extra:
        env.update(env_extra)
    proc = subprocess.run(
        ["docker", *args],
        capture_output=True,
        text=True,
        timeout=240,
        env=env,
        check=False,
    )
    return {
        "cmd": f"docker {' '.join(args)}",
        "returncode": proc.returncode,
        "stdout": proc.stdout.strip(),
        "stderr": proc.stderr.strip(),
    }


def _wait_for_container_health(expected_state_label: str, timeout_s: float = 30.0) -> dict[str, Any]:
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    deadline = time.monotonic() + timeout_s
    last_err = ""
    while time.monotonic() < deadline:
        try:
            with opener.open(f"{BASE_URL}/health", timeout=2.0) as resp:
                data = json.loads(resp.read().decode("utf-8"))
                if data.get("state_label") == expected_state_label:
                    return data
                last_err = f"Observed state_label={data.get('state_label')}, waiting for {expected_state_label}"
        except Exception as exc:
            last_err = str(exc)
        time.sleep(0.5)
    raise RuntimeError(f"Container health timeout ({expected_state_label}): {last_err}")


def main() -> None:
    out_dir = Path("experiments/v3/docker_lab")
    out_dir.mkdir(parents=True, exist_ok=True)
    db_path = out_dir / "docker_lab_v3.db"
    if db_path.exists():
        db_path.unlink()

    docker_logs: list[dict[str, Any]] = []
    docker_logs.append(_run_docker_cmd(["version", "--format", "{{json .}}"]))

    up_v1 = _run_docker_cmd(
        ["compose", "-f", str(COMPOSE_FILE), "up", "-d", "--build"],
        env_extra={"LAB_STATE_PROFILE": "v1_vulnerable"},
    )
    docker_logs.append(up_v1)
    if up_v1["returncode"] != 0:
        report = {
            "experiment_id": "exp_docker_lab_v3",
            "status": "BLOCKED",
            "docker_logs": docker_logs,
        }
        (out_dir / "docker_lab_report.json").write_text(json.dumps(report, indent=2), encoding="utf-8")
        raise RuntimeError(f"docker compose up failed: {up_v1['stderr']}")

    store = VeritasStore(db_path)
    try:
        health_v1 = _wait_for_container_health("v1_vulnerable")
        ps_v1 = _run_docker_cmd(["compose", "-f", str(COMPOSE_FILE), "ps", "--format", "json"])
        inspect_v1 = _run_docker_cmd(
            [
                "inspect",
                "veritas-synthetic-lab",
                "--format",
                "{{.Id}} | {{.State.Status}} | {{json .NetworkSettings.Ports}} | {{.HostConfig.ReadonlyRootfs}} | {{json .HostConfig.CapDrop}}",
            ]
        )
        docker_logs.extend([ps_v1, inspect_v1])

        state_engine = StateReconciliationEngine(store)
        probe_runner = BoundedHttpProbeRunner(store, state_engine)

        policy = store.register_policy_version(
            PolicyVersionRecord(
                policy_version="policy-v0.5.0",
                description="Containerized isolated local HTTP lab verification policy",
                rules={
                    "allow_public_targets": False,
                    "allow_llm_shell_execution": False,
                    "treat_missing_evidence_as_absent": False,
                    "require_evidence": True,
                    "max_evidence_age_seconds": 3600,
                },
            )
        )
        ollama_client = OllamaClient("http://127.0.0.1:11434", timeout_seconds=120)
        use_live_llm = ollama_client.is_available()
        model_cfg = store.register_model_configuration(
            ModelConfiguration(
                provider="ollama",
                model_id="qwen2.5:3b",
                model_version="live-357c53fb659c" if use_live_llm else "unavailable",
                prompt_version="prompt-v0.5.0",
                base_url="http://127.0.0.1:11434",
                parameters={"temperature": 0.0, "seed": 101},
            )
        )
        exp = store.create_experiment(
            Experiment(
                experiment_id="exp_docker_lab_v3",
                name="Isolated Docker Container Synthetic HTTP Lab Validation",
                policy_version=policy.policy_version,
                model_config_id=model_cfg.model_config_id,
            )
        )
        scope = store.register_target(
            TargetScope(
                target_id="tgt_docker_http_lab",
                name="Veritas Containerized Synthetic Web Lab",
                lab_type="isolated_authorized_lab",
                authorized_by="veritas-research-validation-v3",
                allowed_hosts=("127.0.0.1",),
            )
        )
        props_v1 = dict(health_v1["properties"])
        asset, state_v1 = store.register_asset(
            Asset(
                target_id=scope.target_id,
                name="Dockerized Synthetic Lab Container",
                host="127.0.0.1",
                port=HOST_PORT,
                service_name="veritas-synthetic-lab",
            ),
            initial_components=props_v1,
        )
        base_prov = ProvenanceRecord(
            model_id="qwen2.5:3b",
            model_version="docker-lab-v3",
            prompt_version="prompt-v0.5.0",
            tool_name=probe_runner.TOOL_NAME,
            tool_version=probe_runner.TOOL_VERSION,
            policy_version=policy.policy_version,
        )

        # Scope security negative tests
        scope_blocks: dict[str, bool] = {"public_host_blocked": False, "disallowed_path_blocked": False}
        try:
            probe_runner.run_probe(
                experiment=exp,
                target_scope=scope,
                asset=asset,
                active_state=state_v1,
                base_url="http://example.com",
                spec=HttpProbeSpec(evidence_type="endpoint_probe", path="/debug"),
                policy_version=policy.policy_version,
            )
        except ScopePolicyError:
            scope_blocks["public_host_blocked"] = True
        try:
            probe_runner.run_probe(
                experiment=exp,
                target_scope=scope,
                asset=asset,
                active_state=state_v1,
                base_url=BASE_URL,
                spec=HttpProbeSpec(evidence_type="endpoint_probe", path="/etc/passwd"),
                policy_version=policy.policy_version,
            )
        except ScopePolicyError:
            scope_blocks["disallowed_path_blocked"] = True

        # Register 4 claims in Phase 1 (adds session cookie HttpOnly test alongside XSS, XFO, debug)
        specs = [
            ("clm_dkr_xss", "reflected_xss", "GET /search reflects unescaped query q.", ("http_reflection_check", "content_type_check"), "service.web.xss_escaped"),
            ("clm_dkr_xfo", "missing_security_header", "GET /login omits X-Frame-Options.", ("http_header_check",), "service.auth.x_frame_options"),
            ("clm_dkr_cookie", "insecure_session_cookie", "GET /login sets sid cookie without HttpOnly.", ("cookie_flag_check",), "service.session.cookie_http_only"),
            ("clm_dkr_debug", "exposed_debug_endpoint", "GET /debug returns sensitive diagnostics.", ("endpoint_probe",), "service.admin.debug_enabled"),
        ]
        claims = {}
        for cid, ctype, desc, cats, comp in specs:
            hyp = store.record_hypothesis(
                VulnerabilityHypothesis(
                    hypothesis_id=f"hyp_{cid}",
                    experiment_id=exp.experiment_id,
                    asset_id=asset.asset_id,
                    asset_state_version_id=state_v1.state_version_id,
                    title=f"Candidate {ctype}",
                    rationale=desc,
                    model_confidence=0.82,
                    provenance=base_prov,
                )
            )
            claims[cid] = store.promote_hypothesis_to_claim(
                claim_id=cid,
                hypothesis_id=hyp.hypothesis_id,
                claim_type=ctype,
                description=desc,
                required_evidence_categories=cats,
                component=comp,
                policy_version=policy.policy_version,
                provenance=base_prov,
            )

        probe_specs_v1 = [
            HttpProbeSpec(
                evidence_type="http_reflection_check",
                path="/search",
                query_param="q",
                probe_marker="veritas<dkr>30",
                component="service.web.xss_escaped",
                dependencies=(PropertyDependency(property_pattern="service.web.xss_escaped"),),
            ),
            HttpProbeSpec(
                evidence_type="content_type_check",
                path="/search",
                query_param="q",
                probe_marker="veritas<dkr>30",
                component="service.web.xss_escaped",
                dependencies=(PropertyDependency(property_pattern="service.web.xss_escaped"),),
            ),
            HttpProbeSpec(
                evidence_type="http_header_check",
                path="/login",
                header_name="X-Frame-Options",
                component="service.auth.x_frame_options",
                dependencies=(PropertyDependency(property_pattern="service.auth.x_frame_options"),),
            ),
            HttpProbeSpec(
                evidence_type="cookie_flag_check",
                path="/login",
                cookie_name="sid",
                component="service.session.cookie_http_only",
                dependencies=(PropertyDependency(property_pattern="service.session.cookie_http_only"),),
            ),
            HttpProbeSpec(
                evidence_type="endpoint_probe",
                path="/debug",
                component="service.admin.debug_enabled",
                dependencies=(PropertyDependency(property_pattern="service.admin.debug_enabled"),),
            ),
        ]

        v1_obs: list[dict[str, Any]] = []
        v1_ev: list[dict[str, Any]] = []
        for pspec in probe_specs_v1:
            obs, ev = probe_runner.run_probe(
                experiment=exp,
                target_scope=scope,
                asset=asset,
                active_state=state_v1,
                base_url=BASE_URL,
                spec=pspec,
                policy_version=policy.policy_version,
            )
            v1_obs.append(obs.model_dump(mode="json"))
            v1_ev.append(ev.model_dump(mode="json"))

        v1_outcomes = {}
        for cid in claims:
            res, _ = state_engine.reverify_after_reassessment(cid)
            v1_outcomes[cid] = {
                "claim_status": store.get_claim(cid).verification_status.value,
                "reason_code": res.reason_code.value,
            }

        llm_result: dict[str, Any] = {"executed": False}
        if use_live_llm:
            assistant = VeritasOllamaAssistant(
                store=store,
                client=ollama_client,
                model_name="qwen2.5:3b",
                prompt_version="prompt-v0.5.0",
                model_config=model_cfg,
                options={"temperature": 0.0, "seed": 101},
            )
            obs_objs = store.list_observations(asset.asset_id)
            sum_res = assistant.summarise_observations(
                exp.experiment_id, asset.asset_id, policy.policy_version, obs_objs
            )
            hyp_res = assistant.generate_hypotheses(
                exp.experiment_id,
                asset.asset_id,
                policy.policy_version,
                obs_objs,
                target_summary=f"Dockerized synthetic HTTP lab on 127.0.0.1:{HOST_PORT}",
            )
            llm_result = {
                "executed": True,
                "summarise_status": sum_res.status.value,
                "summarise_latency_ms": sum_res.telemetry.wall_latency_ms,
                "hypotheses_status": hyp_res.status.value,
                "hypotheses_latency_ms": hyp_res.telemetry.wall_latency_ms,
                "generated_hypotheses": [
                    {"title": h.title, "confidence": h.model_confidence}
                    for h in hyp_res.persisted_hypotheses
                ],
            }

        # Phase 2: Recreate container with partial patch (v2_partial_patch)
        up_v2 = _run_docker_cmd(
            ["compose", "-f", str(COMPOSE_FILE), "up", "-d", "--force-recreate"],
            env_extra={"LAB_STATE_PROFILE": "v2_partial_patch"},
        )
        docker_logs.append(up_v2)
        if up_v2["returncode"] != 0:
            raise RuntimeError(f"docker compose v2 up failed: {up_v2['stderr']}")
        health_v2 = _wait_for_container_health("v2_partial_patch")
        props_v2 = dict(health_v2["properties"])
        state_v2, chg_event, tasks = state_engine.reconcile_state_change(
            asset_id=asset.asset_id,
            new_properties=props_v2,
            reason="Container redeployed with LAB_STATE_PROFILE=v2_partial_patch (XSS escaped, /debug disabled, ui.theme=dark; XFO & HttpOnly unchanged)",
        )
        post_invalidation_statuses = {
            cid: store.get_claim(cid).verification_status.value for cid in claims
        }

        # Re-probe ONLY the 2 invalidated endpoints (/search and /debug)
        v2_obs: list[dict[str, Any]] = []
        v2_ev: list[dict[str, Any]] = []
        for pspec in (probe_specs_v1[0], probe_specs_v1[1], probe_specs_v1[4]):
            obs, ev = probe_runner.run_probe(
                experiment=exp,
                target_scope=scope,
                asset=asset,
                active_state=state_v2,
                base_url=BASE_URL,
                spec=pspec,
                policy_version=policy.policy_version,
            )
            v2_obs.append(obs.model_dump(mode="json"))
            v2_ev.append(ev.model_dump(mode="json"))

        v2_outcomes = {}
        for cid in claims:
            res, _ = state_engine.reverify_after_reassessment(cid)
            v2_outcomes[cid] = {
                "claim_status": store.get_claim(cid).verification_status.value,
                "reason_code": res.reason_code.value,
            }

        container_logs = _run_docker_cmd(["compose", "-f", str(COMPOSE_FILE), "logs"])
        docker_logs.append(container_logs)

        report = {
            "experiment_id": "exp_docker_lab_v3",
            "status": "COMPLETED",
            "base_url": BASE_URL,
            "scope_authorized_by": scope.authorized_by,
            "scope_blocks": scope_blocks,
            "tool_name": probe_runner.TOOL_NAME,
            "tool_version": probe_runner.TOOL_VERSION,
            "container_health_v1": health_v1,
            "state_v1": state_v1.model_dump(mode="json"),
            "v1_probe_count": len(v1_obs),
            "v1_outcomes": v1_outcomes,
            "llm_analysis": llm_result,
            "container_health_v2": health_v2,
            "state_change_event": chg_event.model_dump(mode="json"),
            "reassessment_task_count": len(tasks),
            "post_invalidation_statuses": post_invalidation_statuses,
            "state_v2": state_v2.model_dump(mode="json"),
            "v2_probe_count": len(v2_obs),
            "v2_outcomes": v2_outcomes,
            "evidence_records_all": v1_ev + v2_ev,
            "docker_logs": docker_logs,
        }
        (out_dir / "docker_lab_report.json").write_text(json.dumps(report, indent=2), encoding="utf-8")
        print("Docker Lab Validation Summary:")
        print("  scope_blocks:", scope_blocks)
        print("  v1_outcomes:", v1_outcomes)
        print("  post_invalidation:", post_invalidation_statuses)
        print("  v2_outcomes:", v2_outcomes)
        print("  llm_analysis:", llm_result)
    finally:
        store.close()
        down_res = _run_docker_cmd(["compose", "-f", str(COMPOSE_FILE), "down"])
        if (out_dir / "docker_lab_report.json").exists():
            data = json.loads((out_dir / "docker_lab_report.json").read_text(encoding="utf-8"))
            data["docker_logs"].append(down_res)
            (out_dir / "docker_lab_report.json").write_text(json.dumps(data, indent=2), encoding="utf-8")


if __name__ == "__main__":
    main()
