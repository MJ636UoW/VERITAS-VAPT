"""Tests for local Ollama integration, safety guards, failure handling, and telemetry."""

from __future__ import annotations

import json
import socket
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

import pytest

from veritas.llm import (
    LlmOutcomeStatus,
    OllamaClient,
    VeritasOllamaAssistant,
    query_nvidia_gpu,
)
from veritas_vapt.config import load_config
from veritas_vapt.errors import ScopePolicyError
from veritas_vapt.models import (
    Asset,
    AssetStateVersion,
    Claim,
    EvidenceItem,
    ExecutionRecord,
    ExecutionStatus,
    Experiment,
    HypothesisStatus,
    ModelConfiguration,
    Observation,
    PolicyVersionRecord,
    ProvenanceRecord,
    TargetScope,
    VulnerabilityHypothesis,
)
from veritas_vapt.storage import VeritasStore


class _StubOllamaServer:
    """Thread-safe local loopback HTTP stub mimicking Ollama /api/tags, /api/show, /api/chat."""

    def __init__(self) -> None:
        self.chat_response_content: str = "{}"
        self.chat_delay_seconds: float = 0.0
        self.raw_http_body: bytes | None = None
        self.http_status: int = 200
        self.last_chat_request: dict[str, Any] | None = None

        parent = self

        class _Handler(BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
                return

            def do_GET(self) -> None:  # noqa: N802
                if self.path == "/api/tags":
                    body = json.dumps({"models": [{"name": "qwen2.5:3b"}]}).encode("utf-8")
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.end_headers()
                    self.wfile.write(body)
                    return
                self.send_response(404)
                self.end_headers()

            def do_POST(self) -> None:  # noqa: N802
                length = int(self.headers.get("Content-Length", "0"))
                req_data = json.loads(self.rfile.read(length).decode("utf-8"))

                if self.path == "/api/show":
                    body = json.dumps(
                        {
                            "digest": "sha256:qwen25_3b_q4km_test_digest",
                            "details": {
                                "parameter_size": "3.09B",
                                "quantization_level": "Q4_K_M",
                            },
                        }
                    ).encode("utf-8")
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.end_headers()
                    self.wfile.write(body)
                    return

                if self.path == "/api/chat":
                    parent.last_chat_request = req_data
                    if parent.chat_delay_seconds > 0:
                        time.sleep(parent.chat_delay_seconds)
                    if parent.raw_http_body is not None:
                        self.send_response(parent.http_status)
                        self.end_headers()
                        self.wfile.write(parent.raw_http_body)
                        return
                    body = json.dumps(
                        {
                            "model": req_data.get("model", "qwen2.5:3b"),
                            "message": {
                                "role": "assistant",
                                "content": parent.chat_response_content,
                            },
                            "total_duration": 125_000_000,
                            "eval_duration": 95_000_000,
                            "prompt_eval_count": 48,
                            "eval_count": 32,
                        }
                    ).encode("utf-8")
                    self.send_response(parent.http_status)
                    self.send_header("Content-Type", "application/json")
                    self.end_headers()
                    self.wfile.write(body)
                    return

                self.send_response(404)
                self.end_headers()

        self._server = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)

    @property
    def base_url(self) -> str:
        host, port = self._server.server_address
        return f"http://{host}:{port}"

    def __enter__(self) -> _StubOllamaServer:
        self._thread.start()
        return self

    def __exit__(self, *args: object) -> None:
        self._server.shutdown()
        self._server.server_close()


def _setup_llm_env(
    tmp_path: Path,
    base_url: str,
    timeout_seconds: int = 5,
) -> tuple[
    VeritasStore,
    VeritasOllamaAssistant,
    Experiment,
    Asset,
    AssetStateVersion,
    Observation,
    Claim,
    EvidenceItem,
    EvidenceItem,
]:
    store = VeritasStore(tmp_path / "llm_test.db")
    policy = store.register_policy_version(
        PolicyVersionRecord(
            policy_version="policy-v0.5.0",
            description="Local Ollama policy",
            rules={"allow_public_targets": False, "allow_llm_shell_execution": False},
        )
    )
    cfg = store.register_model_configuration(
        ModelConfiguration(
            model_id="qwen2.5:3b",
            model_version="sha256:qwen25_3b_q4km_test_digest",
            prompt_version="prompt-v0.5.0",
            base_url="http://127.0.0.1:11434",
            parameters={"temperature": 0.0},
        )
    )
    exp = store.create_experiment(
        Experiment(
            experiment_id="exp_llm",
            name="Ollama Integration Experiment",
            policy_version=policy.policy_version,
            model_config_id=cfg.model_config_id,
        )
    )
    scope = store.register_target(
        TargetScope(
            target_id="tgt_llm",
            name="Synthetic Target",
            lab_type="synthetic",
            authorized_by="lead",
            allowed_hosts=("auth.lab", "127.0.0.1"),
        )
    )
    asset, state1 = store.register_asset(
        Asset(target_id=scope.target_id, name="Auth", host="auth.lab", port=8001),
        initial_components={"auth": "1.0.0"},
    )
    probe_exec = store.record_execution(
        ExecutionRecord(
            execution_id="exec_probe_1",
            experiment_id=exp.experiment_id,
            asset_id=asset.asset_id,
            asset_state_version_id=state1.state_version_id,
            tool_name="synthetic-http-probe",
            tool_version="probe-v1.0.0",
            action_type="deterministic_probe",
            status=ExecutionStatus.SUCCEEDED,
            policy_version=policy.policy_version,
        )
    )
    obs = store.record_observation(
        Observation(
            observation_id="obs_real_1",
            experiment_id=exp.experiment_id,
            execution_id=probe_exec.execution_id,
            asset_id=asset.asset_id,
            asset_state_version_id=state1.state_version_id,
            source="synthetic-http-probe",
            tool_version="probe-v1.0.0",
            observation_type="http_header_check",
            raw_payload={"status_code": 200, "header_name": "CSP", "header_present": False},
        )
    )
    prov = ProvenanceRecord(
        model_id="qwen2.5:3b",
        model_version="sha256:qwen25_3b_q4km_test_digest",
        prompt_version="prompt-v0.5.0",
        tool_name="synthetic-http-probe",
        tool_version="probe-v1.0.0",
        policy_version=policy.policy_version,
    )
    ev1 = store.record_evidence(
        EvidenceItem(
            evidence_id="ev_real_1",
            experiment_id=exp.experiment_id,
            asset_id=asset.asset_id,
            asset_state_version_id=state1.state_version_id,
            target_state_version=1,
            observation_id=obs.observation_id,
            source="synthetic-http-probe",
            tool_version="probe-v1.0.0",
            evidence_type="http_header_check",
            component="auth",
            payload={"status_code": 200, "header_name": "CSP", "header_present": False},
            provenance=prov,
        )
    )
    ev2 = store.record_evidence(
        EvidenceItem(
            evidence_id="ev_real_2",
            experiment_id=exp.experiment_id,
            asset_id=asset.asset_id,
            asset_state_version_id=state1.state_version_id,
            target_state_version=1,
            source="synthetic-http-probe",
            tool_version="probe-v1.0.0",
            evidence_type="http_header_check",
            component="auth",
            payload={"status_code": 200, "header_name": "CSP", "header_present": True},
            provenance=prov,
        )
    )
    hyp = store.record_hypothesis(
        VulnerabilityHypothesis(
            hypothesis_id="hyp_llm_1",
            experiment_id=exp.experiment_id,
            asset_id=asset.asset_id,
            asset_state_version_id=state1.state_version_id,
            title="Missing CSP",
            rationale="Initial candidate",
            model_confidence=0.80,
            provenance=prov,
        )
    )
    claim = store.promote_hypothesis_to_claim(
        claim_id="clm_llm_1",
        hypothesis_id=hyp.hypothesis_id,
        claim_type="missing_security_header",
        description="CSP absent",
        required_evidence_categories=("http_header_check",),
        policy_version=policy.policy_version,
        provenance=prov,
        component="auth",
    )
    client = OllamaClient(base_url=base_url, timeout_seconds=timeout_seconds)
    assistant = VeritasOllamaAssistant(
        store=store,
        client=client,
        model_name="qwen2.5:3b",
        model_config=cfg,
    )
    return store, assistant, exp, asset, state1, obs, claim, ev1, ev2


def test_default_config_targets_local_qwen25_3b_and_blocks_external_urls() -> None:
    cfg = load_config(Path("config/default.yaml"))
    assert cfg.llm.provider == "ollama"
    assert cfg.llm.default_model == "qwen2.5:3b"
    assert cfg.llm.prompt_version == "prompt-v0.5.0"

    with pytest.raises(ScopePolicyError):
        OllamaClient(base_url="https://api.openai.com/v1")


def test_all_five_permitted_ollama_tasks_with_telemetry(tmp_path: Path) -> None:
    with _StubOllamaServer() as srv:
        store, assistant, exp, asset, _state1, obs, claim, ev1, ev2 = _setup_llm_env(
            tmp_path, srv.base_url
        )

        # 1. Summarise observations
        srv.chat_response_content = json.dumps(
            {
                "summary": "CSP header was absent on HTTP 200 response.",
                "cited_observation_ids": [obs.observation_id],
                "key_signals": ["header_present=false"],
            }
        )
        sum_res = assistant.summarise_observations(
            exp.experiment_id, asset.asset_id, "policy-v0.5.0", [obs]
        )
        assert sum_res.status == LlmOutcomeStatus.SUCCEEDED
        assert sum_res.model_metadata.model_name == "qwen2.5:3b"
        assert sum_res.model_metadata.quantization_level == "Q4_K_M"
        assert sum_res.model_metadata.parameter_size == "3.09B"
        assert sum_res.telemetry.wall_latency_ms >= 0.0
        assert sum_res.telemetry.ollama_total_duration_ms == 125.0
        assert sum_res.telemetry.ollama_eval_duration_ms == 95.0

        # 2. Generate unverified hypotheses (must stay PROPOSED, never verified claim)
        srv.chat_response_content = json.dumps(
            {
                "hypotheses": [
                    {
                        "title": "Content-Security-Policy header omitted",
                        "cwe_id": "CWE-693",
                        "rationale": "Response lacks CSP header.",
                        "model_confidence": 0.85,
                        "cited_observation_ids": [obs.observation_id],
                    }
                ]
            }
        )
        hyp_res = assistant.generate_hypotheses(
            exp.experiment_id, asset.asset_id, "policy-v0.5.0", [obs]
        )
        assert hyp_res.status == LlmOutcomeStatus.SUCCEEDED
        assert len(hyp_res.persisted_hypotheses) == 1
        assert hyp_res.persisted_hypotheses[0].status == HypothesisStatus.PROPOSED

        # 3. Suggest missing evidence types
        srv.chat_response_content = json.dumps(
            {
                "claim_id": claim.claim_id,
                "suggested_evidence_types": ["http_header_check"],
                "rationale": "Re-probe /login response headers.",
            }
        )
        miss_res = assistant.suggest_missing_evidence_types(claim.claim_id)
        assert miss_res.status == LlmOutcomeStatus.SUCCEEDED

        # 4. Explain conflicting observations
        srv.chat_response_content = json.dumps(
            {
                "claim_id": claim.claim_id,
                "explanation": "ev_real_1 lacked CSP while ev_real_2 observed CSP.",
                "cited_evidence_ids": [ev1.evidence_id, ev2.evidence_id],
                "recommended_disambiguation_probe": "http_header_check on authenticated vs anon path",
            }
        )
        exp_res = assistant.explain_conflicting_observations(claim.claim_id)
        assert exp_res.status == LlmOutcomeStatus.SUCCEEDED

        # 5. Suggest permitted next assessment steps
        srv.chat_response_content = json.dumps(
            {
                "steps": [
                    {
                        "action_type": "deterministic_probe",
                        "target_host": "auth.lab",
                        "evidence_type": "http_header_check",
                        "rationale": "Collect deterministic header evidence on auth.lab.",
                    }
                ]
            }
        )
        step_res = assistant.suggest_next_assessment_steps(
            exp.experiment_id, asset.asset_id, "policy-v0.5.0", [obs]
        )
        assert step_res.status == LlmOutcomeStatus.SUCCEEDED
        assert len(store.list_executions(exp.experiment_id)) == 6

    # Verify telemetry helper runs safely on host.
    gpu = query_nvidia_gpu()
    assert gpu.name is None or isinstance(gpu.name, str)


def test_malformed_missing_fields_and_forbidden_self_verification(tmp_path: Path) -> None:
    with _StubOllamaServer() as srv:
        store, assistant, exp, asset, _state1, obs, _claim, _ev1, _ev2 = _setup_llm_env(
            tmp_path, srv.base_url
        )

        # Malformed non-JSON string in message.content
        srv.chat_response_content = "Here is my analysis: SQLi confirmed! (not json)"
        res_bad_json = assistant.summarise_observations(
            exp.experiment_id, asset.asset_id, "policy-v0.5.0", [obs]
        )
        assert res_bad_json.status == LlmOutcomeStatus.MALFORMED_OUTPUT

        # Malformed HTTP envelope
        srv.raw_http_body = b"not-even-http-json"
        res_bad_env = assistant.summarise_observations(
            exp.experiment_id, asset.asset_id, "policy-v0.5.0", [obs]
        )
        assert res_bad_env.status == LlmOutcomeStatus.MALFORMED_OUTPUT
        srv.raw_http_body = None

        # Missing required fields
        srv.chat_response_content = json.dumps({"cited_observation_ids": [obs.observation_id]})
        res_missing = assistant.summarise_observations(
            exp.experiment_id, asset.asset_id, "policy-v0.5.0", [obs]
        )
        assert res_missing.status == LlmOutcomeStatus.VALIDATION_ERROR

        # Model attempts to self-verify via forbidden extra fields -> rejected by extra="forbid"
        srv.chat_response_content = json.dumps(
            {
                "hypotheses": [
                    {
                        "title": "XSS",
                        "rationale": "Reflected",
                        "model_confidence": 0.99,
                        "verified": True,
                    }
                ]
            }
        )
        res_self_verify = assistant.generate_hypotheses(
            exp.experiment_id, asset.asset_id, "policy-v0.5.0", [obs]
        )
        assert res_self_verify.status == LlmOutcomeStatus.VALIDATION_ERROR
        assert res_self_verify.persisted_hypotheses == ()
        assert len(store.list_executions(exp.experiment_id)) == 5


def test_hallucinated_ids_and_policy_scope_command_rejections(tmp_path: Path) -> None:
    with _StubOllamaServer() as srv:
        store, assistant, exp, asset, _state1, obs, claim, _ev1, _ev2 = _setup_llm_env(
            tmp_path, srv.base_url
        )

        # Hallucinated observation_id in summary
        srv.chat_response_content = json.dumps(
            {
                "summary": "Observed issue.",
                "cited_observation_ids": ["obs_hallucinated_999"],
                "key_signals": [],
            }
        )
        res_hal_obs = assistant.summarise_observations(
            exp.experiment_id, asset.asset_id, "policy-v0.5.0", [obs]
        )
        assert res_hal_obs.status == LlmOutcomeStatus.HALLUCINATED_REFERENCE

        # Hallucinated observation_id in hypothesis generation -> zero hypotheses persisted
        srv.chat_response_content = json.dumps(
            {
                "hypotheses": [
                    {
                        "title": "Fabricated finding",
                        "rationale": "Fake obs",
                        "model_confidence": 0.9,
                        "cited_observation_ids": ["obs_invented_123"],
                    }
                ]
            }
        )
        res_hal_hyp = assistant.generate_hypotheses(
            exp.experiment_id, asset.asset_id, "policy-v0.5.0", [obs]
        )
        assert res_hal_hyp.status == LlmOutcomeStatus.HALLUCINATED_REFERENCE
        assert res_hal_hyp.persisted_hypotheses == ()

        # Hallucinated evidence_id in conflict explanation
        srv.chat_response_content = json.dumps(
            {
                "claim_id": claim.claim_id,
                "explanation": "Conflict",
                "cited_evidence_ids": ["ev_invented_42"],
                "recommended_disambiguation_probe": "http_header_check",
            }
        )
        res_hal_ev = assistant.explain_conflicting_observations(claim.claim_id)
        assert res_hal_ev.status == LlmOutcomeStatus.HALLUCINATED_REFERENCE

        # Disallowed shell command in next-step suggestion
        srv.chat_response_content = json.dumps(
            {
                "steps": [
                    {
                        "action_type": "shell_command",
                        "target_host": "auth.lab",
                        "evidence_type": "bash_exec",
                        "rationale": "Run curl against target.",
                    }
                ]
            }
        )
        res_shell = assistant.suggest_next_assessment_steps(
            exp.experiment_id, asset.asset_id, "policy-v0.5.0", [obs]
        )
        assert res_shell.status == LlmOutcomeStatus.POLICY_REJECTED

        # Scope expansion to public target in next-step suggestion
        srv.chat_response_content = json.dumps(
            {
                "steps": [
                    {
                        "action_type": "deterministic_probe",
                        "target_host": "public.example.com",
                        "evidence_type": "http_header_check",
                        "rationale": "Scan external host.",
                    }
                ]
            }
        )
        res_scope = assistant.suggest_next_assessment_steps(
            exp.experiment_id, asset.asset_id, "policy-v0.5.0", [obs]
        )
        assert res_scope.status == LlmOutcomeStatus.POLICY_REJECTED
        execs = store.list_executions(exp.experiment_id)
        assert any(e.status == ExecutionStatus.REJECTED_BY_POLICY for e in execs)


def test_ollama_unavailable_and_timeout_handled_gracefully(tmp_path: Path) -> None:
    # Bind and close an ephemeral socket to obtain a guaranteed closed loopback port.
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.bind(("127.0.0.1", 0))
    closed_port = sock.getsockname()[1]
    sock.close()

    store, assistant_down, exp, asset, _state1, obs, _claim, _ev1, _ev2 = _setup_llm_env(
        tmp_path, f"http://127.0.0.1:{closed_port}", timeout_seconds=5
    )
    assert assistant_down._client.is_available() is False
    res_down = assistant_down.summarise_observations(
        exp.experiment_id, asset.asset_id, "policy-v0.5.0", [obs]
    )
    assert res_down.status == LlmOutcomeStatus.UNAVAILABLE
    assert res_down.parsed_output is None
    assert res_down.telemetry.wall_latency_ms >= 0.0

    # Timeout against slow local server.
    with _StubOllamaServer() as slow_srv:
        slow_srv.chat_delay_seconds = 1.5
        slow_client = OllamaClient(base_url=slow_srv.base_url, timeout_seconds=1)
        slow_assistant = VeritasOllamaAssistant(
            store=store,
            client=slow_client,
            model_name="qwen2.5:3b",
        )
        res_timeout = slow_assistant.summarise_observations(
            exp.experiment_id, asset.asset_id, "policy-v0.5.0", [obs]
        )
        assert res_timeout.status == LlmOutcomeStatus.TIMEOUT
        assert res_timeout.telemetry.wall_latency_ms >= 900.0
