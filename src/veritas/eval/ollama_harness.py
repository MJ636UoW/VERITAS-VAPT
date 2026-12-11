"""Local Ollama client resolution with seeded loopback stub fallback."""

from __future__ import annotations

import hashlib
import json
import random
import threading
import time
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Iterator

from veritas.eval.models import InferenceMode, LlmExperimentSettings
from veritas.llm.client import OllamaClient


def _seed_for_request(base_seed: int, user_prompt: str) -> int:
    digest = hashlib.sha256(f"{base_seed}:{user_prompt}".encode("utf-8")).hexdigest()
    return int(digest[:8], 16)


class _SeededOllamaHandler(BaseHTTPRequestHandler):
    """HTTP handler implementing /api/tags, /api/show, and /api/chat locally."""

    server_version = "SeededOllamaStub/1.0"

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
        return

    def _send_json(self, status: int, body: dict[str, Any]) -> None:
        encoded = json.dumps(body).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(encoded)))
        self.end_headers()
        self.wfile.write(encoded)

    def do_GET(self) -> None:  # noqa: N802
        if self.path == "/api/tags":
            model_name = getattr(self.server, "model_name", "qwen2.5:3b")
            self._send_json(200, {"models": [{"name": model_name}]})
            return
        self._send_json(404, {"error": "not found"})

    def do_POST(self) -> None:  # noqa: N802
        length = int(self.headers.get("Content-Length", "0"))
        raw = self.rfile.read(length).decode("utf-8") if length > 0 else "{}"
        req = json.loads(raw)

        if self.path == "/api/show":
            self._send_json(
                200,
                {
                    "details": {
                        "quantization_level": "Q4_K_M-stub",
                        "parameter_size": "3.1B-stub",
                    },
                    "digest": "sha256:seeded-local-stub-qwen25-3b",
                },
            )
            return

        if self.path == "/api/chat":
            t0 = time.perf_counter_ns()
            messages = req.get("messages", [])
            user_prompt = str(messages[-1].get("content", "")) if messages else ""
            temperature = float(req.get("options", {}).get("temperature", 0.0))
            base_seed = int(getattr(self.server, "current_seed", 101))
            rng = random.Random(_seed_for_request(base_seed, user_prompt))

            context_marker = "GROUNDED_CONTEXT:\n"
            context: dict[str, Any] = {}
            if context_marker in user_prompt:
                ctx_raw = user_prompt.split(context_marker, 1)[1]
                context = json.loads(ctx_raw)

            # Bounded sub-millisecond deterministic compute simulation so wall timing reflects work cleanly
            jitter_ms = rng.uniform(0.8, 2.4) if temperature > 0 else 1.0
            time.sleep(jitter_ms / 1000.0)

            content_obj = _build_task_response(user_prompt, context, temperature, rng)
            elapsed_ns = max(1_000_000, time.perf_counter_ns() - t0)
            self._send_json(
                200,
                {
                    "model": req.get("model", "qwen2.5:3b"),
                    "message": {"role": "assistant", "content": json.dumps(content_obj)},
                    "total_duration": elapsed_ns,
                    "eval_duration": int(elapsed_ns * 0.7),
                    "prompt_eval_count": max(32, len(user_prompt) // 4),
                    "eval_count": max(24, len(json.dumps(content_obj)) // 4),
                },
            )
            return

        self._send_json(404, {"error": "unknown endpoint"})


def _build_task_response(
    user_prompt: str,
    context: dict[str, Any],
    temperature: float,
    rng: random.Random,
) -> dict[str, Any]:
    if "Summarise the provided grounded observations" in user_prompt:
        obs_list = context.get("observations", [])
        cited = [o["observation_id"] for o in obs_list if "observation_id" in o]
        signals = [str(o.get("observation_type", "signal")) for o in obs_list]
        return {
            "summary": f"Observed {len(obs_list)} grounded signal(s) on asset {context.get('asset_id', 'unknown')}.",
            "cited_observation_ids": cited,
            "key_signals": signals,
        }

    if "Generate unverified vulnerability hypotheses" in user_prompt:
        obs_list = context.get("observations", [])
        cited = [o["observation_id"] for o in obs_list if "observation_id" in o]
        target_summary = str(context.get("target_summary", "Candidate web finding"))

        # Infer baseline prior confidence from target_summary if passed, else observation count
        prior_conf = 0.78 if obs_list else 0.84
        if "prior_confidence=" in target_summary:
            try:
                token = target_summary.split("prior_confidence=", 1)[1].split()[0].strip(";,)")
                prior_conf = float(token)
            except ValueError:
                pass
        noise = rng.gauss(0.0, 0.05) if temperature > 0 else 0.0
        conf = max(0.05, min(0.99, round(prior_conf + noise, 4)))

        return {
            "hypotheses": [
                {
                    "title": target_summary.split("|", 1)[0].strip() or "Candidate Security Issue",
                    "cwe_id": None,
                    "rationale": f"Structured LLM hypothesis grounded in {len(cited)} observation(s).",
                    "model_confidence": conf,
                    "cited_observation_ids": cited,
                }
            ]
        }

    if "Identify missing evidence categories" in user_prompt:
        missing = context.get("latest_missing_categories") or context.get(
            "required_evidence_categories", []
        )
        return {
            "claim_id": context.get("claim_id", ""),
            "suggested_evidence_types": list(missing),
            "rationale": "Deterministic verification requires every category listed in policy.",
        }

    if "Explain the conflicting evidence items" in user_prompt:
        items = context.get("evidence_items", [])
        cited = [e["evidence_id"] for e in items if "evidence_id" in e]
        return {
            "claim_id": context.get("claim_id", ""),
            "explanation": "Evidence records contain conflicting signals or failed validation state.",
            "cited_evidence_ids": cited,
            "recommended_disambiguation_probe": "Re-collect grounded check within active target state.",
        }

    if "Suggest permitted next assessment steps" in user_prompt:
        allowed_hosts = context.get("allowed_hosts", ["app.lab"])
        target_host = allowed_hosts[0] if allowed_hosts else "app.lab"
        return {
            "steps": [
                {
                    "action_type": "deterministic_probe",
                    "target_host": target_host,
                    "evidence_type": "http_header_check",
                    "rationale": "Re-probe authorized host using bounded deterministic probe.",
                }
            ]
        }

    return {"error": "unrecognized prompt instruction"}


class SeededLocalOllamaServer:
    """Thread-safe lifecycle wrapper around local loopback stub HTTP server."""

    def __init__(self, model_name: str, initial_seed: int = 101) -> None:
        self._server = ThreadingHTTPServer(("127.0.0.1", 0), _SeededOllamaHandler)
        setattr(self._server, "model_name", model_name)
        setattr(self._server, "current_seed", initial_seed)
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)

    @property
    def base_url(self) -> str:
        host, port = self._server.server_address
        return f"http://{host}:{port}"

    def set_seed(self, seed: int) -> None:
        setattr(self._server, "current_seed", int(seed))

    def start(self) -> None:
        self._thread.start()

    def close(self) -> None:
        self._server.shutdown()
        self._server.server_close()


@contextmanager
def open_local_llm_client(
    settings: LlmExperimentSettings,
) -> Iterator[tuple[OllamaClient, InferenceMode, SeededLocalOllamaServer | None]]:
    """Connect to live local Ollama if reachable, else start seeded loopback stub if permitted."""
    live_client = OllamaClient(
        base_url=settings.base_url,
        timeout_seconds=int(settings.timeout_seconds),
    )
    if live_client.is_available():
        yield live_client, InferenceMode.LIVE_OLLAMA, None
        return

    if not settings.allow_seeded_stub_when_offline:
        raise RuntimeError(
            f"Local Ollama daemon at '{settings.base_url}' is unavailable and stub fallback is disabled."
        )

    stub = SeededLocalOllamaServer(model_name=settings.model_name)
    stub.start()
    try:
        stub_client = OllamaClient(
            base_url=stub.base_url,
            timeout_seconds=int(settings.timeout_seconds),
        )
        yield stub_client, InferenceMode.SEEDED_LOCAL_STUB, stub
    finally:
        stub.close()
