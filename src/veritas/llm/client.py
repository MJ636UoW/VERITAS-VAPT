"""Local-only HTTP client for Ollama REST inference (zero external paid APIs)."""

from __future__ import annotations

import json
import socket
import urllib.error
import urllib.request
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlparse

from veritas.llm.models import OllamaModelMetadata
from veritas.llm.telemetry import get_host_hardware_summary
from veritas_vapt.errors import ScopePolicyError, VeritasError
from veritas_vapt.models import is_isolated_or_synthetic_host


class OllamaUnavailableError(VeritasError):
    """Raised when the local Ollama server cannot be reached or returns 5xx."""


class OllamaTimeoutError(VeritasError):
    """Raised when a local Ollama request exceeds timeout_seconds."""


class OllamaProtocolError(VeritasError):
    """Raised when Ollama returns a malformed HTTP response envelope."""


@dataclass(frozen=True)
class OllamaRawResponse:
    """Raw structured response returned by local Ollama /api/chat."""

    content: str
    metrics: dict[str, int]
    model_name: str


class OllamaClient:
    """Minimal local-only HTTP client for Ollama's /api/chat and /api/show endpoints."""

    def __init__(
        self,
        base_url: str = "http://127.0.0.1:11434",
        timeout_seconds: int = 60,
    ) -> None:
        cleaned = base_url.strip().rstrip("/")
        parsed = urlparse(cleaned)
        if parsed.scheme not in {"http", "https"} or not parsed.hostname:
            raise ScopePolicyError(f"Invalid Ollama base_url: '{base_url}'.")
        if not is_isolated_or_synthetic_host(parsed.hostname):
            raise ScopePolicyError(
                f"Ollama base_url host '{parsed.hostname}' violates local-only inference policy."
            )
        if timeout_seconds <= 0:
            raise ValueError("timeout_seconds must be positive.")

        self._base_url = cleaned
        self._timeout_seconds = timeout_seconds
        self._opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))

    @property
    def base_url(self) -> str:
        """Return validated local Ollama base URL."""
        return self._base_url

    def is_available(self) -> bool:
        """Return True if local Ollama /api/tags responds with HTTP 200."""
        req = urllib.request.Request(f"{self._base_url}/api/tags", method="GET")
        try:
            with self._opener.open(req, timeout=min(self._timeout_seconds, 3)) as resp:
                return int(getattr(resp, "status", 200)) == 200
        except (urllib.error.URLError, TimeoutError, socket.timeout, OSError):
            return False

    def inspect_model_metadata(
        self,
        model_name: str,
        prompt_version: str,
        prompt_sha256: str,
    ) -> OllamaModelMetadata:
        """Query /api/show for model quantization/digest and combine with host hardware info."""
        os_platform, cpu_info, gpu_name = get_host_hardware_summary()
        quantization = "unknown"
        parameter_size = "unknown"
        digest = "unknown"

        try:
            tags_req = urllib.request.Request(f"{self._base_url}/api/tags", method="GET")
            with self._opener.open(tags_req, timeout=min(self._timeout_seconds, 5)) as resp:
                tags_body = json.loads(resp.read().decode("utf-8"))
            for m in tags_body.get("models", []):
                if isinstance(m, dict) and m.get("name") == model_name and isinstance(m.get("digest"), str):
                    digest = m["digest"].strip()[:64]
                    break
        except (urllib.error.URLError, TimeoutError, socket.timeout, OSError, json.JSONDecodeError):
            pass

        try:
            body = self._post_json("/api/show", {"model": model_name}, timeout=min(self._timeout_seconds, 5))
            details = body.get("details")
            if isinstance(details, dict):
                q_val = details.get("quantization_level")
                p_val = details.get("parameter_size")
                if isinstance(q_val, str) and q_val.strip():
                    quantization = q_val.strip()
                if isinstance(p_val, str) and p_val.strip():
                    parameter_size = p_val.strip()
            if digest == "unknown":
                digest_val = body.get("digest") or body.get("modelfile")
                if isinstance(digest_val, str) and digest_val.strip():
                    digest = digest_val.strip()[:64]
        except (OllamaUnavailableError, OllamaTimeoutError, OllamaProtocolError):
            pass

        return OllamaModelMetadata(
            base_url=self._base_url,
            model_name=model_name,
            quantization_level=quantization,
            parameter_size=parameter_size,
            model_digest=digest,
            prompt_version=prompt_version,
            prompt_sha256=prompt_sha256,
            os_platform=os_platform,
            cpu_info=cpu_info,
            gpu_name=gpu_name,
        )

    def chat_json(
        self,
        model_name: str,
        system_prompt: str,
        user_prompt: str,
        options: dict[str, Any] | None = None,
    ) -> OllamaRawResponse:
        """Invoke /api/chat requesting strict JSON output within timeout_seconds."""
        payload: dict[str, Any] = {
            "model": model_name,
            "messages": [
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": user_prompt},
            ],
            "format": "json",
            "stream": False,
        }
        if options:
            payload["options"] = options

        body = self._post_json("/api/chat", payload, timeout=self._timeout_seconds)
        message = body.get("message")
        if not isinstance(message, dict) or not isinstance(message.get("content"), str):
            raise OllamaProtocolError(
                "Ollama /api/chat response lacks string 'message.content'."
            )

        metrics: dict[str, int] = {}
        for key in (
            "total_duration",
            "load_duration",
            "prompt_eval_count",
            "prompt_eval_duration",
            "eval_count",
            "eval_duration",
        ):
            val = body.get(key)
            if isinstance(val, int) and not isinstance(val, bool):
                metrics[key] = val

        return OllamaRawResponse(
            content=message["content"],
            metrics=metrics,
            model_name=str(body.get("model") or model_name),
        )

    def _post_json(
        self,
        path: str,
        payload: dict[str, Any],
        timeout: int,
    ) -> dict[str, Any]:
        encoded = json.dumps(payload).encode("utf-8")
        req = urllib.request.Request(
            f"{self._base_url}{path}",
            data=encoded,
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        try:
            with self._opener.open(req, timeout=timeout) as resp:
                raw_bytes = resp.read()
        except urllib.error.HTTPError as exc:
            if exc.code >= 500 or exc.code == 404:
                raise OllamaUnavailableError(
                    f"Ollama endpoint '{path}' returned HTTP {exc.code}."
                ) from exc
            raise OllamaProtocolError(
                f"Ollama endpoint '{path}' returned HTTP {exc.code}."
            ) from exc
        except urllib.error.URLError as exc:
            reason = exc.reason
            if isinstance(reason, (TimeoutError, socket.timeout)):
                raise OllamaTimeoutError(
                    f"Ollama request to '{path}' timed out after {timeout}s."
                ) from exc
            raise OllamaUnavailableError(
                f"Local Ollama service unavailable at '{self._base_url}': {reason}"
            ) from exc
        except (TimeoutError, socket.timeout) as exc:
            raise OllamaTimeoutError(
                f"Ollama request to '{path}' timed out after {timeout}s."
            ) from exc
        except OSError as exc:
            raise OllamaUnavailableError(
                f"Local Ollama socket error at '{self._base_url}': {exc}"
            ) from exc

        try:
            parsed = json.loads(raw_bytes.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise OllamaProtocolError(f"Invalid JSON envelope from Ollama: {exc}") from exc

        if not isinstance(parsed, dict):
            raise OllamaProtocolError("Ollama response envelope must be a JSON object.")
        return parsed
