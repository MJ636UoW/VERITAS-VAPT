"""Bounded, scope-enforced HTTP probe runner producing integrity-hashed VERITAS EvidenceItems."""

from __future__ import annotations

import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any, Literal
from urllib.parse import quote, urlparse

from pydantic import BaseModel, ConfigDict, Field

from veritas.state import PropertyDependency, StateReconciliationEngine
from veritas_vapt.errors import ScopePolicyError
from veritas_vapt.models import (
    Asset,
    AssetStateVersion,
    EvidenceItem,
    ExecutionRecord,
    ExecutionStatus,
    Experiment,
    Observation,
    ProvenanceRecord,
    TargetScope,
    is_isolated_or_synthetic_host,
)
from veritas_vapt.storage import VeritasStore


class HttpProbeSpec(BaseModel):
    """Allowlisted bounded HTTP GET probe definition (never arbitrary shell)."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    evidence_type: str = Field(min_length=1)
    path: str = Field(min_length=1)
    query_param: str | None = None
    probe_marker: str | None = None
    header_name: str | None = None
    cookie_name: str | None = None
    component: str | None = None
    dependencies: tuple[PropertyDependency, ...] = ()
    request_headers: dict[str, str] = Field(default_factory=dict)


class BoundedHttpProbeRunner:
    """Executes bounded GET requests only against explicitly authorized isolated HTTP targets."""

    TOOL_NAME = "veritas-bounded-http-probe"
    TOOL_VERSION = "http-probe-v1.0.0"

    def __init__(
        self,
        store: VeritasStore,
        state_engine: StateReconciliationEngine,
        *,
        allowed_paths: frozenset[str] | None = None,
        timeout_seconds: float = 5.0,
    ) -> None:
        self._store = store
        self._state_engine = state_engine
        self._allowed_paths = allowed_paths or frozenset(
            {"/health", "/search", "/login", "/debug", "/admin"}
        )
        self._timeout = timeout_seconds
        self._opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))

    def run_probe(
        self,
        *,
        experiment: Experiment,
        target_scope: TargetScope,
        asset: Asset,
        active_state: AssetStateVersion,
        base_url: str,
        spec: HttpProbeSpec,
        policy_version: str,
        model_id: str = "qwen2.5:3b",
        prompt_version: str = "prompt-v0.5.0",
    ) -> tuple[Observation, EvidenceItem]:
        """Validate scope, perform bounded GET request, and persist provenance-bound evidence."""
        parsed_base = urlparse(base_url)
        host = (parsed_base.hostname or "").strip().lower()
        if parsed_base.scheme not in {"http", "https"} or not host:
            raise ScopePolicyError(f"Invalid target base_url '{base_url}'.")
        if not is_isolated_or_synthetic_host(host) or host not in set(target_scope.allowed_hosts):
            raise ScopePolicyError(
                f"Target host '{host}' is not permitted by TargetScope allowed_hosts={target_scope.allowed_hosts}."
            )
        if spec.path not in self._allowed_paths:
            raise ScopePolicyError(
                f"Probe path '{spec.path}' blocked; allowed paths={sorted(self._allowed_paths)}."
            )

        url = f"{base_url.rstrip('/')}{spec.path}"
        if spec.query_param and spec.probe_marker is not None:
            url = f"{url}?{spec.query_param}={quote(spec.probe_marker)}"

        exec_rec = self._store.record_execution(
            ExecutionRecord(
                experiment_id=experiment.experiment_id,
                asset_id=asset.asset_id,
                asset_state_version_id=active_state.state_version_id,
                tool_name=self.TOOL_NAME,
                tool_version=self.TOOL_VERSION,
                action_type="deterministic_probe",
                status=ExecutionStatus.STARTED,
                policy_version=policy_version,
            )
        )

        req = urllib.request.Request(url, method="GET", headers=spec.request_headers)
        t0 = time.perf_counter()
        status_code = 0
        resp_headers: dict[str, str] = {}
        body_text = ""

        try:
            with self._opener.open(req, timeout=self._timeout) as resp:
                status_code = int(getattr(resp, "status", 200))
                resp_headers = {k.lower(): v for k, v in resp.headers.items()}
                body_text = resp.read(8192).decode("utf-8", errors="replace")
        except urllib.error.HTTPError as exc:
            status_code = int(exc.code)
            resp_headers = {k.lower(): v for k, v in (exc.headers.items() if exc.headers else [])}
            body_text = exc.read(4096).decode("utf-8", errors="replace") if exc.fp else ""

        latency_ms = round((time.perf_counter() - t0) * 1000.0, 3)

        payload = self._interpret_response_payload(
            spec=spec,
            url=url,
            status_code=status_code,
            headers=resp_headers,
            body_text=body_text,
            latency_ms=latency_ms,
        )

        obs = self._store.record_observation(
            Observation(
                experiment_id=experiment.experiment_id,
                execution_id=exec_rec.execution_id,
                asset_id=asset.asset_id,
                asset_state_version_id=active_state.state_version_id,
                source=self.TOOL_NAME,
                tool_version=self.TOOL_VERSION,
                observation_type=spec.evidence_type,
                raw_payload=payload,
            )
        )
        prov = ProvenanceRecord(
            model_id=model_id,
            model_version="live-lab-probe",
            prompt_version=prompt_version,
            tool_name=self.TOOL_NAME,
            tool_version=self.TOOL_VERSION,
            policy_version=policy_version,
            operator_or_agent="veritas-bounded-http-probe",
            source_execution_id=exec_rec.execution_id,
        )
        ev = self._store.record_evidence(
            EvidenceItem(
                experiment_id=experiment.experiment_id,
                asset_id=asset.asset_id,
                asset_state_version_id=active_state.state_version_id,
                target_state_version=active_state.version_number,
                observation_id=obs.observation_id,
                source=self.TOOL_NAME,
                tool_version=self.TOOL_VERSION,
                evidence_type=spec.evidence_type,
                component=spec.component,
                payload=payload,
                provenance=prov,
            )
        )
        if spec.dependencies:
            self._state_engine.register_evidence_dependencies(ev.evidence_id, spec.dependencies)

        return obs, ev

    def _interpret_response_payload(
        self,
        *,
        spec: HttpProbeSpec,
        url: str,
        status_code: int,
        headers: dict[str, str],
        body_text: str,
        latency_ms: float,
    ) -> dict[str, Any]:
        base: dict[str, Any] = {
            "request_method": "GET",
            "request_url": url,
            "path": spec.path,
            "status_code": status_code,
            "content_type": headers.get("content-type", ""),
            "response_latency_ms": latency_ms,
            "body_excerpt": body_text[:256],
        }
        et = spec.evidence_type
        if et == "http_reflection_check":
            marker = spec.probe_marker or ""
            base["probe_marker"] = marker
            base["reflected_unescaped"] = bool(marker and marker in body_text)
        elif et == "content_type_check":
            ct = headers.get("content-type", "").lower()
            base["executable_context"] = "text/html" in ct
        elif et == "http_header_check":
            hdr = (spec.header_name or "").lower()
            base["header_name"] = spec.header_name or ""
            base["header_present"] = hdr in headers
        elif et == "cookie_flag_check":
            sc = headers.get("set-cookie", "").lower()
            base["cookie_name"] = spec.cookie_name or "sid"
            base["http_only"] = "httponly" in sc
            base["secure"] = "secure" in sc
        elif et == "endpoint_probe":
            base["auth_required"] = status_code in {401, 403}
            base["sensitive_body_observed"] = (
                status_code == 200 and "SYNTHETIC_DEBUG_EXPOSED" in body_text
            )
        elif et == "token_validation_check":
            base["token_accepted_without_auth"] = status_code == 200
        return base
