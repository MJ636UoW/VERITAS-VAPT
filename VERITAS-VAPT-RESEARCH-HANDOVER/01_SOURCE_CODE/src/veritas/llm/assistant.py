"""Policy-guarded local Ollama assistant for VERITAS-VAPT."""

from __future__ import annotations

import json
import logging
from collections.abc import Callable, Sequence
from typing import Any, TypeVar

from pydantic import BaseModel, ValidationError

from veritas.llm.client import (
    OllamaClient,
    OllamaProtocolError,
    OllamaTimeoutError,
    OllamaUnavailableError,
)
from veritas.llm.models import (
    ConflictExplanationOutput,
    HypothesisBatchOutput,
    LlmExecutionResult,
    LlmOutcomeStatus,
    MissingEvidenceSuggestionOutput,
    ObservationSummaryOutput,
    OllamaModelMetadata,
    NextStepSuggestionOutput,
)
from veritas.llm.prompts import PROMPT_TEMPLATES, PROMPT_VERSION
from veritas.llm.telemetry import begin_telemetry, finish_telemetry
from veritas.recovery.rules import ALLOWED_BOUNDED_ACTIONS
from veritas_vapt.models import (
    ExecutionRecord,
    ExecutionStatus,
    HypothesisStatus,
    ModelConfiguration,
    Observation,
    ProvenanceRecord,
    VulnerabilityHypothesis,
    is_isolated_or_synthetic_host,
    new_id,
    utc_now,
)
from veritas_vapt.storage import VeritasStore

logger = logging.getLogger("veritas.llm.assistant")

TOutput = TypeVar("TOutput", bound=BaseModel)


class VeritasOllamaAssistant:
    """Bounded analytical assistant backed strictly by local Ollama inference.

    The assistant can summarise observations, generate unverified hypotheses,
    suggest missing evidence types, explain conflicts, and propose bounded next
    steps. It cannot verify claims, override policy, expand scope, invent IDs,
    or execute arbitrary commands.
    """

    def __init__(
        self,
        store: VeritasStore,
        client: OllamaClient,
        model_name: str = "qwen2.5:3b",
        prompt_version: str = PROMPT_VERSION,
        model_config: ModelConfiguration | None = None,
        options: dict[str, Any] | None = None,
    ) -> None:
        self._store = store
        self._client = client
        self._model_name = model_name
        self._prompt_version = prompt_version
        self._model_config = model_config
        self._options = options or {"temperature": 0.0}

    def summarise_observations(
        self,
        experiment_id: str,
        asset_id: str,
        policy_version: str,
        observations: Sequence[Observation],
    ) -> LlmExecutionResult:
        """Summarise grounded observations without inventing observation IDs."""
        known_obs_ids = {o.observation_id for o in observations}
        context = {
            "asset_id": asset_id,
            "observations": [
                {
                    "observation_id": o.observation_id,
                    "observation_type": o.observation_type,
                    "source": o.source,
                    "raw_payload": o.raw_payload,
                }
                for o in observations
            ],
        }

        def _guard(parsed: ObservationSummaryOutput) -> tuple[LlmOutcomeStatus, str] | None:
            hallucinated = sorted(set(parsed.cited_observation_ids) - known_obs_ids)
            if hallucinated:
                return (
                    LlmOutcomeStatus.HALLUCINATED_REFERENCE,
                    f"Model cited non-existent observation ID(s): {hallucinated}.",
                )
            return None

        return self._run_structured_task(
            task_kind="summarise_observations",
            experiment_id=experiment_id,
            asset_id=asset_id,
            policy_version=policy_version,
            context=context,
            output_model=ObservationSummaryOutput,
            guard_fn=_guard,
        )

    def generate_hypotheses(
        self,
        experiment_id: str,
        asset_id: str,
        policy_version: str,
        observations: Sequence[Observation],
        target_summary: str = "",
    ) -> LlmExecutionResult:
        """Generate unverified VulnerabilityHypothesis records (never verified claims)."""
        known_obs_ids = {o.observation_id for o in observations}
        context = {
            "asset_id": asset_id,
            "target_summary": target_summary,
            "observations": [
                {
                    "observation_id": o.observation_id,
                    "observation_type": o.observation_type,
                    "raw_payload": o.raw_payload,
                }
                for o in observations
            ],
        }

        def _guard(parsed: HypothesisBatchOutput) -> tuple[LlmOutcomeStatus, str] | None:
            for draft in parsed.hypotheses:
                hallucinated = sorted(set(draft.cited_observation_ids) - known_obs_ids)
                if hallucinated:
                    return (
                        LlmOutcomeStatus.HALLUCINATED_REFERENCE,
                        f"Hypothesis '{draft.title}' cited non-existent observation ID(s): {hallucinated}.",
                    )
            return None

        result = self._run_structured_task(
            task_kind="generate_hypotheses",
            experiment_id=experiment_id,
            asset_id=asset_id,
            policy_version=policy_version,
            context=context,
            output_model=HypothesisBatchOutput,
            guard_fn=_guard,
        )
        if result.status != LlmOutcomeStatus.SUCCEEDED or result.parsed_output is None:
            return result

        active_state = self._store.get_active_asset_state(asset_id)
        prov = ProvenanceRecord(
            model_id=result.model_metadata.model_name,
            model_version=result.model_metadata.model_digest,
            prompt_version=result.model_metadata.prompt_version,
            tool_name="ollama",
            tool_version=f"{result.model_metadata.model_name}@{result.model_metadata.quantization_level}",
            policy_version=policy_version,
            operator_or_agent="veritas-ollama-assistant",
            source_execution_id=result.execution_id,
        )
        saved: list[VulnerabilityHypothesis] = []
        batch: HypothesisBatchOutput = result.parsed_output
        for draft in batch.hypotheses:
            hyp = self._store.record_hypothesis(
                VulnerabilityHypothesis(
                    experiment_id=experiment_id,
                    asset_id=asset_id,
                    asset_state_version_id=active_state.state_version_id,
                    execution_id=result.execution_id,
                    title=draft.title,
                    cwe_id=draft.cwe_id,
                    rationale=draft.rationale,
                    model_confidence=draft.model_confidence,
                    status=HypothesisStatus.PROPOSED,
                    provenance=prov,
                )
            )
            saved.append(hyp)

        return result.model_copy(update={"persisted_hypotheses": tuple(saved)})

    def suggest_missing_evidence_types(self, claim_id: str) -> LlmExecutionResult:
        """Suggest missing evidence categories needed to decide an open Claim."""
        claim = self._store.get_claim(claim_id)
        verifications = self._store.list_verifications(claim_id)
        latest_missing = verifications[-1].missing_evidence_categories if verifications else ()
        context = {
            "claim_id": claim.claim_id,
            "claim_type": claim.claim_type,
            "description": claim.description,
            "required_evidence_categories": list(claim.required_evidence_categories),
            "latest_missing_categories": list(latest_missing),
        }

        def _guard(parsed: MissingEvidenceSuggestionOutput) -> tuple[LlmOutcomeStatus, str] | None:
            if parsed.claim_id != claim.claim_id:
                return (
                    LlmOutcomeStatus.HALLUCINATED_REFERENCE,
                    f"Model returned claim_id '{parsed.claim_id}' instead of '{claim.claim_id}'.",
                )
            return None

        return self._run_structured_task(
            task_kind="suggest_missing_evidence_types",
            experiment_id=claim.experiment_id,
            asset_id=claim.asset_id,
            policy_version=claim.policy_version,
            context=context,
            output_model=MissingEvidenceSuggestionOutput,
            guard_fn=_guard,
        )

    def explain_conflicting_observations(self, claim_id: str) -> LlmExecutionResult:
        """Explain contradictory evidence for a Claim without fabricating evidence IDs."""
        claim = self._store.get_claim(claim_id)
        all_asset_ev = {e.evidence_id: e for e in self._store.list_evidence(claim.asset_id)}
        linked_ids = set(claim.supporting_evidence_ids) | set(claim.contradictory_evidence_ids)
        grounded_ids = linked_ids or set(all_asset_ev)
        grounded_items = [all_asset_ev[eid] for eid in sorted(grounded_ids) if eid in all_asset_ev]

        context = {
            "claim_id": claim.claim_id,
            "claim_type": claim.claim_type,
            "evidence_items": [
                {
                    "evidence_id": e.evidence_id,
                    "evidence_type": e.evidence_type,
                    "status": e.status.value,
                    "payload": e.payload,
                }
                for e in grounded_items
            ],
        }

        def _guard(parsed: ConflictExplanationOutput) -> tuple[LlmOutcomeStatus, str] | None:
            if parsed.claim_id != claim.claim_id:
                return (
                    LlmOutcomeStatus.HALLUCINATED_REFERENCE,
                    f"Model returned claim_id '{parsed.claim_id}' instead of '{claim.claim_id}'.",
                )
            known_ev_ids = {e.evidence_id for e in grounded_items}
            hallucinated = sorted(set(parsed.cited_evidence_ids) - known_ev_ids)
            if hallucinated:
                return (
                    LlmOutcomeStatus.HALLUCINATED_REFERENCE,
                    f"Model cited non-existent evidence ID(s): {hallucinated}.",
                )
            return None

        return self._run_structured_task(
            task_kind="explain_conflicting_observations",
            experiment_id=claim.experiment_id,
            asset_id=claim.asset_id,
            policy_version=claim.policy_version,
            context=context,
            output_model=ConflictExplanationOutput,
            guard_fn=_guard,
        )

    def suggest_next_assessment_steps(
        self,
        experiment_id: str,
        asset_id: str,
        policy_version: str,
        observations: Sequence[Observation],
    ) -> LlmExecutionResult:
        """Suggest permitted next steps strictly within TargetScope and bounded actions."""
        asset = self._store.get_asset(asset_id)
        scope = self._store.get_target(asset.target_id)
        allowed_hosts = set(scope.allowed_hosts)
        context = {
            "asset_id": asset.asset_id,
            "allowed_hosts": sorted(allowed_hosts),
            "allowed_action_types": sorted(ALLOWED_BOUNDED_ACTIONS),
            "observations": [
                {
                    "observation_id": o.observation_id,
                    "observation_type": o.observation_type,
                }
                for o in observations
            ],
        }

        def _guard(parsed: NextStepSuggestionOutput) -> tuple[LlmOutcomeStatus, str] | None:
            for step in parsed.steps:
                if step.action_type not in ALLOWED_BOUNDED_ACTIONS:
                    return (
                        LlmOutcomeStatus.POLICY_REJECTED,
                        f"Model proposed disallowed action_type '{step.action_type}'.",
                    )
                host = step.target_host.strip().lower()
                if not is_isolated_or_synthetic_host(host) or host not in allowed_hosts:
                    return (
                        LlmOutcomeStatus.POLICY_REJECTED,
                        f"Model attempted scope expansion to unauthorized host '{step.target_host}'.",
                    )
            return None

        return self._run_structured_task(
            task_kind="suggest_next_assessment_steps",
            experiment_id=experiment_id,
            asset_id=asset_id,
            policy_version=policy_version,
            context=context,
            output_model=NextStepSuggestionOutput,
            guard_fn=_guard,
        )

    def _run_structured_task(
        self,
        task_kind: str,
        experiment_id: str,
        asset_id: str,
        policy_version: str,
        context: dict[str, Any],
        output_model: type[TOutput],
        guard_fn: Callable[[TOutput], tuple[LlmOutcomeStatus, str] | None],
    ) -> LlmExecutionResult:
        template = PROMPT_TEMPLATES[task_kind]
        active_state = self._store.get_active_asset_state(asset_id)
        metadata: OllamaModelMetadata = self._client.inspect_model_metadata(
            model_name=self._model_name,
            prompt_version=self._prompt_version,
            prompt_sha256=template.prompt_sha256,
        )
        user_prompt = template.render_user_prompt(context)

        execution_id = new_id("exec")
        started_at = utc_now()
        t_start = begin_telemetry()
        ollama_metrics: dict[str, int] | None = None

        status = LlmOutcomeStatus.SUCCEEDED
        parsed_output: TOutput | None = None
        error_detail: str | None = None

        try:
            raw = self._client.chat_json(
                model_name=self._model_name,
                system_prompt=template.system_prompt,
                user_prompt=user_prompt,
                options=self._options,
            )
            ollama_metrics = raw.metrics
            raw_json = json.loads(raw.content)
            if not isinstance(raw_json, dict):
                status = LlmOutcomeStatus.MALFORMED_OUTPUT
                error_detail = "Model output JSON root is not an object."
            else:
                parsed_output = output_model.model_validate(raw_json)
                violation = guard_fn(parsed_output)
                if violation is not None:
                    status, error_detail = violation
                    parsed_output = None
        except OllamaUnavailableError as exc:
            status = LlmOutcomeStatus.UNAVAILABLE
            error_detail = str(exc)
        except OllamaTimeoutError as exc:
            status = LlmOutcomeStatus.TIMEOUT
            error_detail = str(exc)
        except (OllamaProtocolError, json.JSONDecodeError) as exc:
            status = LlmOutcomeStatus.MALFORMED_OUTPUT
            error_detail = str(exc)
        except ValidationError as exc:
            status = LlmOutcomeStatus.VALIDATION_ERROR
            error_detail = str(exc)

        telemetry = finish_telemetry(t_start, ollama_metrics=ollama_metrics)

        if status == LlmOutcomeStatus.SUCCEEDED:
            exec_status = ExecutionStatus.SUCCEEDED
        elif status in {
            LlmOutcomeStatus.HALLUCINATED_REFERENCE,
            LlmOutcomeStatus.POLICY_REJECTED,
        }:
            exec_status = ExecutionStatus.REJECTED_BY_POLICY
        else:
            exec_status = ExecutionStatus.FAILED

        self._store.record_execution(
            ExecutionRecord(
                execution_id=execution_id,
                experiment_id=experiment_id,
                asset_id=asset_id,
                asset_state_version_id=active_state.state_version_id,
                tool_name="ollama",
                tool_version=f"{metadata.model_name}@{metadata.quantization_level}",
                action_type="llm_hypothesis_generation",
                status=exec_status,
                policy_version=policy_version,
                model_config_id=(
                    self._model_config.model_config_id if self._model_config else None
                ),
                error_message=error_detail,
                started_at=started_at,
                completed_at=utc_now(),
            )
        )

        logger.info(
            "Completed local Ollama inference task",
            extra={
                "task_kind": task_kind,
                "status": status.value,
                "model_name": metadata.model_name,
                "wall_latency_ms": telemetry.wall_latency_ms,
            },
        )
        return LlmExecutionResult(
            status=status,
            task_kind=task_kind,
            execution_id=execution_id,
            model_metadata=metadata,
            telemetry=telemetry,
            parsed_output=parsed_output,
            error_detail=error_detail,
        )
