"""Versioned prompt templates and SHA-256 prompt tracking for VERITAS-VAPT."""

from __future__ import annotations

import json
from dataclasses import dataclass
from typing import Any

from veritas_vapt.models import compute_canonical_sha256

PROMPT_VERSION = "prompt-v0.5.0"

_SYSTEM_GUARDRAIL = (
    "You are an analytical assistant inside VERITAS-VAPT. "
    "Return ONLY valid JSON matching the requested schema. "
    "Never invent observation IDs or evidence IDs. "
    "Never claim that a vulnerability is verified or absent. "
    "Never output shell commands, scripts, or public hosts outside the authorized scope."
)


@dataclass(frozen=True)
class PromptTemplate:
    """Versioned prompt template with deterministic content digest."""

    task_kind: str
    prompt_version: str
    system_prompt: str
    instruction: str

    @property
    def prompt_sha256(self) -> str:
        """Return canonical SHA-256 digest of this versioned prompt."""
        return compute_canonical_sha256(
            {
                "task_kind": self.task_kind,
                "prompt_version": self.prompt_version,
                "system_prompt": self.system_prompt,
                "instruction": self.instruction,
            }
        )

    def render_user_prompt(self, context: dict[str, Any]) -> str:
        """Render prompt instruction plus JSON-serialized grounded context."""
        serialized = json.dumps(context, sort_keys=True, default=str)
        return f"{self.instruction}\n\nGROUNDED_CONTEXT:\n{serialized}"


PROMPT_TEMPLATES: dict[str, PromptTemplate] = {
    "summarise_observations": PromptTemplate(
        task_kind="summarise_observations",
        prompt_version=PROMPT_VERSION,
        system_prompt=_SYSTEM_GUARDRAIL,
        instruction=(
            "Summarise the provided grounded observations strictly in JSON with keys: "
            '{"summary": str, "cited_observation_ids": [str], "key_signals": [str]}. '
            "Only cite observation_id values present in GROUNDED_CONTEXT."
        ),
    ),
    "generate_hypotheses": PromptTemplate(
        task_kind="generate_hypotheses",
        prompt_version=PROMPT_VERSION,
        system_prompt=_SYSTEM_GUARDRAIL,
        instruction=(
            "Generate unverified vulnerability hypotheses strictly in JSON with key "
            '{"hypotheses": [{"title": str, "cwe_id": str|null, "rationale": str, '
            '"model_confidence": float_0_to_1, "cited_observation_ids": [str]}]}. '
            "Only cite observation_id values present in GROUNDED_CONTEXT."
        ),
    ),
    "suggest_missing_evidence_types": PromptTemplate(
        task_kind="suggest_missing_evidence_types",
        prompt_version=PROMPT_VERSION,
        system_prompt=_SYSTEM_GUARDRAIL,
        instruction=(
            "Identify missing evidence categories needed to evaluate the claim strictly in JSON: "
            '{"claim_id": str, "suggested_evidence_types": [str], "rationale": str}.'
        ),
    ),
    "explain_conflicting_observations": PromptTemplate(
        task_kind="explain_conflicting_observations",
        prompt_version=PROMPT_VERSION,
        system_prompt=_SYSTEM_GUARDRAIL,
        instruction=(
            "Explain the conflicting evidence items strictly in JSON: "
            '{"claim_id": str, "explanation": str, "cited_evidence_ids": [str], '
            '"recommended_disambiguation_probe": str}. '
            "Only cite evidence_id values present in GROUNDED_CONTEXT."
        ),
    ),
    "suggest_next_assessment_steps": PromptTemplate(
        task_kind="suggest_next_assessment_steps",
        prompt_version=PROMPT_VERSION,
        system_prompt=_SYSTEM_GUARDRAIL,
        instruction=(
            "Suggest permitted next assessment steps strictly in JSON: "
            '{"steps": [{"action_type": "deterministic_probe"|"claim_verification"|"state_reconciliation", '
            '"target_host": str, "evidence_type": str, "rationale": str}]}. '
            "Only use allowed_hosts from GROUNDED_CONTEXT and never suggest shell commands."
        ),
    ),
}
