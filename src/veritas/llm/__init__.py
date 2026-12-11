"""Local Ollama LLM integration and telemetry for VERITAS-VAPT."""

from veritas.llm.assistant import VeritasOllamaAssistant
from veritas.llm.client import (
    OllamaClient,
    OllamaProtocolError,
    OllamaRawResponse,
    OllamaTimeoutError,
    OllamaUnavailableError,
)
from veritas.llm.models import (
    ConflictExplanationOutput,
    GeneratedHypothesisDraft,
    HardwareTelemetry,
    HypothesisBatchOutput,
    LlmExecutionResult,
    LlmOutcomeStatus,
    MissingEvidenceSuggestionOutput,
    NextStepSuggestionOutput,
    ObservationSummaryOutput,
    OllamaModelMetadata,
    SuggestedAssessmentStep,
)
from veritas.llm.prompts import PROMPT_TEMPLATES, PROMPT_VERSION, PromptTemplate
from veritas.llm.telemetry import GpuSnapshot, get_host_hardware_summary, query_nvidia_gpu

__all__ = [
    "ConflictExplanationOutput",
    "GeneratedHypothesisDraft",
    "GpuSnapshot",
    "HardwareTelemetry",
    "HypothesisBatchOutput",
    "LlmExecutionResult",
    "LlmOutcomeStatus",
    "MissingEvidenceSuggestionOutput",
    "NextStepSuggestionOutput",
    "ObservationSummaryOutput",
    "OllamaClient",
    "OllamaModelMetadata",
    "OllamaProtocolError",
    "OllamaRawResponse",
    "OllamaTimeoutError",
    "OllamaUnavailableError",
    "PROMPT_TEMPLATES",
    "PROMPT_VERSION",
    "PromptTemplate",
    "SuggestedAssessmentStep",
    "VeritasOllamaAssistant",
    "get_host_hardware_summary",
    "query_nvidia_gpu",
]
