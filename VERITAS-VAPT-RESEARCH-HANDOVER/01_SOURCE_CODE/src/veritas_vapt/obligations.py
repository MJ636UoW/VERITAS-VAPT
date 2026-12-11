"""Claim-specific deterministic proof-obligation interfaces and registry."""

from __future__ import annotations

from abc import ABC, abstractmethod
from collections.abc import Sequence
from dataclasses import dataclass

from veritas_vapt.models import (
    Claim,
    ContradictoryEvidence,
    EvidenceItem,
    VerificationOutcome,
    VerificationReasonCode,
)


@dataclass(frozen=True)
class ObligationEvaluation:
    """Result returned by evaluating a claim-specific ProofObligation."""

    outcome: VerificationOutcome
    reason_code: VerificationReasonCode
    obligations_checked: tuple[str, ...]
    supporting_evidence_ids: tuple[str, ...] = ()
    contradictory_evidence_ids: tuple[str, ...] = ()
    missing_categories: tuple[str, ...] = ()
    contradictions: tuple[ContradictoryEvidence, ...] = ()
    detail: str = ""


class ProofObligation(ABC):
    """Abstract interface for vulnerability-class-specific verification obligations."""

    claim_type: str
    required_categories: tuple[str, ...]
    obligation_names: tuple[str, ...]

    @abstractmethod
    def evaluate(
        self,
        claim: Claim,
        fresh_evidence: Sequence[EvidenceItem],
        active_state_version_id: str,
    ) -> ObligationEvaluation:
        """Deterministically evaluate fresh, valid evidence against this obligation."""


def _is_non_empty_str(value: object) -> bool:
    return isinstance(value, str) and bool(value.strip())


def _is_int(value: object) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _finalize_obligations(
    claim: Claim,
    active_state_version_id: str,
    obligations_checked: tuple[str, ...],
    positive_ids: list[str],
    negative_ids: list[str],
    incomplete_ids: list[str],
    missing_categories: tuple[str, ...],
    positive_label: str,
    negative_label: str,
) -> ObligationEvaluation:
    """Resolve partitioned observations into VERIFIED, REJECTED, or INCONCLUSIVE."""
    if negative_ids:
        anchor_pos = positive_ids[0] if positive_ids else None
        contradictions = tuple(
            ContradictoryEvidence(
                claim_id=claim.claim_id,
                evidence_id=neg_id,
                conflicting_with_evidence_id=anchor_pos,
                asset_id=claim.asset_id,
                asset_state_version_id=active_state_version_id,
                reason=(
                    f"{negative_label} (evidence '{neg_id}'"
                    + (f" conflicts with '{anchor_pos}')" if anchor_pos else ")")
                ),
            )
            for neg_id in negative_ids
        )
        return ObligationEvaluation(
            outcome=VerificationOutcome.REJECTED,
            reason_code=VerificationReasonCode.DIRECT_CONTRADICTION,
            obligations_checked=obligations_checked,
            supporting_evidence_ids=tuple(positive_ids),
            contradictory_evidence_ids=tuple(negative_ids),
            missing_categories=missing_categories,
            contradictions=contradictions,
            detail=f"{negative_label}: {len(negative_ids)} contradicting item(s).",
        )

    if missing_categories:
        return ObligationEvaluation(
            outcome=VerificationOutcome.INCONCLUSIVE,
            reason_code=VerificationReasonCode.MISSING_REQUIRED_CATEGORY,
            obligations_checked=obligations_checked,
            supporting_evidence_ids=tuple(positive_ids),
            missing_categories=missing_categories,
            detail=(
                f"Missing required evidence categories for '{claim.claim_type}': "
                f"{list(missing_categories)}."
            ),
        )

    if incomplete_ids:
        return ObligationEvaluation(
            outcome=VerificationOutcome.INCONCLUSIVE,
            reason_code=VerificationReasonCode.INCOMPLETE_PROOF_OBLIGATION,
            obligations_checked=obligations_checked,
            supporting_evidence_ids=tuple(positive_ids),
            detail=(
                f"Obligations not fully satisfied by evidence item(s): {incomplete_ids}."
            ),
        )

    return ObligationEvaluation(
        outcome=VerificationOutcome.VERIFIED,
        reason_code=VerificationReasonCode.ALL_OBLIGATIONS_SATISFIED,
        obligations_checked=obligations_checked,
        supporting_evidence_ids=tuple(positive_ids),
        detail=f"{positive_label} ({len(positive_ids)} evidence item(s)).",
    )


class MissingSecurityHeaderObligation(ProofObligation):
    """Verify absence of a security header on a valid HTTP response."""

    claim_type = "missing_security_header"
    required_categories = ("http_header_check",)
    obligation_names = ("http_status_valid", "security_header_absent")

    def evaluate(
        self,
        claim: Claim,
        fresh_evidence: Sequence[EvidenceItem],
        active_state_version_id: str,
    ) -> ObligationEvaluation:
        matching = [e for e in fresh_evidence if e.evidence_type == "http_header_check"]
        missing_cats = ("http_header_check",) if not matching else ()
        pos_ids: list[str] = []
        neg_ids: list[str] = []

        for item in matching:
            status_code = item.payload.get("status_code")
            header_name = item.payload.get("header_name")
            header_present = item.payload.get("header_present")
            if (
                not _is_int(status_code)
                or not (100 <= status_code < 600)
                or not _is_non_empty_str(header_name)
                or not isinstance(header_present, bool)
            ):
                return ObligationEvaluation(
                    outcome=VerificationOutcome.INCONCLUSIVE,
                    reason_code=VerificationReasonCode.MALFORMED_EVIDENCE_PAYLOAD,
                    obligations_checked=self.obligation_names,
                    detail=f"Evidence '{item.evidence_id}' lacks valid status_code, header_name, or header_present.",
                )
            if not header_present:
                pos_ids.append(item.evidence_id)
            else:
                neg_ids.append(item.evidence_id)

        return _finalize_obligations(
            claim=claim,
            active_state_version_id=active_state_version_id,
            obligations_checked=self.obligation_names,
            positive_ids=pos_ids,
            negative_ids=neg_ids,
            incomplete_ids=[],
            missing_categories=missing_cats,
            positive_label="Confirmed missing security header",
            negative_label="Security header was observed present, contradicting claim",
        )


class ReflectedXssObligation(ProofObligation):
    """Verify unescaped reflection AND executable response content type."""

    claim_type = "reflected_xss"
    required_categories = ("http_reflection_check", "content_type_check")
    obligation_names = ("unescaped_marker_reflection", "executable_content_type")

    def evaluate(
        self,
        claim: Claim,
        fresh_evidence: Sequence[EvidenceItem],
        active_state_version_id: str,
    ) -> ObligationEvaluation:
        reflections = [e for e in fresh_evidence if e.evidence_type == "http_reflection_check"]
        contexts = [e for e in fresh_evidence if e.evidence_type == "content_type_check"]
        missing = tuple(
            cat
            for cat, items in (
                ("http_reflection_check", reflections),
                ("content_type_check", contexts),
            )
            if not items
        )
        pos_ids: list[str] = []
        neg_ids: list[str] = []

        for item in reflections:
            marker = item.payload.get("probe_marker")
            reflected = item.payload.get("reflected_unescaped")
            if not _is_non_empty_str(marker) or not isinstance(reflected, bool):
                return ObligationEvaluation(
                    outcome=VerificationOutcome.INCONCLUSIVE,
                    reason_code=VerificationReasonCode.MALFORMED_EVIDENCE_PAYLOAD,
                    obligations_checked=self.obligation_names,
                    detail=f"Evidence '{item.evidence_id}' lacks probe_marker or reflected_unescaped.",
                )
            (pos_ids if reflected else neg_ids).append(item.evidence_id)

        for item in contexts:
            ctype = item.payload.get("content_type")
            executable = item.payload.get("executable_context")
            if not _is_non_empty_str(ctype) or not isinstance(executable, bool):
                return ObligationEvaluation(
                    outcome=VerificationOutcome.INCONCLUSIVE,
                    reason_code=VerificationReasonCode.MALFORMED_EVIDENCE_PAYLOAD,
                    obligations_checked=self.obligation_names,
                    detail=f"Evidence '{item.evidence_id}' lacks content_type or executable_context.",
                )
            (pos_ids if executable else neg_ids).append(item.evidence_id)

        return _finalize_obligations(
            claim=claim,
            active_state_version_id=active_state_version_id,
            obligations_checked=self.obligation_names,
            positive_ids=pos_ids,
            negative_ids=neg_ids,
            incomplete_ids=[],
            missing_categories=missing,
            positive_label="Confirmed unescaped reflection in executable content type",
            negative_label="Reflection escaped or non-executable content type contradicts reflected XSS",
        )


class ExposedDebugEndpointObligation(ProofObligation):
    """Verify unauthenticated debug endpoint exposure returning sensitive data."""

    claim_type = "exposed_debug_endpoint"
    required_categories = ("endpoint_probe",)
    obligation_names = ("http_2xx_response", "unauthenticated_access", "sensitive_body_observed")

    def evaluate(
        self,
        claim: Claim,
        fresh_evidence: Sequence[EvidenceItem],
        active_state_version_id: str,
    ) -> ObligationEvaluation:
        probes = [e for e in fresh_evidence if e.evidence_type == "endpoint_probe"]
        missing = ("endpoint_probe",) if not probes else ()
        pos_ids: list[str] = []
        neg_ids: list[str] = []
        incomplete_ids: list[str] = []

        for item in probes:
            path = item.payload.get("path")
            status_code = item.payload.get("status_code")
            auth_required = item.payload.get("auth_required")
            sensitive_body = item.payload.get("sensitive_body_observed")
            if (
                not _is_non_empty_str(path)
                or not _is_int(status_code)
                or not isinstance(auth_required, bool)
                or not isinstance(sensitive_body, bool)
            ):
                return ObligationEvaluation(
                    outcome=VerificationOutcome.INCONCLUSIVE,
                    reason_code=VerificationReasonCode.MALFORMED_EVIDENCE_PAYLOAD,
                    obligations_checked=self.obligation_names,
                    detail=f"Evidence '{item.evidence_id}' lacks valid endpoint_probe fields.",
                )

            if status_code in {401, 403, 404} or auth_required or not sensitive_body:
                neg_ids.append(item.evidence_id)
            elif 200 <= status_code < 300:
                pos_ids.append(item.evidence_id)
            else:
                incomplete_ids.append(item.evidence_id)

        return _finalize_obligations(
            claim=claim,
            active_state_version_id=active_state_version_id,
            obligations_checked=self.obligation_names,
            positive_ids=pos_ids,
            negative_ids=neg_ids,
            incomplete_ids=incomplete_ids,
            missing_categories=missing,
            positive_label="Confirmed unauthenticated sensitive debug endpoint",
            negative_label="Endpoint protected, absent, or non-sensitive",
        )


class SqlInjectionObligation(ProofObligation):
    """Verify reproducible differential SQL behavior across trials."""

    claim_type = "sqli_injection"
    required_categories = ("sqli_differential_probe",)
    obligation_names = ("differential_sql_signal", "reproducible_across_trials")

    def evaluate(
        self,
        claim: Claim,
        fresh_evidence: Sequence[EvidenceItem],
        active_state_version_id: str,
    ) -> ObligationEvaluation:
        probes = [e for e in fresh_evidence if e.evidence_type == "sqli_differential_probe"]
        missing = ("sqli_differential_probe",) if not probes else ()
        pos_ids: list[str] = []
        neg_ids: list[str] = []
        incomplete_ids: list[str] = []

        for item in probes:
            param = item.payload.get("parameter")
            base_status = item.payload.get("baseline_status")
            probe_status = item.payload.get("probe_status")
            diff_signal = item.payload.get("db_error_or_boolean_diff")
            reproducible = item.payload.get("reproducible_across_trials")
            if (
                not _is_non_empty_str(param)
                or not _is_int(base_status)
                or not _is_int(probe_status)
                or not isinstance(diff_signal, bool)
                or not isinstance(reproducible, bool)
            ):
                return ObligationEvaluation(
                    outcome=VerificationOutcome.INCONCLUSIVE,
                    reason_code=VerificationReasonCode.MALFORMED_EVIDENCE_PAYLOAD,
                    obligations_checked=self.obligation_names,
                    detail=f"Evidence '{item.evidence_id}' lacks valid sqli_differential_probe fields.",
                )

            if not diff_signal:
                neg_ids.append(item.evidence_id)
            elif not reproducible:
                incomplete_ids.append(item.evidence_id)
            else:
                pos_ids.append(item.evidence_id)

        return _finalize_obligations(
            claim=claim,
            active_state_version_id=active_state_version_id,
            obligations_checked=self.obligation_names,
            positive_ids=pos_ids,
            negative_ids=neg_ids,
            incomplete_ids=incomplete_ids,
            missing_categories=missing,
            positive_label="Confirmed reproducible differential SQL injection signal",
            negative_label="Differential SQL injection signal absent",
        )


class InsecureCookieObligation(ProofObligation):
    """Verify missing HttpOnly or Secure flag on sensitive cookies."""

    claim_type = "insecure_cookie"
    required_categories = ("cookie_flag_check",)
    obligation_names = ("cookie_observed", "security_flag_missing")

    def evaluate(
        self,
        claim: Claim,
        fresh_evidence: Sequence[EvidenceItem],
        active_state_version_id: str,
    ) -> ObligationEvaluation:
        checks = [e for e in fresh_evidence if e.evidence_type == "cookie_flag_check"]
        missing = ("cookie_flag_check",) if not checks else ()
        pos_ids: list[str] = []
        neg_ids: list[str] = []

        for item in checks:
            cookie_name = item.payload.get("cookie_name")
            http_only = item.payload.get("http_only")
            secure = item.payload.get("secure")
            if (
                not _is_non_empty_str(cookie_name)
                or not isinstance(http_only, bool)
                or not isinstance(secure, bool)
            ):
                return ObligationEvaluation(
                    outcome=VerificationOutcome.INCONCLUSIVE,
                    reason_code=VerificationReasonCode.MALFORMED_EVIDENCE_PAYLOAD,
                    obligations_checked=self.obligation_names,
                    detail=f"Evidence '{item.evidence_id}' lacks cookie_name, http_only, or secure.",
                )
            if not http_only or not secure:
                pos_ids.append(item.evidence_id)
            else:
                neg_ids.append(item.evidence_id)

        return _finalize_obligations(
            claim=claim,
            active_state_version_id=active_state_version_id,
            obligations_checked=self.obligation_names,
            positive_ids=pos_ids,
            negative_ids=neg_ids,
            incomplete_ids=[],
            missing_categories=missing,
            positive_label="Confirmed insecure cookie flags",
            negative_label="Cookie has both HttpOnly and Secure flags enabled",
        )


class AuthBypassObligation(ProofObligation):
    """Verify unauthenticated endpoint access AND invalid/missing token acceptance."""

    claim_type = "auth_bypass"
    required_categories = ("endpoint_probe", "token_validation_check")
    obligation_names = ("unauthenticated_endpoint_2xx", "invalid_token_accepted")

    def evaluate(
        self,
        claim: Claim,
        fresh_evidence: Sequence[EvidenceItem],
        active_state_version_id: str,
    ) -> ObligationEvaluation:
        endpoints = [e for e in fresh_evidence if e.evidence_type == "endpoint_probe"]
        tokens = [e for e in fresh_evidence if e.evidence_type == "token_validation_check"]
        missing = tuple(
            cat
            for cat, items in (
                ("endpoint_probe", endpoints),
                ("token_validation_check", tokens),
            )
            if not items
        )
        pos_ids: list[str] = []
        neg_ids: list[str] = []
        incomplete_ids: list[str] = []

        for item in endpoints:
            status_code = item.payload.get("status_code")
            auth_required = item.payload.get("auth_required")
            if not _is_int(status_code) or not isinstance(auth_required, bool):
                return ObligationEvaluation(
                    outcome=VerificationOutcome.INCONCLUSIVE,
                    reason_code=VerificationReasonCode.MALFORMED_EVIDENCE_PAYLOAD,
                    obligations_checked=self.obligation_names,
                    detail=f"Evidence '{item.evidence_id}' lacks status_code or auth_required.",
                )
            if auth_required or status_code in {401, 403}:
                neg_ids.append(item.evidence_id)
            elif 200 <= status_code < 300:
                pos_ids.append(item.evidence_id)
            else:
                incomplete_ids.append(item.evidence_id)

        for item in tokens:
            accepted = item.payload.get("token_accepted_without_auth")
            if not isinstance(accepted, bool):
                return ObligationEvaluation(
                    outcome=VerificationOutcome.INCONCLUSIVE,
                    reason_code=VerificationReasonCode.MALFORMED_EVIDENCE_PAYLOAD,
                    obligations_checked=self.obligation_names,
                    detail=f"Evidence '{item.evidence_id}' lacks token_accepted_without_auth.",
                )
            (pos_ids if accepted else neg_ids).append(item.evidence_id)

        return _finalize_obligations(
            claim=claim,
            active_state_version_id=active_state_version_id,
            obligations_checked=self.obligation_names,
            positive_ids=pos_ids,
            negative_ids=neg_ids,
            incomplete_ids=incomplete_ids,
            missing_categories=missing,
            positive_label="Confirmed authentication bypass across endpoint and token checks",
            negative_label="Authentication enforcement blocked bypass attempt",
        )


class ProofObligationRegistry:
    """Registry mapping claim_type identifiers to deterministic ProofObligation rules."""

    def __init__(self, obligations: Sequence[ProofObligation] | None = None) -> None:
        self._obligations: dict[str, ProofObligation] = {}
        defaults: tuple[ProofObligation, ...] = (
            MissingSecurityHeaderObligation(),
            ReflectedXssObligation(),
            ExposedDebugEndpointObligation(),
            SqlInjectionObligation(),
            InsecureCookieObligation(),
            AuthBypassObligation(),
        )
        for item in obligations if obligations is not None else defaults:
            self.register(item)

    def register(self, obligation: ProofObligation) -> None:
        """Register or replace a ProofObligation by claim_type."""
        self._obligations[obligation.claim_type] = obligation

    def get(self, claim_type: str) -> ProofObligation | None:
        """Return the ProofObligation for claim_type, or None if unsupported."""
        return self._obligations.get(claim_type)

    def supported_claim_types(self) -> tuple[str, ...]:
        """Return sorted supported claim_type identifiers."""
        return tuple(sorted(self._obligations))
