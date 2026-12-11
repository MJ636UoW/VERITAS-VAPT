"""Explicit, deterministic dependency and state-reconciliation rules."""

from __future__ import annotations

from collections.abc import Mapping, Sequence

from veritas.state.models import (
    DependencyMatchMode,
    EvidenceClaimDependency,
    PropertyDependency,
    PropertyDiff,
    PropertyDiffType,
    StateChangeKind,
)
from veritas_vapt.models import Claim, ClaimStatus, EvidenceItem, EvidenceStatus

_ASSET_IDENTITY_KEYS = frozenset({"host", "port", "service_name", "asset_identity"})


def is_asset_identity_key(key: str) -> bool:
    """Return True if a state property key represents asset identity metadata."""
    return key.startswith("asset.") or key in _ASSET_IDENTITY_KEYS


def is_service_version_key(key: str) -> bool:
    """Return True if a state property key represents a service or component version."""
    return (
        key == "version"
        or key.endswith(".version")
        or key.startswith("version.")
        or ".version." in key
    )


def compute_property_diffs(
    old_properties: Mapping[str, str],
    new_properties: Mapping[str, str],
) -> tuple[PropertyDiff, ...]:
    """Compute sorted deterministic property diffs between two state mappings."""
    diffs: list[PropertyDiff] = []
    for key in sorted(set(old_properties) | set(new_properties)):
        old_val = old_properties.get(key)
        new_val = new_properties.get(key)
        if old_val == new_val:
            continue
        if old_val is None:
            diff_type = PropertyDiffType.ADDED
        elif new_val is None:
            diff_type = PropertyDiffType.REMOVED
        else:
            diff_type = PropertyDiffType.MODIFIED
        diffs.append(
            PropertyDiff(
                property_key=key,
                old_value=old_val,
                new_value=new_val,
                diff_type=diff_type,
            )
        )
    return tuple(diffs)


def classify_state_change(diffs: Sequence[PropertyDiff]) -> StateChangeKind:
    """Classify a set of PropertyDiff items into a deterministic StateChangeKind."""
    if not diffs:
        return StateChangeKind.NO_CHANGE

    kinds: set[StateChangeKind] = set()
    for diff in diffs:
        if is_asset_identity_key(diff.property_key):
            kinds.add(StateChangeKind.ASSET_IDENTITY_CHANGE)
        elif is_service_version_key(diff.property_key):
            kinds.add(StateChangeKind.SERVICE_VERSION_CHANGE)
        else:
            kinds.add(StateChangeKind.CONFIGURATION_CHANGE)

    if len(kinds) == 1:
        return next(iter(kinds))
    return StateChangeKind.MIXED_CHANGE


def dependency_matches_diff(dep: PropertyDependency, diff: PropertyDiff) -> bool:
    """Return True if an observation's PropertyDependency is affected by a PropertyDiff."""
    if is_asset_identity_key(diff.property_key):
        return True
    if dep.match_mode == DependencyMatchMode.ASSET_IDENTITY:
        return False
    if dep.match_mode == DependencyMatchMode.EXACT:
        return diff.property_key == dep.property_pattern
    if dep.match_mode == DependencyMatchMode.PREFIX:
        return diff.property_key.startswith(dep.property_pattern)
    return False


def identify_affected_evidence(
    valid_evidence: Sequence[EvidenceItem],
    evidence_deps_by_id: Mapping[str, Sequence[PropertyDependency]],
    diffs: Sequence[PropertyDiff],
) -> tuple[tuple[str, ...], dict[str, tuple[str, ...]]]:
    """Identify VALID evidence items affected by property diffs using explicit rules."""
    if not diffs:
        return (), {}

    affected_ids: list[str] = []
    matched_keys_by_ev: dict[str, tuple[str, ...]] = {}

    for item in valid_evidence:
        if item.status != EvidenceStatus.VALID:
            continue

        explicit_deps = evidence_deps_by_id.get(item.evidence_id, ())
        if explicit_deps:
            matched = tuple(
                sorted(
                    {
                        diff.property_key
                        for diff in diffs
                        if any(dependency_matches_diff(dep, diff) for dep in explicit_deps)
                    }
                )
            )
        elif item.component is not None:
            comp_dep = PropertyDependency(
                property_pattern=item.component,
                match_mode=DependencyMatchMode.EXACT,
            )
            matched = tuple(
                sorted(
                    {
                        diff.property_key
                        for diff in diffs
                        if dependency_matches_diff(comp_dep, diff)
                    }
                )
            )
        else:
            # Unscoped evidence conservatively depends on any changed target property.
            matched = tuple(sorted({diff.property_key for diff in diffs}))

        if matched:
            affected_ids.append(item.evidence_id)
            matched_keys_by_ev[item.evidence_id] = matched

    return tuple(affected_ids), matched_keys_by_ev


def identify_affected_claims(
    claims: Sequence[Claim],
    claim_deps_by_id: Mapping[str, Sequence[EvidenceClaimDependency]],
    affected_evidence_ids: Sequence[str],
    matched_keys_by_evidence: Mapping[str, Sequence[str]],
    diffs: Sequence[PropertyDiff],
) -> tuple[tuple[str, ...], dict[str, tuple[str, ...]]]:
    """Identify VERIFIED claims invalidated by affected evidence or direct property diffs."""
    if not diffs:
        return (), {}

    affected_ev_set = set(affected_evidence_ids)
    invalidated_claim_ids: list[str] = []
    affected_keys_by_claim: dict[str, tuple[str, ...]] = {}

    for claim in claims:
        if claim.verification_status != ClaimStatus.VERIFIED:
            continue

        explicit_links = claim_deps_by_id.get(claim.claim_id, ())
        linked_ev_ids = set(claim.supporting_evidence_ids) | {
            link.evidence_id for link in explicit_links
        }
        hit_ev_ids = linked_ev_ids & affected_ev_set

        keys: set[str] = set()
        for ev_id in hit_ev_ids:
            keys.update(matched_keys_by_evidence.get(ev_id, ()))

        for link in explicit_links:
            for pattern in link.property_patterns:
                dep = PropertyDependency(
                    property_pattern=pattern,
                    match_mode=(
                        DependencyMatchMode.PREFIX
                        if pattern.endswith(".")
                        else DependencyMatchMode.EXACT
                    ),
                )
                for diff in diffs:
                    if dependency_matches_diff(dep, diff):
                        keys.add(diff.property_key)

        if claim.component is not None:
            comp_dep = PropertyDependency(
                property_pattern=claim.component,
                match_mode=DependencyMatchMode.EXACT,
            )
            for diff in diffs:
                if dependency_matches_diff(comp_dep, diff):
                    keys.add(diff.property_key)
        elif not linked_ev_ids:
            keys.update(diff.property_key for diff in diffs)

        if hit_ev_ids or keys:
            invalidated_claim_ids.append(claim.claim_id)
            affected_keys_by_claim[claim.claim_id] = tuple(sorted(keys))

    return tuple(invalidated_claim_ids), affected_keys_by_claim
