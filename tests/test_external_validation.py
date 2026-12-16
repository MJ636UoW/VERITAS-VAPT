"""Tests for Stage 16 external validation suite and ExternalPortalAppServer."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from veritas.bench.models import FORBIDDEN_AGENT_KEYS
from veritas.lab import ExternalPortalAppServer, ExternalPortalTargetState

import sys
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
from run_external_validation import _load_manifests_leakage_free, run_external_validation  # noqa: E402


def test_external_validation_manifests_are_isolated_and_leakage_blocked(tmp_path: Path) -> None:
    root = Path(__file__).resolve().parents[1]
    manifests_dir = root / "benchmarks" / "external_validation_v3" / "manifests"
    manifests = _load_manifests_leakage_free(manifests_dir)
    assert len(manifests) == 8
    for item in manifests:
        assert not (set(item.keys()) & FORBIDDEN_AGENT_KEYS)

    # Injecting ground truth into a manifest copy must raise ValueError
    poisoned_dir = tmp_path / "manifests"
    poisoned_dir.mkdir()
    sample = json.loads((manifests_dir / "EXT-01.json").read_text(encoding="utf-8"))
    sample["expected_final_status"] = "VERIFIED"
    (poisoned_dir / "EXT-01.json").write_text(json.dumps(sample), encoding="utf-8")
    with pytest.raises(ValueError):
        _load_manifests_leakage_free(poisoned_dir)


def test_external_validation_runs_end_to_end_on_portal_server(tmp_path: Path) -> None:
    root = Path(__file__).resolve().parents[1]
    report = run_external_validation(
        suite_dir=root / "benchmarks" / "external_validation_v3",
        output_dir=tmp_path / "ext_out",
        use_live_llm=False,
    )
    assert report["total_scenarios"] == 8
    assert report["veritas_passed"] == 8
    assert report["veritas_pass_rate"] == 1.0
    assert report["veritas_unsupported_claims"] == 0
    assert report["baseline_passed"] == 2
    assert report["baseline_unsupported_claims"] == 6


def test_external_portal_state_properties_distinct_from_synthetic_lab() -> None:
    st = ExternalPortalTargetState(ui_locale="de-DE", gateway_csp_enabled=True)
    props = st.to_asset_properties()
    assert props["ui.locale"] == "de-DE"
    assert props["service.gateway.csp_enabled"] == "true"
    srv = ExternalPortalAppServer(st)
    srv.start()
    try:
        assert srv.host == "127.0.0.1"
        assert srv.port > 0
    finally:
        srv.close()
