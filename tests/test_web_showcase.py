"""Unit and integration tests for the localhost VERITAS-VAPT research web showcase."""

from __future__ import annotations

import json
import threading
import urllib.error
import urllib.request
from pathlib import Path

import pytest

from veritas.web import create_web_server


def test_web_server_rejects_public_bind_hosts() -> None:
    for bad_host in ("0.0.0.0", "192.168.1.5", "example.com"):
        with pytest.raises(ValueError, match="non-loopback"):
            create_web_server(host=bad_host, port=0)


def test_web_showcase_api_endpoints_and_path_guards() -> None:
    root = Path(__file__).resolve().parents[1]
    server = create_web_server(host="127.0.0.1", port=0, root_dir=root)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))

    try:
        base = f"http://127.0.0.1:{port}"
        with opener.open(f"{base}/") as resp:
            assert resp.status == 200
            html = resp.read().decode("utf-8")
            assert "VERITAS-VAPT Research Showcase" in html

        with opener.open(f"{base}/api/overview") as resp:
            ov = json.loads(resp.read().decode("utf-8"))
            assert ov["research_version"] == "v0.4-final-validation"
            assert ov["cumulative_ablation_runs"] == 1018
            assert ov["config_f_summary"]["total_llm_calls"] == 0
            assert ov["mutillidae_summary"]["matched"] == 7
            assert ov["mutillidae_summary"]["total"] == 8

        with opener.open(f"{base}/api/baselines") as resp:
            bl = json.loads(resp.read().decode("utf-8"))
            assert len(bl["fair_comparison"]) >= 16
            assert len(bl["e_vs_f"]) == 10

        with opener.open(f"{base}/api/figures") as resp:
            figs = json.loads(resp.read().decode("utf-8"))
            assert len(figs) == 17

        with opener.open(f"{base}/api/table?name=table_04_primary_results.csv") as resp:
            tbl = json.loads(resp.read().decode("utf-8"))
            assert len(tbl["rows"]) == 6

        with opener.open(f"{base}/api/overview.json") as resp:
            ov_json = json.loads(resp.read().decode("utf-8"))
            assert ov_json["research_version"] == "v0.4-final-validation"

        with opener.open(f"{base}/api/tables/table_04_primary_results.csv.json") as resp:
            tbl_json = json.loads(resp.read().decode("utf-8"))
            assert len(tbl_json["rows"]) == 6

        with opener.open(f"{base}/figures/png/fig01_architecture.png") as resp:
            png = resp.read()
            assert resp.status == 200
            assert png.startswith(b"\x89PNG")

        # Verify path traversal is strictly blocked
        with pytest.raises(urllib.error.HTTPError) as exc:
            opener.open(f"{base}/static/../../pyproject.toml")
        assert exc.value.code == 403

        with pytest.raises(urllib.error.HTTPError) as exc2:
            opener.open(f"{base}/api/table?name=../../pyproject.toml")
        assert exc2.value.code == 404
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)


def test_build_netlify_site_exports_complete_static_bundle(tmp_path: Path) -> None:
    import sys

    root = Path(__file__).resolve().parents[1]
    sys.path.insert(0, str(root / "scripts"))
    from build_netlify_site import build_site  # noqa: E402

    out_site = tmp_path / "site"
    counts = build_site(root_dir=root, out_dir=out_site)
    assert counts["api_files"] == 9
    assert counts["table_files"] == 15
    assert counts["png_files"] == 17
    assert counts["pdf_files"] == 17
    assert (out_site / "index.html").is_file()
    assert (out_site / "static" / "app.js").is_file()
    assert (out_site / "api" / "overview.json").is_file()
    assert (out_site / "api" / "tables" / "table_04_primary_results.csv.json").is_file()
    assert (out_site / "figures" / "png" / "fig01_architecture.png").is_file()
    assert (out_site / "figures" / "pdf" / "fig01_architecture.pdf").is_file()
