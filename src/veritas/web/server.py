"""Localhost-only HTTP server for the VERITAS-VAPT research showcase."""

from __future__ import annotations

import json
import mimetypes
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlparse

from veritas.web.data_loader import ResearchArtifactRepository


_ALLOWED_BIND_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})
_STATIC_DIR = Path(__file__).resolve().parent / "static"


class VeritasWebShowcaseServer(ThreadingHTTPServer):
    """Thread-safe local HTTP server serving read-only VERITAS-VAPT artifacts."""

    allow_reuse_address = True

    def __init__(
        self,
        host: str = "127.0.0.1",
        port: int = 8050,
        root_dir: Path | str | None = None,
    ) -> None:
        normalized = host.strip().lower()
        if normalized not in _ALLOWED_BIND_HOSTS:
            raise ValueError(
                f"Refusing non-loopback bind host '{host}'; allowed={sorted(_ALLOWED_BIND_HOSTS)}."
            )
        self.repo = ResearchArtifactRepository(root_dir=root_dir)
        super().__init__((host, port), _ShowcaseHandler)


class _ShowcaseHandler(BaseHTTPRequestHandler):
    server_version = "VeritasShowcase/1.0"

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
        return

    def _send_json(self, status: int, payload: Any) -> None:
        raw = json.dumps(payload, indent=2).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(raw)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(raw)

    def _send_file(self, base_dir: Path, rel_name: str, default_mime: str) -> None:
        if ".." in rel_name or "\\" in rel_name or rel_name.startswith("/"):
            self._send_json(403, {"error": "forbidden_path"})
            return
        safe_base = base_dir.resolve()
        target = (safe_base / rel_name).resolve()
        if target != safe_base and safe_base not in target.parents:
            self._send_json(403, {"error": "path_traversal_blocked"})
            return
        if not target.is_file():
            self._send_json(404, {"error": "not_found"})
            return
        ctype, _ = mimetypes.guess_type(str(target))
        data = target.read_bytes()
        self.send_response(200)
        self.send_header("Content-Type", ctype or default_mime)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self) -> None:  # noqa: N802
        parsed = urlparse(self.path)
        path = parsed.path
        repo: ResearchArtifactRepository = self.server.repo  # type: ignore[attr-defined]

        if path == "/" or path == "/index.html":
            self._send_file(_STATIC_DIR, "index.html", "text/html; charset=utf-8")
            return
        if path.startswith("/static/"):
            self._send_file(_STATIC_DIR, path.removeprefix("/static/"), "text/plain; charset=utf-8")
            return
        if path.startswith("/figures/png/"):
            png_dir = repo.root / "experiments/v4/publication/figures/png"
            self._send_file(png_dir, path.removeprefix("/figures/png/"), "image/png")
            return
        if path.startswith("/figures/pdf/"):
            pdf_dir = repo.root / "experiments/v4/publication/figures/pdf"
            self._send_file(pdf_dir, path.removeprefix("/figures/pdf/"), "application/pdf")
            return

        if path in {"/api/overview", "/api/overview.json"}:
            self._send_json(200, repo.get_overview())
        elif path in {"/api/baselines", "/api/baselines.json"}:
            self._send_json(200, repo.get_baselines())
        elif path in {"/api/statistics", "/api/statistics.json"}:
            self._send_json(200, repo.get_statistics())
        elif path in {"/api/state-recovery", "/api/state-recovery.json"}:
            self._send_json(200, repo.get_state_and_recovery())
        elif path in {"/api/heldout", "/api/heldout.json"}:
            self._send_json(200, repo.get_heldout())
        elif path in {"/api/llm-telemetry", "/api/llm-telemetry.json"}:
            self._send_json(200, repo.get_llm_telemetry())
        elif path in {"/api/claims", "/api/claims.json"}:
            self._send_json(200, repo.get_claims())
        elif path in {"/api/tables", "/api/tables.json"}:
            self._send_json(200, repo.list_tables())
        elif path.startswith("/api/tables/") and path.endswith(".json"):
            rel_tbl = path.removeprefix("/api/tables/").removesuffix(".json")
            tbl = repo.get_table(rel_tbl)
            if tbl is None:
                self._send_json(404, {"error": "table_not_found"})
            else:
                self._send_json(200, tbl)
        elif path == "/api/table":
            q = parse_qs(parsed.query)
            name = (q.get("name") or [""])[0]
            tbl = repo.get_table(name)
            if tbl is None:
                self._send_json(404, {"error": "table_not_found"})
            else:
                self._send_json(200, tbl)
        elif path in {"/api/figures", "/api/figures.json"}:
            self._send_json(200, repo.list_figures())
        else:
            self._send_json(404, {"error": "unknown_endpoint"})


def create_web_server(
    host: str = "127.0.0.1",
    port: int = 8050,
    root_dir: Path | str | None = None,
) -> VeritasWebShowcaseServer:
    """Instantiate a configured localhost VERITAS-VAPT web showcase server."""
    return VeritasWebShowcaseServer(host=host, port=port, root_dir=root_dir)
