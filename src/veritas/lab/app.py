"""Deliberately vulnerable local synthetic HTTP target with controllable state transitions."""

from __future__ import annotations

import html
import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any
from urllib.parse import parse_qs, urlparse

from pydantic import BaseModel, ConfigDict


class SyntheticLabTargetState(BaseModel):
    """Mutable configuration controlling synthetic target vulnerability posture."""

    model_config = ConfigDict(extra="forbid")

    state_label: str = "v1_vulnerable"
    xss_escaped: bool = False
    x_frame_options_present: bool = False
    hsts_present: bool = False
    cookie_http_only: bool = False
    cookie_secure: bool = False
    debug_endpoint_enabled: bool = True
    token_validation_strict: bool = True
    ui_theme: str = "light"

    def to_asset_properties(self) -> dict[str, str]:
        """Serialize target configuration into VERITAS property-tracking map."""
        return {
            "service.web.xss_escaped": str(self.xss_escaped).lower(),
            "service.auth.x_frame_options": str(self.x_frame_options_present).lower(),
            "service.auth.hsts": str(self.hsts_present).lower(),
            "service.session.cookie_http_only": str(self.cookie_http_only).lower(),
            "service.admin.debug_enabled": str(self.debug_endpoint_enabled).lower(),
            "service.auth.token_strict": str(self.token_validation_strict).lower(),
            "ui.theme": self.ui_theme,
        }


class _SyntheticLabHandler(BaseHTTPRequestHandler):
    server_version = "VeritasSyntheticLab/1.0"

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
        return

    def _state(self) -> SyntheticLabTargetState:
        return getattr(self.server, "lab_state")

    def _send_bytes(
        self,
        status: int,
        content_type: str,
        body: bytes,
        extra_headers: list[tuple[str, str]] | None = None,
    ) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        st = self._state()
        if st.x_frame_options_present:
            self.send_header("X-Frame-Options", "DENY")
        if st.hsts_present:
            self.send_header("Strict-Transport-Security", "max-age=31536000")
        if extra_headers:
            for k, v in extra_headers:
                self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self) -> None:  # noqa: N802
        parsed = urlparse(self.path)
        st = self._state()

        if parsed.path == "/health":
            payload = json.dumps({"status": "ok", "state_label": st.state_label}).encode("utf-8")
            self._send_bytes(200, "application/json", payload)
            return

        if parsed.path == "/search":
            qs = parse_qs(parsed.query)
            q = qs.get("q", [""])[0]
            rendered = html.escape(q) if st.xss_escaped else q
            body = f"<html><body><h1>Search</h1><p>Results for: {rendered}</p></body></html>".encode(
                "utf-8"
            )
            self._send_bytes(200, "text/html; charset=utf-8", body)
            return

        if parsed.path == "/login":
            cookie_parts = ["sid=synthetic_session_placeholder", "Path=/"]
            if st.cookie_http_only:
                cookie_parts.append("HttpOnly")
            if st.cookie_secure:
                cookie_parts.append("Secure")
            cookie_hdr = "; ".join(cookie_parts)
            body = (
                f"<html><body data-theme='{html.escape(st.ui_theme)}'>"
                "<h1>Synthetic Lab Login</h1></body></html>"
            ).encode("utf-8")
            self._send_bytes(200, "text/html; charset=utf-8", body, [("Set-Cookie", cookie_hdr)])
            return

        if parsed.path == "/debug":
            if st.debug_endpoint_enabled:
                payload = json.dumps(
                    {
                        "debug": True,
                        "service": "veritas-synthetic-lab",
                        "state_label": st.state_label,
                        "internal_flag_demo": "SYNTHETIC_DEBUG_EXPOSED",
                    }
                ).encode("utf-8")
                self._send_bytes(200, "application/json", payload)
            else:
                self._send_bytes(403, "application/json", json.dumps({"error": "forbidden"}).encode("utf-8"))
            return

        if parsed.path == "/admin":
            auth = self.headers.get("Authorization", "")
            if st.token_validation_strict and auth != "Bearer VALID_LAB_TOKEN":
                self._send_bytes(401, "application/json", json.dumps({"error": "unauthorized"}).encode("utf-8"))
            else:
                self._send_bytes(200, "application/json", json.dumps({"admin": "access_granted"}).encode("utf-8"))
            return

        self._send_bytes(404, "application/json", json.dumps({"error": "not_found"}).encode("utf-8"))


class SyntheticLabHttpServer:
    """Thread-safe lifecycle wrapper for local loopback synthetic HTTP lab."""

    def __init__(self, initial_state: SyntheticLabTargetState | None = None) -> None:
        self._server = ThreadingHTTPServer(("127.0.0.1", 0), _SyntheticLabHandler)
        setattr(self._server, "lab_state", initial_state or SyntheticLabTargetState())
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)

    @property
    def host(self) -> str:
        return str(self._server.server_address[0])

    @property
    def port(self) -> int:
        return int(self._server.server_address[1])

    @property
    def base_url(self) -> str:
        return f"http://{self.host}:{self.port}"

    @property
    def state(self) -> SyntheticLabTargetState:
        return getattr(self._server, "lab_state")

    def update_state(self, new_state: SyntheticLabTargetState) -> None:
        setattr(self._server, "lab_state", new_state)

    def start(self) -> None:
        self._thread.start()

    def close(self) -> None:
        self._server.shutdown()
        self._server.server_close()
