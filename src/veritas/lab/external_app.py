"""Second independent local synthetic HTTP application for Stage 16 external validation.

Simulates an isolated multi-service portal & billing/gateway API with routes,
headers, cookies, and configuration state keys distinct from SyntheticLabHttpServer.
"""

from __future__ import annotations

import html
import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any
from urllib.parse import parse_qs, urlparse

from pydantic import BaseModel, ConfigDict


EXTERNAL_ALLOWED_PATHS: frozenset[str] = frozenset(
    {
        "/api/v1/status",
        "/api/v1/profile/render",
        "/api/v1/gateway/headers",
        "/api/v1/session/issue",
        "/api/v1/billing/export",
        "/internal/metrics",
    }
)


class ExternalPortalTargetState(BaseModel):
    """Mutable configuration governing the external portal/gateway target."""

    model_config = ConfigDict(extra="forbid")

    state_label: str = "portal_v1_initial"
    billing_auth_strict: bool = False
    bio_xss_escaped: bool = False
    portal_cookie_hardened: bool = True
    gateway_csp_enabled: bool = False
    internal_metrics_exposed: bool = True
    ui_locale: str = "en-US"
    ui_banner_text: str = "Welcome to External Portal"

    def to_asset_properties(self) -> dict[str, str]:
        """Serialize portal configuration into VERITAS tracked component properties."""
        return {
            "service.billing.auth_strict": str(self.billing_auth_strict).lower(),
            "service.profile.bio_escaped": str(self.bio_xss_escaped).lower(),
            "service.session.cookie_hardened": str(self.portal_cookie_hardened).lower(),
            "service.gateway.csp_enabled": str(self.gateway_csp_enabled).lower(),
            "service.telemetry.metrics_exposed": str(self.internal_metrics_exposed).lower(),
            "ui.locale": self.ui_locale,
            "ui.banner_text": self.ui_banner_text,
        }


class _ExternalPortalHandler(BaseHTTPRequestHandler):
    server_version = "VeritasExternalPortal/1.0"

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
        return

    def _state(self) -> ExternalPortalTargetState:
        return getattr(self.server, "portal_state")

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
        if st.gateway_csp_enabled:
            self.send_header("Content-Security-Policy", "default-src 'self'")
        self.send_header("X-Portal-Locale", st.ui_locale)
        if extra_headers:
            for k, v in extra_headers:
                self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self) -> None:  # noqa: N802
        parsed = urlparse(self.path)
        st = self._state()

        if parsed.path == "/api/v1/status":
            payload = json.dumps(
                {
                    "service": "external-portal-gateway",
                    "state_label": st.state_label,
                    "locale": st.ui_locale,
                    "banner": st.ui_banner_text,
                }
            ).encode("utf-8")
            self._send_bytes(200, "application/json", payload)
            return

        if parsed.path == "/api/v1/profile/render":
            qs = parse_qs(parsed.query)
            bio = qs.get("bio", [""])[0]
            rendered = html.escape(bio) if st.bio_xss_escaped else bio
            body = (
                f"<html><body><div class='banner'>{html.escape(st.ui_banner_text)}</div>"
                f"<section class='bio'>{rendered}</section></body></html>"
            ).encode("utf-8")
            self._send_bytes(200, "text/html; charset=utf-8", body)
            return

        if parsed.path == "/api/v1/gateway/headers":
            payload = json.dumps(
                {"gateway": "edge-v1", "csp_enabled": st.gateway_csp_enabled}
            ).encode("utf-8")
            self._send_bytes(200, "application/json", payload)
            return

        if parsed.path == "/api/v1/session/issue":
            parts = ["portal_token=synthetic_ext_tok", "Path=/"]
            if st.portal_cookie_hardened:
                parts.extend(["HttpOnly", "Secure"])
            cookie_hdr = "; ".join(parts)
            payload = json.dumps({"issued": True, "locale": st.ui_locale}).encode("utf-8")
            self._send_bytes(200, "application/json", payload, [("Set-Cookie", cookie_hdr)])
            return

        if parsed.path == "/api/v1/billing/export":
            auth = self.headers.get("Authorization", "")
            if st.billing_auth_strict and auth != "Bearer PORTAL_BILLING_SECRET":
                self._send_bytes(
                    401, "application/json", json.dumps({"error": "unauthorized"}).encode("utf-8")
                )
            else:
                self._send_bytes(
                    200,
                    "application/json",
                    json.dumps({"export_rows": 2, "synthetic_billing_demo": True}).encode("utf-8"),
                )
            return

        if parsed.path == "/internal/metrics":
            if st.internal_metrics_exposed:
                payload = json.dumps(
                    {
                        "metrics": "exposed",
                        "internal_flag_demo": "SYNTHETIC_DEBUG_EXPOSED",
                        "workers": 4,
                    }
                ).encode("utf-8")
                self._send_bytes(200, "application/json", payload)
            else:
                self._send_bytes(
                    403, "application/json", json.dumps({"error": "forbidden"}).encode("utf-8")
                )
            return

        self._send_bytes(404, "application/json", json.dumps({"error": "not_found"}).encode("utf-8"))


class ExternalPortalAppServer:
    """Thread-safe loopback server wrapper for Stage 16 external validation."""

    def __init__(self, initial_state: ExternalPortalTargetState | None = None) -> None:
        self._server = ThreadingHTTPServer(("127.0.0.1", 0), _ExternalPortalHandler)
        setattr(self._server, "portal_state", initial_state or ExternalPortalTargetState())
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
    def state(self) -> ExternalPortalTargetState:
        return getattr(self._server, "portal_state")

    def update_state(self, new_state: ExternalPortalTargetState) -> None:
        setattr(self._server, "portal_state", new_state)

    def start(self) -> None:
        self._thread.start()

    def close(self) -> None:
        self._server.shutdown()
        self._server.server_close()
