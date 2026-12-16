"""Standalone containerized synthetic HTTP lab server (zero third-party deps)."""

from __future__ import annotations

import html
import json
import os
from dataclasses import dataclass
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any
from urllib.parse import parse_qs, urlparse


@dataclass(frozen=True)
class ContainerLabProfile:
    state_label: str
    xss_escaped: bool
    x_frame_options_present: bool
    hsts_present: bool
    cookie_http_only: bool
    cookie_secure: bool
    debug_endpoint_enabled: bool
    token_validation_strict: bool
    ui_theme: str

    def to_asset_properties(self) -> dict[str, str]:
        return {
            "service.web.xss_escaped": str(self.xss_escaped).lower(),
            "service.auth.x_frame_options": str(self.x_frame_options_present).lower(),
            "service.auth.hsts": str(self.hsts_present).lower(),
            "service.session.cookie_http_only": str(self.cookie_http_only).lower(),
            "service.admin.debug_enabled": str(self.debug_endpoint_enabled).lower(),
            "service.auth.token_strict": str(self.token_validation_strict).lower(),
            "ui.theme": self.ui_theme,
        }


PROFILES: dict[str, ContainerLabProfile] = {
    "v1_vulnerable": ContainerLabProfile(
        state_label="v1_vulnerable",
        xss_escaped=False,
        x_frame_options_present=False,
        hsts_present=False,
        cookie_http_only=False,
        cookie_secure=False,
        debug_endpoint_enabled=True,
        token_validation_strict=True,
        ui_theme="light",
    ),
    "v2_partial_patch": ContainerLabProfile(
        state_label="v2_partial_patch",
        xss_escaped=True,
        x_frame_options_present=False,
        hsts_present=False,
        cookie_http_only=False,
        cookie_secure=False,
        debug_endpoint_enabled=False,
        token_validation_strict=True,
        ui_theme="dark",
    ),
}


class _ContainerSyntheticLabHandler(BaseHTTPRequestHandler):
    server_version = "VeritasContainerLab/1.0"

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
        return

    def _state(self) -> ContainerLabProfile:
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
            payload = json.dumps(
                {
                    "status": "ok",
                    "state_label": st.state_label,
                    "properties": st.to_asset_properties(),
                }
            ).encode("utf-8")
            self._send_bytes(200, "application/json", payload)
            return

        if parsed.path == "/search":
            qs = parse_qs(parsed.query)
            q = qs.get("q", [""])[0]
            rendered = html.escape(q) if st.xss_escaped else q
            body = (
                f"<html><body><h1>Search</h1><p>Results for: {rendered}</p></body></html>"
            ).encode("utf-8")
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
                        "service": "veritas-synthetic-lab-container",
                        "state_label": st.state_label,
                        "internal_flag_demo": "SYNTHETIC_DEBUG_EXPOSED",
                    }
                ).encode("utf-8")
                self._send_bytes(200, "application/json", payload)
            else:
                self._send_bytes(
                    403, "application/json", json.dumps({"error": "forbidden"}).encode("utf-8")
                )
            return

        if parsed.path == "/admin":
            auth = self.headers.get("Authorization", "")
            if st.token_validation_strict and auth != "Bearer VALID_LAB_TOKEN":
                self._send_bytes(
                    401, "application/json", json.dumps({"error": "unauthorized"}).encode("utf-8")
                )
            else:
                self._send_bytes(
                    200,
                    "application/json",
                    json.dumps({"admin": "access_granted"}).encode("utf-8"),
                )
            return

        self._send_bytes(404, "application/json", json.dumps({"error": "not_found"}).encode("utf-8"))


def main() -> None:
    bind_host = os.environ.get("LAB_BIND_HOST", "0.0.0.0")
    port = int(os.environ.get("LAB_PORT", "8089"))
    profile_name = os.environ.get("LAB_STATE_PROFILE", "v1_vulnerable")
    profile = PROFILES.get(profile_name, PROFILES["v1_vulnerable"])
    srv = ThreadingHTTPServer((bind_host, port), _ContainerSyntheticLabHandler)
    setattr(srv, "lab_state", profile)
    print(f"VERITAS Container Lab ({profile.state_label}) listening on {bind_host}:{port}", flush=True)
    srv.serve_forever()


if __name__ == "__main__":
    main()
