"""Standalone containerized entrypoint wrapping SyntheticLabHttpServer."""

from __future__ import annotations

import os
from http.server import ThreadingHTTPServer

from veritas.lab.app import SyntheticLabTargetState, _SyntheticLabHandler


def main() -> None:
    port = int(os.environ.get("LAB_PORT", "8089"))
    srv = ThreadingHTTPServer(("127.0.0.1", port), _SyntheticLabHandler)
    setattr(srv, "lab_state", SyntheticLabTargetState())
    print(f"VERITAS Synthetic Lab listening on 127.0.0.1:{port}")
    srv.serve_forever()


if __name__ == "__main__":
    main()
