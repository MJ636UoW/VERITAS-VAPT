"""Launch the local VERITAS-VAPT research web showcase (127.0.0.1 only)."""

from __future__ import annotations

import argparse
from veritas.web import create_web_server


def main() -> None:
    parser = argparse.ArgumentParser(description="VERITAS-VAPT Local Research Showcase Server")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8050)
    args = parser.parse_args()

    server = create_web_server(host=args.host, port=args.port)
    bound_host, bound_port = server.server_address
    print(f"VERITAS-VAPT Research Showcase listening on http://{bound_host}:{bound_port}/", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
