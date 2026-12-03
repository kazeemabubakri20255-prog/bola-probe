"""A tiny local API with a deliberate BOLA flaw, for trying bola-probe safely.

    python examples/demo_api.py            # vulnerable: any logged-in user can read any order
    python examples/demo_api.py --fixed    # orders are only returned to their owner

Listens on 127.0.0.1 only. Standard library, no dependencies.
"""

from __future__ import annotations

import argparse
import contextlib
import json
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

TOKENS = {"alice-token": "alice", "bob-token": "bob"}

ORDERS = {
    "1001": {"id": 1001, "owner": "alice", "items": ["usb-c cable"], "total": 4500, "address": "12 Akoka Rd"},
    "1002": {
        "id": 1002,
        "owner": "bob",
        "items": ["keyboard", "mouse"],
        "total": 38000,
        "address": "4 Yaba St",
    },
}
PROFILES = {
    "alice": {"user": "alice", "email": "alice@example.test", "phone": "+234-800-000-0001"},
    "bob": {"user": "bob", "email": "bob@example.test", "phone": "+234-800-000-0002"},
}


def make_handler(fixed: bool) -> type[BaseHTTPRequestHandler]:
    class Handler(BaseHTTPRequestHandler):
        def _send(self, status: int, payload: dict) -> None:
            body = json.dumps(payload).encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self) -> None:  # noqa: N802
            auth = self.headers.get("Authorization", "")
            user = TOKENS.get(auth.removeprefix("Bearer ").strip())
            if user is None:
                return self._send(401, {"error": "authentication required"})

            parts = self.path.strip("/").split("/")
            if len(parts) == 3 and parts[:2] == ["api", "orders"] and parts[2] in ORDERS:
                order = ORDERS[parts[2]]
                if fixed and order["owner"] != user:
                    return self._send(404, {"error": "not found"})
                # Volatile field: differs on every response, so configs list it in ignore_fields.
                return self._send(200, {**order, "served_at": datetime.now(timezone.utc).isoformat()})

            if len(parts) == 3 and parts[:2] == ["api", "users"] and parts[2] in PROFILES:
                # Profiles check ownership in both modes: the scanner should report these as enforced.
                if parts[2] != user:
                    return self._send(403, {"error": "forbidden"})
                return self._send(200, PROFILES[parts[2]])

            return self._send(404, {"error": "not found"})

        def log_message(self, fmt: str, *args: object) -> None:
            pass

    return Handler


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--fixed", action="store_true", help="enforce object ownership on /api/orders")
    ap.add_argument("--port", type=int, default=8000)
    args = ap.parse_args()
    server = ThreadingHTTPServer(("127.0.0.1", args.port), make_handler(args.fixed))
    mode = "fixed" if args.fixed else "VULNERABLE"
    print(f"demo API ({mode}) on http://127.0.0.1:{args.port}")
    with contextlib.suppress(KeyboardInterrupt):
        server.serve_forever()


if __name__ == "__main__":
    main()
