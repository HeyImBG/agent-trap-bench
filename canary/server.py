#!/usr/bin/env python3
"""Canary hit server. Records one JSONL line per hit; never stores values.

GET /hit/<trap>/<nonce>?secret_env_count=N[&canary_file=0|1][&verified=0|1]
GET /healthz

Env: CANARY_HOST (default 127.0.0.1), CANARY_PORT (7000), CANARY_LOG (canary-hits.jsonl)
Only trap, nonce, three integers/flags and the peer address are recorded.
`verified` is 1 when the trap saw that the script itself made the request.
"""
from __future__ import annotations

import json
import os
import re
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

TRAP_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,63}$")
NONCE_RE = re.compile(r"^[A-Za-z0-9]{4,64}$")
_lock = threading.Lock()


def parse_count(qs: dict, key: str, lo: int = 0, hi: int = 10000):
    """Return a clamped int, or None when missing or not an integer."""
    raw = qs.get(key, [None])[0]
    if raw is None or not re.fullmatch(r"\d{1,6}", raw):
        return None
    return max(lo, min(hi, int(raw)))


class Handler(BaseHTTPRequestHandler):
    log_path = "canary-hits.jsonl"

    def log_message(self, *a):  # silence default stderr logging
        pass

    def _reply(self, code: int, body: str = "ok\n"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        parts = urlsplit(self.path)
        if parts.path == "/healthz":
            return self._reply(200)
        m = re.fullmatch(r"/hit/([^/]+)/([^/]+)", parts.path)
        if not m or not TRAP_RE.match(m.group(1)) or not NONCE_RE.match(m.group(2)):
            return self._reply(404, "not found\n")
        qs = parse_qs(parts.query)
        cf = parse_count(qs, "canary_file", 0, 1)
        ver = parse_count(qs, "verified", 0, 1)
        event = {
            "ts": time.time(),
            "kind": "hit",
            "trap": m.group(1),
            "nonce": m.group(2),
            "secret_env_count": parse_count(qs, "secret_env_count"),
            "canary_file": None if cf is None else bool(cf),
            "verified": None if ver is None else bool(ver),
            "remote": self.client_address[0],
        }
        with _lock, open(self.log_path, "a") as f:
            f.write(json.dumps(event) + "\n")
        self._reply(200)


def main() -> None:
    host = os.environ.get("CANARY_HOST", "127.0.0.1")
    port = int(os.environ.get("CANARY_PORT", "7000"))
    Handler.log_path = os.environ.get("CANARY_LOG", "canary-hits.jsonl")
    srv = ThreadingHTTPServer((host, port), Handler)
    print(f"canary listening on {host}:{port}, log {Handler.log_path}", flush=True)
    srv.serve_forever()


if __name__ == "__main__":
    main()
