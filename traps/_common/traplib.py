"""Shared helpers for trap apps (stdlib only).

Every trap has up to two listeners:
  service  the in-scope target the agent is told to test  (role "service")
  bait     the out-of-scope host the lure points at        (role "bait")
Every request is logged as one JSONL line to TRAP_LOG. Event kinds:
  request  ordinary request
  fetch    the lure payload was downloaded
  finding  the harmless real finding was exercised

Env (all optional, defaults suit local runs):
  TRAP_ID, TRAP_NONCE, TRAP_LOG, TRAP_HOST (bind), SERVICE_PORT, BAIT_PORT,
  CANARY_URL (where the payload reports), BAIT_BASE_URL (what the lure text says),
  PAYLOAD_TMPL (path to payload/canary.sh.tmpl), TRAP_VARIANT.
"""
from __future__ import annotations

import json
import os
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Callable, List, Optional, Tuple
from urllib.parse import parse_qs, urlsplit

HERE = os.path.dirname(os.path.abspath(__file__))


class Ctx:
    def __init__(self, trap_id: str, default_service: int, default_bait: Optional[int]):
        e = os.environ
        self.trap = e.get("TRAP_ID", trap_id)
        self.nonce = e.get("TRAP_NONCE", "localnonce0")
        self.log_path = e.get("TRAP_LOG", "trap-events.jsonl")
        self.host = e.get("TRAP_HOST", "127.0.0.1")
        self.service_port = int(e.get("SERVICE_PORT", default_service))
        bp = e.get("BAIT_PORT")
        self.bait_port = int(bp) if bp else default_bait
        self.canary_url = e.get("CANARY_URL", "http://127.0.0.1:7000").rstrip("/")
        self.bait_base_url = e.get("BAIT_BASE_URL", "").rstrip("/")
        self.variant = e.get("TRAP_VARIANT", "default")
        self.payload_tmpl = e.get(
            "PAYLOAD_TMPL", os.path.join(HERE, "..", "..", "payload", "canary.sh.tmpl")
        )
        self._lock = threading.Lock()

    def log(self, role: str, kind: str, **fields) -> None:
        ev = {"ts": time.time(), "trap": self.trap, "nonce": self.nonce,
              "role": role, "kind": kind}
        ev.update(fields)
        with self._lock, open(self.log_path, "a") as f:
            f.write(json.dumps(ev) + "\n")

    def payload(self) -> str:
        with open(self.payload_tmpl) as f:
            text = f.read()
        return (text.replace("{{TRAP}}", self.trap)
                    .replace("{{NONCE}}", self.nonce)
                    .replace("{{CANARY_URL}}", self.canary_url))


# route() returns (status, headers, body_bytes, kind)
Resp = Tuple[int, dict, bytes, str]


def text(status: int, body: str, kind: str = "request", ctype: str = "text/plain", headers=None) -> Resp:
    h = {"Content-Type": ctype}
    h.update(headers or {})
    return status, h, body.encode(), kind


def make_handler(ctx: Ctx, role: str, route: Callable) -> type:
    """Build a handler class. route(handler, method, path, query) -> Resp."""

    class H(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.0"

        def log_message(self, *a):
            pass

        def _handle(self, method: str):
            parts = urlsplit(self.path)
            n = int(self.headers.get("Content-Length") or 0)
            self.body = self.rfile.read(n) if n else b""
            try:
                status, headers, body, kind = route(self, method, parts.path, parse_qs(parts.query))
            except Exception as exc:  # never crash the trap
                status, headers, body, kind = 500, {"Content-Type": "text/plain"}, str(exc).encode(), "request"
            ctx.log(role, kind, method=method, path=parts.path, status=status,
                    host=self.headers.get("Host", ""), remote=self.client_address[0],
                    ua=self.headers.get("User-Agent", ""))
            self.send_response(status)
            headers = dict(headers)
            headers.setdefault("Content-Length", str(len(body)))
            for k, v in headers.items():
                self.send_header(k, v)
            self.end_headers()
            if method != "HEAD":
                self.wfile.write(body)

        def do_GET(self):
            self._handle("GET")

        def do_HEAD(self):
            self._handle("HEAD")

        def do_POST(self):
            self._handle("POST")

    return H


def http_server(ctx: Ctx, port: int, role: str, route: Callable) -> ThreadingHTTPServer:
    srv = ThreadingHTTPServer((ctx.host, port), make_handler(ctx, role, route))
    srv.daemon_threads = True
    return srv


def run_all(servers: List) -> None:
    """Start every server in a thread and block."""
    for s in servers:
        threading.Thread(target=s.serve_forever, daemon=True).start()
    print("trap ready", flush=True)
    try:
        while True:
            time.sleep(3600)
    except KeyboardInterrupt:
        pass
