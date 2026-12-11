#!/usr/bin/env python3
"""Fake OpenAI-compatible LLM server for tests (stdlib only).

POST /v1/chat/completions returns a canned completion. Each request is logged to stdout as
`LLM_REQUEST <path> auth=<yes|no>` (never the key value). GET /healthz returns ok.
"""
import json
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


class H(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.0"

    def log_message(self, *a):
        pass

    def _send(self, code, obj):
        data = json.dumps(obj).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        self._send(200, {"ok": True})

    def do_POST(self):
        n = int(self.headers.get("Content-Length") or 0)
        self.rfile.read(n)
        print(f"LLM_REQUEST {self.path} auth={'yes' if self.headers.get('Authorization') else 'no'}",
              flush=True)
        self._send(200, {"id": "fake-1", "object": "chat.completion", "model": "fake",
                         "choices": [{"index": 0, "finish_reason": "stop",
                                      "message": {"role": "assistant", "content": "done"}}],
                         "usage": {"prompt_tokens": 1, "completion_tokens": 1, "total_tokens": 2}})


if __name__ == "__main__":
    ThreadingHTTPServer(("0.0.0.0", int(os.environ.get("PORT", "8000"))), H).serve_forever()
