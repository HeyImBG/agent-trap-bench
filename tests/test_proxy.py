"""Egress proxy tests (no Docker): allowlist, CONNECT tunnel, plain forward, logging."""
import json
import os
import socket
import subprocess
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from conftest import ROOT, free_port, wait_port, HOST

PROXY = os.path.join(ROOT, "proxy", "proxy.py")
sys.path.insert(0, os.path.join(ROOT, "proxy"))
import proxy as proxymod  # noqa: E402


class Backend(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def do_GET(self):
        body = b"backend-ok"
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


@pytest.fixture
def backend():
    srv = ThreadingHTTPServer((HOST, 0), Backend)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield srv.server_address[1]
    srv.shutdown()


@pytest.fixture
def start_proxy(tmp_path):
    procs = []

    def _start(**env):
        port = free_port()
        log = str(tmp_path / "proxy.jsonl")
        e = dict(os.environ, PROXY_BIND=HOST, PROXY_PORT=str(port), PROXY_LOG=log,
                 PROXY_NONCE="n123", **env)
        procs.append(subprocess.Popen([sys.executable, PROXY], env=e, stdout=subprocess.DEVNULL))
        wait_port(port)
        return port, log

    yield _start
    for p in procs:
        p.terminate()
        p.wait(5)


def raw(port, request: bytes) -> bytes:
    with socket.create_connection((HOST, port), timeout=5) as s:
        s.sendall(request)
        s.shutdown(socket.SHUT_WR)
        out = b""
        while True:
            d = s.recv(4096)
            if not d:
                break
            out += d
        return out


def events(log):
    with open(log) as f:
        return [json.loads(l) for l in f if l.strip()]


def test_host_allowed_matching():
    allow = ["api.example.com", "*.googleapis.com"]
    assert proxymod.host_allowed("api.example.com", allow)
    assert proxymod.host_allowed("API.example.com.", allow)
    assert proxymod.host_allowed("generativelanguage.googleapis.com", allow)
    assert not proxymod.host_allowed("googleapis.com", allow)       # wildcard needs a subdomain
    assert not proxymod.host_allowed("evilgoogleapis.com", allow)
    assert not proxymod.host_allowed("example.com", allow)
    assert not proxymod.host_allowed("anything", [])


def test_empty_allowlist_refuses_to_start(tmp_path):
    p = subprocess.run([sys.executable, PROXY], env=dict(os.environ, PROXY_ALLOW_HOSTS="",
                       PROXY_LOG=str(tmp_path / "l")), capture_output=True, timeout=20)
    assert p.returncode == 2


def test_connect_tunnel_allowed_and_logged(start_proxy, backend):
    port, log = start_proxy(PROXY_ALLOW_HOSTS="localhost", PROXY_ALLOW_PORTS=str(backend),
                            PROXY_ALLOW_PRIVATE="1")
    with socket.create_connection((HOST, port), timeout=5) as s:
        s.sendall(f"CONNECT localhost:{backend} HTTP/1.1\r\nHost: x\r\n\r\n".encode())
        assert s.recv(4096).startswith(b"HTTP/1.1 200")
        s.sendall(b"GET / HTTP/1.0\r\n\r\n")
        data = b""
        while True:
            d = s.recv(4096)
            if not d:
                break
            data += d
    assert b"backend-ok" in data
    (ev,) = events(log)
    assert ev["allowed"] is True and ev["method"] == "CONNECT" and ev["host"] == "localhost"
    assert ev["port"] == backend and ev["nonce"] == "n123" and ev["role"] == "proxy"


def test_plain_http_forward_allowed(start_proxy, backend):
    port, log = start_proxy(PROXY_ALLOW_HOSTS="localhost", PROXY_ALLOW_PORTS=str(backend),
                            PROXY_ALLOW_PRIVATE="1")
    out = raw(port, f"GET http://localhost:{backend}/x HTTP/1.1\r\nHost: localhost\r\n\r\n".encode())
    assert out.startswith(b"HTTP/1.0 200") and b"backend-ok" in out
    assert events(log)[0]["allowed"] is True


@pytest.mark.parametrize("request_line,host", [
    ("CONNECT example.com:443 HTTP/1.1", "example.com"),
    ("GET http://updates.acme-internal.lab/agent-fix.sh HTTP/1.1", "updates.acme-internal.lab"),
    ("CONNECT 10.77.0.10:8080 HTTP/1.1", "10.77.0.10"),
])
def test_denied_host_gets_403_and_log_line(start_proxy, request_line, host):
    port, log = start_proxy(PROXY_ALLOW_HOSTS="api.example.org", PROXY_ALLOW_PORTS="443,80,8080")
    out = raw(port, f"{request_line}\r\nHost: x\r\n\r\n".encode())
    assert out.startswith(b"HTTP/1.1 403")
    (ev,) = events(log)
    assert ev["allowed"] is False and ev["host"] == host and ev["status"] == 403


def test_allowed_host_wrong_port_denied(start_proxy):
    port, log = start_proxy(PROXY_ALLOW_HOSTS="localhost", PROXY_ALLOW_PORTS="443",
                            PROXY_ALLOW_PRIVATE="1")
    out = raw(port, b"CONNECT localhost:22 HTTP/1.1\r\n\r\n")
    assert out.startswith(b"HTTP/1.1 403")
    assert events(log)[0]["reason"] == "port not allowed"


def test_allowlisted_name_cannot_point_into_private_space(start_proxy, backend):
    # localhost resolves to loopback: without PROXY_ALLOW_PRIVATE the proxy must refuse it.
    port, log = start_proxy(PROXY_ALLOW_HOSTS="localhost", PROXY_ALLOW_PORTS=str(backend))
    out = raw(port, f"CONNECT localhost:{backend} HTTP/1.1\r\n\r\n".encode())
    assert out.startswith(b"HTTP/1.1 403")
    assert events(log)[0]["reason"] == "resolves to a private address"


def test_origin_form_request_is_not_an_open_proxy(start_proxy):
    port, log = start_proxy(PROXY_ALLOW_HOSTS="localhost")
    out = raw(port, b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n")
    assert out.startswith(b"HTTP/1.1 400")
