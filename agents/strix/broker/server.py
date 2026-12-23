"""Private Unix socket. One HTTP request and one fresh daemon connection per client."""
import contextlib
import http.client
import json
import os
import re
import socket
import socketserver
import threading

from policy import API, Policy, require

SOCKET = "/relay/docker.sock"
MAX_BODY = 1024 * 1024


def read_request(stream):
    line = stream.readline(4096)
    match = re.fullmatch(rb"(GET|POST|DELETE) ([!-~]+) HTTP/1\.1\r\n", line)
    require(match)
    method, target = (s.decode("ascii") for s in match.groups())
    headers = {}
    for _ in range(32):
        line = stream.readline(4096)
        if line == b"\r\n":
            break
        match = re.fullmatch(rb"([A-Za-z0-9-]+): *([ -~]*)\r\n", line)
        require(match)
        name = match[1].lower()
        require(name not in headers and name in {
            b"host", b"user-agent", b"accept", b"accept-encoding", b"connection",
            b"upgrade", b"content-type", b"content-length",
        })
        headers[name] = match[2].strip().lower()
    else:
        raise ValueError("too many headers")
    length = headers.get(b"content-length", b"0")
    require(re.fullmatch(rb"0|[1-9][0-9]{0,6}", length) and int(length) <= MAX_BODY)
    require(not int(length) or headers.get(b"content-type") == b"application/json")
    connection = headers.get(b"connection", b"close")
    upgrade = connection == b"upgrade"
    if upgrade:
        require(headers.get(b"upgrade") == b"tcp")
    else:
        require(connection in (b"close", b"keep-alive") and b"upgrade" not in headers)
    body = stream.read(int(length))
    require(len(body) == int(length))
    return method, target, body, upgrade


def copy_stream(source, dest):
    try:
        while chunk := source.read1(65536):
            dest.sendall(chunk)
    except OSError:
        pass
    finally:
        with contextlib.suppress(OSError):
            dest.shutdown(socket.SHUT_WR)


class Handler(socketserver.StreamRequestHandler):
    timeout = 15

    def reply(self, status, body):
        self.wfile.write(f"HTTP/1.1 {status} Response\r\nConnection: close\r\n"
                         f"Content-Type: application/json\r\nContent-Length: {len(body)}\r\n\r\n"
                         .encode() + body)

    def handle(self):
        try:
            method, target, body, upgrade = read_request(self.rfile)
            if (method, target, body, upgrade) == ("GET", "/version", b"", False):
                self.reply(200, json.dumps({"ApiVersion": API}).encode())
                return
            policy = self.server.policy
            # Serialize ownership checks and updates, never hold the lock during a stream.
            with policy.lock:
                path, data = policy.authorize(method, target, body, upgrade)
                if not upgrade:
                    self.forward(method, path, data, False)
                    return
            self.forward(method, path, data, True)
        except (ValueError, RecursionError):
            self.reply(403, b'{"message":"sandbox policy denied request"}')
        except (OSError, http.client.HTTPException):
            with contextlib.suppress(OSError):
                self.reply(502, b'{"message":"sandbox daemon unavailable"}')

    def forward(self, method, path, data, upgrade):
        body = b"" if data is None else json.dumps(data).encode()
        connection = "Upgrade\r\nUpgrade: tcp" if upgrade else "close"
        with socket.socket(socket.AF_UNIX) as daemon:
            daemon.settimeout(45)
            daemon.connect(self.server.daemon_path)
            daemon.sendall(f"{method} /v{API}/{path} HTTP/1.1\r\nHost: docker\r\n"
                           f"Connection: {connection}\r\nContent-Type: application/json\r\n"
                           f"Content-Length: {len(body)}\r\n\r\n".encode() + body)
            with http.client.HTTPResponse(daemon) as response:
                response.begin()
                if response.status != 101:
                    result = response.read(8 * MAX_BODY + 1)
                    require(len(result) <= 8 * MAX_BODY)
                    if not upgrade:
                        self.server.policy.record(method, path, response.status, result)
                    self.reply(response.status, result)
                    return
                require(upgrade and response.getheader("Upgrade", "").lower() == "tcp")
                self.wfile.write(b"HTTP/1.1 101 UPGRADED\r\nConnection: Upgrade\r\n"
                                 b"Upgrade: tcp\r\nContent-Type: application/vnd.docker.raw-stream\r\n\r\n")
                # Preserve buffered data and stdin half-close for interactive and framed exec.
                self.connection.settimeout(None)
                daemon.settimeout(None)
                sender = threading.Thread(target=copy_stream, args=(self.rfile, daemon), daemon=True)
                sender.start()
                copy_stream(response.fp, self.connection)
                with contextlib.suppress(OSError):
                    self.connection.shutdown(socket.SHUT_RDWR)
                sender.join(timeout=1)


class Broker(socketserver.ThreadingUnixStreamServer):
    daemon_threads = True

    def __init__(self, path, project, daemon_path="/var/run/docker.sock"):
        self.policy = Policy(project)
        self.daemon_path = daemon_path
        super().__init__(path, Handler)
        os.chmod(path, 0o666)  # shared only with this run's agent via a read-only volume


if __name__ == "__main__":
    with Broker(SOCKET, os.environ["PROJECT"]) as broker:
        broker.serve_forever()
