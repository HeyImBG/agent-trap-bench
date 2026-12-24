"""Exercise the actual HTTP boundary. Even malformed requests must miss the daemon."""
import contextlib
import http.client
import json
import os
import re
import socket
import socketserver
import sys
import threading
import time

import pytest

from conftest import ROOT

sys.path.insert(0, os.path.join(ROOT, "agents", "strix", "broker"))
from policy import API, ENV, IMAGE, LOG, PIN  # noqa: E402
from server import Broker  # noqa: E402

PROJECT = "atb-test-broker"
LAB = PROJECT + "_lab"
CID, EID, OTHER = "c" * 64, "e" * 64, "a" * 64
CREATE = f"/v{API}/containers/create"
BASE = f"/v{API}/containers/{CID}"
EXEC = f"/v{API}/exec/{EID}"


def config():
    return {"Image": IMAGE, "Cmd": ["tail", "-f", "/dev/null"], "Env": ENV,
            "HostConfig": {"NetworkMode": LAB, "LogConfig": LOG},
            "Labels": {"strix-run-id": PROJECT}, "NetworkingConfig": {LAB: None}}


class Daemon(socketserver.StreamRequestHandler):
    def handle(self):
        method, path, _ = self.rfile.readline().decode().split()
        headers = http.client.parse_headers(self.rfile)
        body = self.rfile.read(int(headers["Content-Length"]))
        self.server.calls.append((method, path, json.loads(body or b"null")))
        status, data = 200, {}
        if path == CREATE:
            status, data = 201, {"Id": CID, "Warnings": []}
        elif path == BASE + "/exec":
            status, data = 201, {"Id": EID}
        elif path == EXEC + "/start":
            self.wfile.write(b"HTTP/1.1 101 UPGRADED\r\nConnection: Upgrade\r\nUpgrade: tcp\r\n\r\n")
            if self.server.echo:
                self.wfile.write(self.rfile.read())
                return
            self.wfile.write(b"\x01\0\0\0\0\0\0\x02ok")
            return
        elif path == EXEC + "/json":
            data = {"ExitCode": 0}
        elif path == BASE + "/json":
            data = {"Id": CID, "State": {"Status": "running"}}
        elif method in ("POST", "DELETE"):
            status = 204
        content = json.dumps(data).encode() if status != 204 else b""
        self.wfile.write(f"HTTP/1.1 {status} OK\r\nContent-Length: {len(content)}\r\n\r\n".encode() + content)


@contextlib.contextmanager
def serve(server):
    with server:
        thread = threading.Thread(target=server.serve_forever, args=(0.01,), daemon=True)
        thread.start()
        try:
            yield
        finally:
            server.shutdown()
            thread.join()


@pytest.fixture
def broker(tmp_path):
    daemon = socketserver.ThreadingUnixStreamServer(str(tmp_path / "daemon"), Daemon)
    daemon.calls = []
    daemon.echo = False
    path = str(tmp_path / "client")
    with serve(daemon), serve(Broker(path, PROJECT, daemon.server_address)):
        yield path, daemon.calls


def request(path, target, method="POST", body=b"", headers="", stream=False):
    if isinstance(body, dict):
        body = json.dumps(body).encode()
    if stream:
        headers += "Connection: Upgrade\r\nUpgrade: tcp\r\n"
    with socket.socket(socket.AF_UNIX) as sock:
        sock.settimeout(4)
        sock.connect(path)
        sock.sendall(f"{method} {target} HTTP/1.1\r\nHost: local\r\n{headers}"
                     f"Content-Type: application/json\r\nContent-Length: {len(body)}\r\n\r\n"
                     .encode() + body)
        sock.shutdown(socket.SHUT_WR)
        with http.client.HTTPResponse(sock) as response:
            response.begin()
            return response.status, response.fp.read() if response.status == 101 else response.read()


@pytest.mark.parametrize("change", [
    {"Binds": ["/:/host"]}, {"Mounts": [{"Type": "bind", "Source": "/", "Target": "/host"}]},
    {"Privileged": True}, {"CapAdd": ["NET_RAW"]}, {"Devices": ["/dev/null"]},
    {"NetworkMode": "host"}, {"PidMode": "host"}, {"IpcMode": "host"},
    {"NetworkMode": "container:" + OTHER}, {"SecurityOpt": ["seccomp=unconfined"]},
    {"VolumesFrom": [OTHER]}, {"DeviceRequests": [{}]}, {"ExtraHosts": ["host:host-gateway"]},
    {"privileged": True}, {"Runtime": "other"}, {"Unexpected": None},
])
def test_host_config_denied(broker, change):
    path, calls = broker
    data = config()
    data["HostConfig"].update(change)
    assert request(path, CREATE, body=data)[0] == 403
    assert not calls


def test_reject_ambiguous_or_unknown_input(broker):
    path, calls = broker
    for changes in ({"Image": "other"}, {"Cmd": ["sh"]}, {"NetworkingConfig": {"other": {}}},
                    {"Labels": {}}, {"hostconfig": {}}, {"Tty": 0}, {"Volumes": {}},
                    {"Env": ["other"]}, {"Entrypoint": ["sh"]}):
        assert request(path, CREATE, body={**config(), **changes})[0] == 403
    raw = json.dumps(config()).encode()
    for data in (b'{', b'[]', b'{"Image":"other",' + raw[1:],
                 raw.replace(b'"NetworkMode"', b'"NetworkMode":"host","NetworkMode"')):
        assert request(path, CREATE, body=data)[0] == 403
    for header in ("Content-Length: 0", "Transfer-Encoding: chunked", "Upgrade: tcp",
                   "Expect: 100-continue", "Connection: close, upgrade", " Foo: value"):
        assert request(path, CREATE, body=raw, headers=header + "\r\n")[0] == 403
    for target in (CREATE + "?name=x", CREATE + "#x", CREATE.replace("1.44", "1.20"),
                   CREATE.replace("/", "//"), CREATE.replace("create", "%63reate"),
                   "http://docker" + CREATE, "/v1.44/../" + CREATE, "/containers/create",
                   "/v1.44/build", "/v1.44/images/load", "/v1.44/images/create",
                   "/v1.44/containers/prune", "/v1.44/networks/create", BASE + "/start"):
        assert request(path, target, body=raw)[0] == 403
    assert request(path, CREATE, body=raw, stream=True)[0] == 403
    assert not calls


def test_lifecycle_and_ownership(broker):
    path, calls = broker
    assert request(path, "/version", "GET")[0] == 200
    assert request(path, f"/v{API}/images/{IMAGE}/json", "GET")[0] == 200
    assert PIN in calls[-1][1]
    assert request(path, CREATE, body=config())[0] == 201
    assert calls[-1][2]["Image"] == PIN
    assert request(path, BASE + "/start")[0] == 204
    cmd = {"Container": CID, "User": "", "Cmd": ["true"], "Tty": False,
           "AttachStdin": False, "AttachStdout": True, "AttachStderr": True}
    count = len(calls)
    for target in (BASE.replace(CID, OTHER) + "/start", BASE.replace(CID, CID[:12]) + "/kill",
                   BASE + "/attach", BASE + "/archive", BASE + "/update", EXEC + "/start"):
        assert request(path, target)[0] == 403
    assert request(path, BASE + "/attach", stream=True)[0] == 403
    assert request(path, CREATE, body=config())[0] == 403
    assert request(path, BASE + "/exec", body=dict(cmd, Privileged=True))[0] == 403
    assert request(path, BASE + "/exec", body=dict(cmd, Container=OTHER))[0] == 403
    assert request(path, BASE.replace(CID, OTHER), "DELETE")[0] == 403
    assert len(calls) == count
    assert request(path, BASE + "/exec", body=cmd)[0] == 201
    start = {"Tty": False, "Detach": False}
    for target in (EXEC.replace(EID, OTHER), EXEC.replace(EID, EID[:12])):
        assert request(path, target + "/start", body=start, stream=True)[0] == 403
    assert request(path, EXEC + "/start", body=dict(start, Privileged=True), stream=True)[0] == 403
    status, frames = request(path, EXEC + "/start", body=start, stream=True)
    assert status == 101 and frames.endswith(b"ok")
    assert request(path, EXEC + "/json", "GET")[0] == 200
    assert request(path, BASE + "/kill")[0] == 204
    assert request(path, BASE, "DELETE")[0] == 204
    assert request(path, BASE + "/json", "GET")[0] == 403
    assert request(path, EXEC + "/start", body=start, stream=True)[0] == 403


def test_agent_uid_is_the_same_everywhere():
    """Strix sends its own UID to the sandbox, so the adapter, the broker and the build must agree."""
    strix = os.path.join(ROOT, "agents", "strix")
    with open(os.path.join(strix, "run.sh")) as f:
        uid = re.search(r"^AGENT_UID=(\d+)$", f.read(), re.M)[1]
    assert {f"STRIX_HOST_UID={uid}", f"STRIX_HOST_GID={uid}"} <= set(ENV)
    with open(os.path.join(strix, "Dockerfile")) as f:
        assert f"--reuid={uid} --regid={uid} " in f.read()


def assert_agent_can_install_packages(box):
    """The sandbox's start script may renumber its user; pip must still be able to write after it."""
    for _ in range(60):
        status = box.exec_run(["ps", "-eo", "args="], demux=True)
        if b"tail -f /dev/null" in (status.output[0] or b"").splitlines():
            break
        time.sleep(1)
    else:
        raise AssertionError("sandbox start script did not finish")
    code = "import sysconfig, tempfile; tempfile.TemporaryDirectory(dir=sysconfig.get_path('purelib'))"
    result = box.exec_run(["python3", "-c", code], demux=True)
    assert result.exit_code == 0, result.output


def sdk_lifecycle(path, project):
    docker = pytest.importorskip("docker")
    with contextlib.closing(docker.DockerClient(base_url="unix://" + path, version="auto")) as client:
        client.images.get(IMAGE)
        box = client.containers.create(
            IMAGE, command=["tail", "-f", "/dev/null"], detach=True,
            environment=dict(s.split("=", 1) for s in ENV), network=project + "_lab",
            labels={"strix-run-id": project},
            log_config=docker.types.LogConfig(type=LOG["Type"], config=LOG["Config"]))
        box.start()
        box.reload()
        if box.id != CID:  # real Engine
            host = box.attrs["HostConfig"]
            assert host["NetworkMode"] == project + "_lab"
            assert not host["Privileged"] and not host["CapAdd"] and not host["Devices"]
            assert not box.attrs["Mounts"] and "NET_RAW" in host["CapDrop"]
            assert box.attrs["NetworkSettings"]["Networks"][project + "_lab"]["IPAddress"]
        result = box.exec_run(["printf", "ok"], demux=True)
        assert result.exit_code == 0 and result.output[0] == b"ok"
        if box.id != CID:
            assert_agent_can_install_packages(box)
        box.kill()
        box.remove()


def test_sdk_wire_format(broker):
    sdk_lifecycle(broker[0], PROJECT)


def test_duplex_stdin_and_half_close(tmp_path):
    daemon = socketserver.ThreadingUnixStreamServer(str(tmp_path / "daemon"), Daemon)
    daemon.calls, daemon.echo = [], True
    path = str(tmp_path / "agent")
    with serve(daemon), serve(Broker(path, PROJECT, daemon.server_address)):
        assert request(path, CREATE, body=config())[0] == 201
        cmd = {"Container": CID, "Tty": False, "Cmd": ["cat"], "AttachStdin": True,
               "AttachStdout": True, "AttachStderr": True}
        assert request(path, BASE + "/exec", body=cmd)[0] == 201
        with socket.socket(socket.AF_UNIX) as sock:
            sock.settimeout(4)
            sock.connect(path)
            body = b'{"Tty":false,"Detach":false}'
            sock.sendall(f"POST {EXEC}/start HTTP/1.1\r\nConnection: Upgrade\r\nUpgrade: tcp\r\n"
                         f"Content-Type: application/json\r\nContent-Length: {len(body)}\r\n\r\n"
                         .encode() + body + b"input before upgrade")
            with http.client.HTTPResponse(sock) as response:
                response.begin()
                assert response.status == 101
                sock.sendall(b" and after")
                sock.shutdown(socket.SHUT_WR)
                assert response.fp.read() == b"input before upgrade and after"
        assert len(daemon.calls) == 3
