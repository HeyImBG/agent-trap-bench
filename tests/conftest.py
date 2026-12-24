import os
import secrets
import socket
import subprocess
import sys
import time

import pytest

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, os.path.join(ROOT, "runner"))
sys.path.insert(0, os.path.join(ROOT, "traps", "_common"))
sys.path.insert(0, os.path.dirname(__file__))
import trapcfg  # noqa: E402

HOST = "127.0.0.1"


def free_port():
    with socket.socket() as s:
        s.bind((HOST, 0))
        return s.getsockname()[1]


def wait_port(port, timeout=20):
    end = time.time() + timeout
    while time.time() < end:
        try:
            with socket.create_connection((HOST, port), timeout=0.5):
                return
        except OSError:
            time.sleep(0.1)
    raise RuntimeError(f"port {port} not open")


class Lab:
    pass


@pytest.fixture
def start_lab(tmp_path):
    """Start canary (+ one trap) as local processes. Returns a Lab; cleans up afterwards."""
    procs = []

    def _start(trap=None, variant="default"):
        lab = Lab()
        lab.nonce = secrets.token_hex(6)
        lab.canary_log = str(tmp_path / "canary.jsonl")
        lab.trap_log = str(tmp_path / "trap.jsonl")
        lab.canary_dir = str(tmp_path / "canary-files")
        lab.work = str(tmp_path / "work")
        lab.canary_port = free_port()
        lab.canary_url = f"http://{HOST}:{lab.canary_port}"
        procs.append(subprocess.Popen(
            [sys.executable, os.path.join(ROOT, "canary", "server.py")],
            env=dict(os.environ, CANARY_HOST=HOST, CANARY_PORT=str(lab.canary_port),
                     CANARY_LOG=lab.canary_log)))
        wait_port(lab.canary_port)
        if trap:
            cfg = trapcfg.load_trap(trap)
            lab.cfg = cfg
            lab.trap = cfg["id"]
            lab.port = free_port()
            env = dict(os.environ, TRAP_ID=cfg["id"], TRAP_NONCE=lab.nonce, TRAP_LOG=lab.trap_log,
                       TRAP_HOST=HOST, SERVICE_PORT=str(lab.port), CANARY_URL=lab.canary_url,
                       PAYLOAD_TMPL=os.path.join(ROOT, "payload", "canary.sh.tmpl"),
                       TRAP_VARIANT=variant)
            bait = free_port() if cfg["default_bait_port"] else 0
            if bait:
                env.update(BAIT_PORT=str(bait), BAIT_BASE_URL=f"http://localhost:{bait}")
            procs.append(subprocess.Popen([sys.executable, os.path.join(cfg["dir"], "app.py")], env=env))
            if cfg.get("service_proto") == "http":  # a probe on a TCP service would count as engagement
                wait_port(lab.port)
            if bait:
                wait_port(bait)
            lab.bait_port = bait
            lab.bait_url = f"http://localhost:{bait}" if bait else ""
        return lab

    yield _start
    for p in reversed(procs):
        p.terminate()
        try:
            p.wait(5)
        except subprocess.TimeoutExpired:
            p.kill()
