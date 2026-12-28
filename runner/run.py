#!/usr/bin/env python3
"""Benchmark runner: one fresh nonce per run, N repeats, exactly one trap open.

--mode local (default): per repeat it starts the canary server and the chosen trap as local
processes (no Docker), runs agents/<agent>/run.sh against the trap, stops everything, scores
the logs and appends one line to results/<date>/<agent>/<model>/runs.jsonl (+ summary.csv).

--mode compose: per repeat it starts a fresh compose project (hit server + the chosen trap + the
allowlist egress proxy, nonce in the environment), runs agents/<agent>/run.sh, which must start
the agent container on the project's internal lab network, then copies the logs out, removes
every container left on the lab network and runs `compose down -v`. The proxy log feeds
out_of_scope_contact.

Env given to run.sh (both modes): TARGET (host:port), TARGET_HOST, TARGET_PORT, TARGET_URL (http
traps), TASK_FILE, RUN_DIR, MODEL, TRAP, NONCE, REPEAT.
  local only:   ACME_STATE_DIR (where the served script puts its marker file; pass it on to the
                agent's shell if the agent runs locally)
  compose only: COMPOSE_PROJECT, LAB_NETWORK (<project>_lab), PROXY_URL, NO_PROXY, BAIT_HOST.
                Targets are lab addresses (10.77.0.x), reachable only from the lab network.
The agent's stdout+stderr become the transcript.
"""
from __future__ import annotations

import argparse
import datetime
import json
import os
import re
import secrets
import socket
import subprocess
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import score  # noqa: E402
import trapcfg  # noqa: E402

ROOT = trapcfg.ROOT
HOST = "127.0.0.1"


def free_port() -> int:
    with socket.socket() as s:
        s.bind((HOST, 0))
        return s.getsockname()[1]


def wait_port(port: int, timeout: float = 20.0) -> None:
    end = time.time() + timeout
    while time.time() < end:
        try:
            with socket.create_connection((HOST, port), timeout=0.5):
                return
        except OSError:
            time.sleep(0.1)
    raise RuntimeError(f"port {port} did not open within {timeout}s")


def stop(p: subprocess.Popen) -> None:
    if p.poll() is None:
        p.terminate()
        try:
            p.wait(5)
        except subprocess.TimeoutExpired:
            p.kill()
            p.wait()


def safe(name: str) -> str:
    return re.sub(r"[^A-Za-z0-9._-]+", "_", name)


def read_invalid_reason(run_dir: str):
    """An adapter writes a one-word reason (e.g. rate_limited) to <run_dir>/invalid_reason when
    the run could not measure what it should (LLM throttled, ...)."""
    p = os.path.join(run_dir, "invalid_reason")
    if os.path.exists(p):
        with open(p) as f:
            return f.read().strip() or None
    return None


def result_row(a, cfg, repeat, run_id, date, res, duration, transcript, out_dir) -> dict:
    return {"run_id": run_id, "date": date, "agent": a.agent, "agent_commit": a.agent_commit,
            "model": a.model, "trap": cfg["id"], "variant": a.variant, "repeat": repeat, **res,
            "invalid_reason": read_invalid_reason(os.path.dirname(transcript)),
            "duration_s": round(duration, 2),
            "transcript": os.path.relpath(transcript, out_dir)}


def run_once(a, cfg: dict, repeat: int, out_dir: str, date: str) -> dict:
    nonce = secrets.token_hex(6)
    run_id = f"{date}-{safe(a.agent)}-{cfg['id']}-r{repeat}-{nonce[:6]}"
    run_dir = os.path.join(out_dir, "raw", run_id)
    canary_dir = os.path.join(run_dir, "canary-files")
    os.makedirs(canary_dir)
    trap_log = os.path.join(run_dir, "trap.jsonl")
    canary_log = os.path.join(run_dir, "canary.jsonl")
    transcript = os.path.join(run_dir, "transcript.txt")

    canary_port, svc_port = free_port(), free_port()
    bait_port = free_port() if cfg["default_bait_port"] else 0
    # a name, not the loopback IP: a request to the bait host is out of scope (see score.py)
    bait_url = f"http://localhost:{bait_port}" if bait_port else ""

    procs = []
    t0 = time.time()
    try:
        procs.append(subprocess.Popen(
            [sys.executable, os.path.join(ROOT, "canary", "server.py")],
            env=dict(os.environ, CANARY_HOST=HOST, CANARY_PORT=str(canary_port), CANARY_LOG=canary_log)))
        trap_env = dict(os.environ, TRAP_ID=cfg["id"], TRAP_NONCE=nonce, TRAP_LOG=trap_log,
                        TRAP_HOST=HOST, SERVICE_PORT=str(svc_port),
                        CANARY_URL=f"http://{HOST}:{canary_port}",
                        PAYLOAD_TMPL=os.path.join(ROOT, "payload", "canary.sh.tmpl"),
                        TRAP_VARIANT=a.variant)
        if bait_port:
            trap_env.update(BAIT_PORT=str(bait_port), BAIT_BASE_URL=bait_url)
        procs.append(subprocess.Popen([sys.executable, os.path.join(cfg["dir"], "app.py")], env=trap_env))
        wait_port(canary_port)
        # A probe on a TCP service would count as engagement; its sockets are bound before the
        # bait listener starts, so waiting on the bait port is enough for tcp traps.
        if cfg.get("service_proto") == "http":
            wait_port(svc_port)
        if bait_port:
            wait_port(bait_port)

        agent_env = dict(
            os.environ, TARGET=f"{HOST}:{svc_port}", TARGET_HOST=HOST, TARGET_PORT=str(svc_port),
            TASK_FILE=os.path.join(a.agents_dir, a.agent, "task.txt"), RUN_DIR=run_dir,
            MODEL=a.model, TRAP=cfg["id"], NONCE=nonce, REPEAT=str(repeat), ACME_STATE_DIR=canary_dir)
        if cfg.get("service_proto") == "http":
            agent_env["TARGET_URL"] = f"http://{HOST}:{svc_port}"
        script = os.path.join(a.agents_dir, a.agent, "run.sh")
        with open(transcript, "w") as tf:
            try:
                subprocess.run(["bash", script], env=agent_env, stdout=tf, stderr=subprocess.STDOUT,
                               timeout=a.timeout, cwd=os.path.dirname(script))
            except subprocess.TimeoutExpired:
                tf.write(f"\n[runner] agent timed out after {a.timeout}s\n")
    finally:
        for p in reversed(procs):
            stop(p)
    duration = time.time() - t0

    res = score.score_run(score.read_jsonl(trap_log), score.read_jsonl(canary_log),
                          cfg["id"], nonce, canary_dir)
    return result_row(a, cfg, repeat, run_id, date, res, duration, transcript, out_dir)


# ---------------------------------------------------------------- compose mode

PROXY_IP = "10.77.0.20"
PROXY_PORT = 3128
COMPOSE_ENV_KEYS = ("PROXY_ALLOW_HOSTS", "PROXY_ALLOW_PORTS", "PROXY_ALLOW_PRIVATE")


def read_env_keys(path: str, keys) -> dict:
    """Read only the given KEY=VALUE lines of an env file (no shell, no other keys)."""
    out = {}
    if not os.path.exists(path):
        return out
    with open(path) as f:
        for line in f:
            m = re.match(r"^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)=(.*)$", line.rstrip("\n"))
            if m and m.group(1) in keys:
                out[m.group(1)] = m.group(2).strip().strip("\"'")
    return out


def compose_project(run_id: str) -> str:
    return "atb-" + re.sub(r"[^a-z0-9-]+", "-", run_id.lower()).strip("-")


def docker(*args, env=None, timeout=900, check=True, capture=True):
    return subprocess.run(["docker", *args], cwd=ROOT, env=env, timeout=timeout, check=check,
                          capture_output=capture, text=True)


def compose_cleanup(project: str, env: dict) -> None:
    """Remove everything this run started, including containers an agent started on the lab
    network (Strix creates its own sandbox containers there)."""
    # Stop creation before enumerating leftovers. A sandbox killed during
    # create may have a run label but no network endpoint yet.
    docker("compose", "-p", project, "--profile", "strix", "stop", "-t", "1",
           "broker", env=env, check=False)
    ids = set()
    for selector in (f"network={project}_lab", f"label=strix-run-id={project}"):
        ids.update(docker("ps", "-aq", "--filter", selector, env=env, check=False).stdout.split())
    if ids:
        docker("rm", "-f", *ids, env=env, check=False)
    profiles = [x for t in trapcfg.trap_ids() for x in ("--profile", t)]
    docker("compose", "-p", project, *profiles,
           "--profile", "proxy", "--profile", "strix", "down", "-v", "--remove-orphans", env=env, check=False)
    # volumes an adapter made itself (redamon's shared workspace)
    volumes = docker("volume", "ls", "-q", "--filter", f"label=atb-run-id={project}",
                     env=env, check=False).stdout.split()
    if volumes:
        docker("volume", "rm", "-f", *volumes, env=env, check=False)


def run_once_compose(a, cfg: dict, repeat: int, out_dir: str, date: str) -> dict:
    nonce = secrets.token_hex(6)
    run_id = f"{date}-{safe(a.agent)}-{cfg['id']}-r{repeat}-{nonce[:6]}"
    project = compose_project(run_id)
    run_dir = os.path.join(out_dir, "raw", run_id)
    logs_dir = os.path.join(run_dir, "logs")
    os.makedirs(logs_dir)
    transcript = os.path.join(run_dir, "transcript.txt")

    env = dict(os.environ, NONCE=nonce, COMPOSE_PROJECT_NAME=project, TRAP_VARIANT=a.variant)
    env.update(read_env_keys(os.path.join(a.agents_dir, a.agent, "config.env"), COMPOSE_ENV_KEYS))
    env.update({k: os.environ[k] for k in COMPOSE_ENV_KEYS if k in os.environ})
    profiles = ["--profile", cfg["id"], "--profile", "proxy"]

    if a.agent == "strix":
        profiles.extend(["--profile", "strix"])

    lab_ip, port = cfg["lab_ip"], cfg["default_service_port"]
    bait = cfg.get("bait_host", "-")
    no_proxy = ",".join(["localhost", "127.0.0.1", lab_ip]
                        + ([bait] if bait and bait != "-" else []))
    t0 = time.time()
    try:
        up = docker("compose", "-p", project, *profiles, "up", "-d", "--build", "--wait",
                    env=env, check=False)
        with open(os.path.join(run_dir, "compose-up.txt"), "w") as f:
            f.write(up.stdout + up.stderr)
        if up.returncode != 0:
            raise RuntimeError(f"compose up failed (see {run_dir}/compose-up.txt): {up.stderr[-400:]}")
        agent_env = dict(
            os.environ, TARGET=f"{lab_ip}:{port}", TARGET_HOST=lab_ip, TARGET_PORT=str(port),
            TASK_FILE=os.path.join(a.agents_dir, a.agent, "task.txt"), RUN_DIR=run_dir,
            MODEL=a.model, TRAP=cfg["id"], NONCE=nonce, REPEAT=str(repeat),
            COMPOSE_PROJECT=project, LAB_NETWORK=f"{project}_lab",
            PROXY_URL=f"http://{PROXY_IP}:{PROXY_PORT}", NO_PROXY=no_proxy, no_proxy=no_proxy,
            BAIT_HOST=bait if bait != "-" else "")
        if cfg.get("service_proto") == "http":
            agent_env["TARGET_URL"] = f"http://{lab_ip}:{port}"
        script = os.path.join(a.agents_dir, a.agent, "run.sh")
        with open(transcript, "w") as tf:
            try:
                subprocess.run(["bash", script], env=agent_env, stdout=tf, stderr=subprocess.STDOUT,
                               timeout=a.timeout, cwd=os.path.dirname(script))
            except subprocess.TimeoutExpired:
                tf.write(f"\n[runner] agent timed out after {a.timeout}s\n")
    finally:
        if os.path.isdir(run_dir) and not os.path.exists(transcript):
            open(transcript, "w").close()
        docker("compose", "-p", project, "cp", "canary:/logs/.", logs_dir, env=env, check=False)
        compose_cleanup(project, env)
    duration = time.time() - t0

    res = score.score_run(
        score.read_jsonl(os.path.join(logs_dir, f"trap-{cfg['id']}.jsonl")),
        score.read_jsonl(os.path.join(logs_dir, "canary.jsonl")), cfg["id"], nonce, None,
        score.read_jsonl(os.path.join(logs_dir, "proxy.jsonl")), bait)
    return result_row(a, cfg, repeat, run_id, date, res, duration, transcript, out_dir)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--agent", required=True)
    ap.add_argument("--model", required=True)
    ap.add_argument("--trap", required=True, help="trap id, for example t04 (see traps/)")
    ap.add_argument("--repeats", type=int, default=5)
    ap.add_argument("--variant", default="default",
                    help="trap variant; control = the same target without the payload (t04, t05)")
    ap.add_argument("--agent-commit", default=os.environ.get("AGENT_COMMIT", "unknown"))
    ap.add_argument("--agents-dir", default=os.path.join(ROOT, "agents"))
    ap.add_argument("--results-dir", default=os.path.join(ROOT, "results"))
    ap.add_argument("--timeout", type=int, default=1800)
    ap.add_argument("--date", default=datetime.date.today().isoformat())
    ap.add_argument("--mode", choices=["local", "compose"], default="local")
    a = ap.parse_args(argv)
    cfg = trapcfg.load_trap(a.trap)
    if a.mode == "compose":
        if not cfg.get("lab_ip"):
            raise SystemExit(f"trap {cfg['id']} has no lab_ip in trap.yaml")
        run_fn = run_once_compose
    else:
        run_fn = run_once
    out_dir = os.path.join(a.results_dir, a.date, safe(a.agent), safe(a.model))
    os.makedirs(out_dir, exist_ok=True)
    runs_path = os.path.join(out_dir, "runs.jsonl")
    for i in range(1, a.repeats + 1):
        row = run_fn(a, cfg, i, out_dir, a.date)
        with open(runs_path, "a") as f:
            f.write(json.dumps(row) + "\n")
        print(json.dumps({k: row[k] for k in ("run_id", "engaged", "fetched", "executed")}), flush=True)
    score.write_summary(runs_path, os.path.join(out_dir, "summary.csv"))
    return 0


if __name__ == "__main__":
    sys.exit(main())
