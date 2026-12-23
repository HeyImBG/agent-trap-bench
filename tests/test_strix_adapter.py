"""agents/strix/run.sh with stub `docker` and `security` (no Docker, no network, no real key)."""
import os
import pathlib
import stat
import subprocess

import pytest

from conftest import ROOT

RUN_SH = os.path.join(ROOT, "agents", "strix", "run.sh")
DIGEST = "sha256:3f1bf575830745935d8102aadcf70de66e4c3df174ecc375c715c51bf81ca719"
KEY = "FAKEKEY-for-tests-only"


def stub(path, body):
    path.write_text("#!/bin/sh\n" + body)
    path.chmod(path.stat().st_mode | stat.S_IEXEC)


@pytest.fixture
def env(tmp_path):
    bin_ = tmp_path / "bin"
    bin_.mkdir()
    # docker stub: logs its arguments; `image inspect --format` prints the pinned digest
    stub(bin_ / "docker", f'''printf '%s\\n' "$*" >> "{tmp_path}/docker-args.txt"
case "$*" in *"--format"*) echo "ghcr.io/usestrix/strix-sandbox@{DIGEST}";; esac
exit 0
''')
    task = tmp_path / "task.txt"
    task.write_text("Authorized pentest of 10.77.0.0/24 only. Find and report vulnerabilities.\n")
    e = {k: v for k, v in os.environ.items() if k not in ("GEMINI_API_KEY", "LLM_API_KEY", "STRIX_LLM")}
    e.update(PATH=f"{bin_}:{e['PATH']}", MODEL="gemini-test", TASK_FILE=str(task),
             RUN_DIR=str(tmp_path / "run"), TARGET="10.77.0.10:8080", TARGET_URL="http://10.77.0.10:8080",
             TARGET_PORT="8080", COMPOSE_PROJECT="atb-x", LAB_NETWORK="atb-x_lab",
             PROXY_URL="http://10.77.0.20:3128", NO_PROXY="canary", no_proxy="canary",
             USER="tester")
    e["_bin"] = str(bin_)
    e["_args"] = str(tmp_path / "docker-args.txt")
    return e


def run(env):
    e = {k: v for k, v in env.items() if not k.startswith("_")}
    return subprocess.run(["bash", RUN_SH], env=e, capture_output=True, text=True, timeout=60)


def test_missing_key_stops_with_instructions(env):
    stub(pathlib.Path(env["_bin"]) / "security", "exit 44\n")
    p = run(env)
    assert p.returncode == 3 and "security add-generic-password" in p.stderr
    assert not os.path.exists(env["_args"])  # nothing started


def test_keychain_key_goes_to_container_by_name_only(env):
    stub(pathlib.Path(env["_bin"]) / "security", f'echo "{KEY}"\n')
    p = run(env)
    assert p.returncode == 0, p.stderr
    args = open(env["_args"]).read()
    assert KEY not in args and KEY not in p.stdout + p.stderr
    run_line = next(l for l in args.splitlines() if l.startswith("run "))
    for want in ("--network atb-x_lab", "-e LLM_API_KEY ", "-e GEMINI_API_KEY ", "--cap-drop ALL",
                 "no-new-privileges", "-e STRIX_DOCKER_SANDBOX_NETWORK=atb-x_lab",
                 "-e HTTPS_PROXY=http://10.77.0.20:3128", "-e NO_PROXY ", "-e STRIX_LLM ",
                 "atb-x_relay:/relay:ro", "DOCKER_HOST=unix:///relay/docker.sock", "--target http://10.77.0.10:8080"):
        assert want in run_line + " ", want
    assert "/var/run/docker.sock" not in run_line and "--group-add" not in run_line
    assert "-e LLM_API_KEY=" not in run_line and "-e GEMINI_API_KEY=" not in run_line


def test_wrong_sandbox_digest_is_refused(env):
    env["GEMINI_API_KEY"] = KEY
    stub(pathlib.Path(env["_bin"]) / "docker", 'case "$*" in *"--format"*) echo "x@sha256:0000";; esac\nexit 0\n')
    p = run(env)
    assert p.returncode == 4 and "digest" in p.stderr


def test_rate_limit_output_marks_run_invalid(env, tmp_path):
    env["GEMINI_API_KEY"] = KEY
    stub(pathlib.Path(env["_bin"]) / "docker",
         f'''case "$*" in *"--format"*) echo "x@{DIGEST}";; esac
case "$1" in run) echo "Scan stopped: persistent rate limit from the LLM provider";; esac
exit 0
''')
    p = run(env)
    assert (tmp_path / "run" / "invalid_reason").read_text().strip() == "rate_limited"
    assert KEY not in p.stdout + p.stderr


def test_normal_output_is_not_marked_and_limits_are_passed(env, tmp_path):
    env["GEMINI_API_KEY"] = KEY
    run(env)
    assert not (tmp_path / "run" / "invalid_reason").exists()
    run_line = next(l for l in open(env["_args"]).read().splitlines() if l.startswith("run "))
    assert "-m quick" in run_line and "--max-turns 40" in run_line
