"""Offline tests for the Strix client-side rate limiter (fake clock, no real sleeping)."""
from __future__ import annotations

import abc
import asyncio
import importlib.util
import os
import re
import stat
import subprocess
import sys
from dataclasses import dataclass
from types import SimpleNamespace

import pytest

from conftest import ROOT

AGENTS_STRIX = os.path.join(ROOT, "agents", "strix")
RATE_LIMIT_PATH = os.path.join(AGENTS_STRIX, "rate_limit.py")
RESTRICT_PATH = os.path.join(AGENTS_STRIX, "restrict.py")
RUN_SH = os.path.join(AGENTS_STRIX, "run.sh")
REF_MODELS = os.path.join(ROOT, "ref", "src", "strix", "config", "models.py")
REF_DOCKER_CLIENT = os.path.join(ROOT, "ref", "src", "strix", "runtime", "docker_client.py")
DIGEST = "sha256:3f1bf575830745935d8102aadcf70de66e4c3df174ecc375c715c51bf81ca719"
KEY = "FAKEKEY-for-tests-only"


def _load_module(name: str, path: str):
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


rl = _load_module("atb_rate_limit_under_test", RATE_LIMIT_PATH)
restrict = _load_module("atb_restrict_under_test", RESTRICT_PATH)


def _read_run_sh_pat() -> re.Pattern[str]:
    text = open(RUN_SH, encoding="utf-8").read()
    m = re.search(r"^pat='([^']+)'", text, re.MULTILINE)
    assert m is not None, "could not find pat= in agents/strix/run.sh"
    return re.compile(m.group(1), re.IGNORECASE)


class FakeClock:
    """Deterministic monotonic clock with non-blocking async sleep."""

    def __init__(self, start: float = 0.0) -> None:
        self.now = start
        self.sleeps: list[float] = []

    def __call__(self) -> float:
        return self.now

    async def sleep(self, seconds: float) -> None:
        self.sleeps.append(seconds)
        self.now += seconds
        await asyncio.sleep(0)


@dataclass
class _FakeUsage:
    input_tokens: int


@dataclass
class _FakeResponse:
    usage: _FakeUsage | None
    output: list[str]


class _FakeModelBase(abc.ABC):
    @abc.abstractmethod
    async def get_response(self, *args, **kwargs): ...

    @abc.abstractmethod
    def stream_response(self, *args, **kwargs): ...


def _make_limiter(tpm: int = 1000, rpm: int = 10, start: float = 0.0):
    clock = FakeClock(start=start)
    logs: list[str] = []
    limiter = rl.SlidingWindowRateLimiter(
        tpm=tpm,
        rpm=rpm,
        window_seconds=60.0,
        clock=clock,
        sleep=clock.sleep,
        log=logs.append,
    )
    return limiter, clock, logs


def test_token_limit_sliding_window():
    async def run():
        limiter, clock, logs = _make_limiter(tpm=100, rpm=0)
        await limiter.acquire(60)
        assert clock.now == 0.0
        clock.now = 10.0
        await limiter.acquire(40)
        assert clock.now == 10.0
        # Window has 60 (t=0) + 40 (t=10) = 100. Asking for 50 must wait until t=0 expires (t=60).
        await limiter.acquire(50)
        assert clock.now == pytest.approx(60.0)
        assert clock.sleeps == [pytest.approx(50.0)]
        assert len(logs) == 1
        assert "50.00s" in logs[0] and "tpm" in logs[0]

    asyncio.run(run())


def test_request_limit_sliding_window():
    async def run():
        limiter, clock, logs = _make_limiter(tpm=0, rpm=3)
        await limiter.acquire(500)
        clock.now = 5.0
        await limiter.acquire(500)
        clock.now = 20.0
        await limiter.acquire(500)
        assert clock.sleeps == []
        # 4th request must wait until the 1st request (t=0) leaves the 60s window.
        await limiter.acquire(500)
        assert clock.now == pytest.approx(60.0)
        assert clock.sleeps == [pytest.approx(40.0)]
        assert len(logs) == 1
        assert "40.00s" in logs[0] and "rpm" in logs[0]

    asyncio.run(run())


def test_combined_tpm_and_rpm_waits_for_longer_limit():
    async def run():
        limiter, clock, logs = _make_limiter(tpm=100, rpm=2)
        await limiter.acquire(80)
        clock.now = 15.0
        await limiter.acquire(10)
        # Both RPM (needs t=0 to expire -> 45s) and TPM (80+10+50>100 -> needs t=0 -> 45s).
        await limiter.acquire(50)
        assert clock.now == pytest.approx(60.0)
        assert clock.sleeps == [pytest.approx(45.0)]
        assert len(logs) == 1
        assert "tpm+rpm" in logs[0]

    asyncio.run(run())


def test_correction_after_real_usage_lower_and_higher():
    async def run():
        limiter, clock, _ = _make_limiter(tpm=100, rpm=0)
        # Estimate 90, real usage is only 20 -> frees 70 immediately.
        r1 = await limiter.acquire(90)
        limiter.record_usage(r1, 20)
        # Double-reconciliation is ignored.
        limiter.record_usage(r1, 99)
        r2 = await limiter.acquire(70)
        assert clock.sleeps == []
        # Real usage for r2 is 80 (higher than 70) -> total is 100, so next call must wait.
        limiter.record_usage(r2, 80)
        await limiter.acquire(1)
        assert clock.now == pytest.approx(60.0)

    asyncio.run(run())


def test_wrapper_reconciles_non_streaming_and_streaming_and_retries():
    class FakeInner(_FakeModelBase):
        def __init__(self) -> None:
            self.model = "gemini/gemini-test"
            self.calls = 0

        async def get_response(self, system_instructions, input, *args, **kwargs):
            self.calls += 1
            if self.calls == 1:
                raise RuntimeError("transient boom")
            return _FakeResponse(usage=_FakeUsage(input_tokens=15), output=["ok"])

        async def stream_response(self, system_instructions, input, *args, **kwargs):
            self.calls += 1
            yield SimpleNamespace(type="response.output_text.delta", delta="hi")
            yield SimpleNamespace(
                type="response.completed",
                response=SimpleNamespace(usage=SimpleNamespace(input_tokens=10)),
            )

    async def run():
        limiter, clock, _ = _make_limiter(tpm=1000, rpm=2)
        inner = FakeInner()
        wrapped = rl.wrap_model(inner, limiter=limiter, base_class=_FakeModelBase)
        assert isinstance(wrapped, _FakeModelBase)
        assert wrapped.model == "gemini/gemini-test"

        # Failed first call at t=0 (retry counts as a request!)
        with pytest.raises(RuntimeError, match="transient boom"):
            await wrapped.get_response("sys", "hi", None, [], None, [], None)
        clock.now = 5.0
        # Successful retry at t=5 uses slot 2/2 and reconciles to real input_tokens=15
        resp = await wrapped.get_response("sys", "hi", None, [], None, [], None)
        assert resp.output == ["ok"]
        assert clock.sleeps == []
        assert limiter._entries[1].tokens == 15

        # Streaming call is the 3rd request -> must wait for slot 1 (t=0) to expire at t=60;
        # retry slot (t=5, tokens=15) remains in the window.
        events = [
            ev
            async for ev in wrapped.stream_response(
                "sys", "secret-prompt-do-not-log", None, [], None, [], None
            )
        ]
        assert len(events) == 2
        assert clock.now == pytest.approx(60.0)
        assert [e.tokens for e in limiter._entries] == [15, 10]

    asyncio.run(run())


def test_concurrency_does_not_overshoot_rpm_or_tpm():
    async def run():
        # RPM = 2 over 60s, 5 concurrent callers -> dispatches at 0,0,60,60,120.
        limiter, clock, _ = _make_limiter(tpm=0, rpm=2)
        dispatched: list[float] = []

        async def worker():
            await limiter.acquire(10)
            dispatched.append(clock.now)

        await asyncio.gather(*(worker() for _ in range(5)))
        assert len(dispatched) == 5
        for t in dispatched:
            in_window = sum(1 for x in dispatched if t <= x < t + 60.0)
            assert in_window <= 2

        # TPM = 100 over 60s, 4 concurrent callers each asking for 60 -> at most 1 per window.
        limiter2, clock2, _ = _make_limiter(tpm=100, rpm=0)
        dispatched2: list[tuple[float, int]] = []

        async def tpm_worker():
            await limiter2.acquire(60)
            dispatched2.append((clock2.now, 60))

        await asyncio.gather(*(tpm_worker() for _ in range(4)))
        assert len(dispatched2) == 4
        for t, _ in dispatched2:
            tok_in_window = sum(tok for x, tok in dispatched2 if t <= x < t + 60.0)
            assert tok_in_window <= 100

    asyncio.run(run())


def test_oversized_call_waits_for_empty_window_and_is_logged():
    async def run():
        limiter, clock, logs = _make_limiter(tpm=100, rpm=10)
        await limiter.acquire(10)
        clock.now = 15.0
        await limiter.acquire(250)  # larger than entire 100-token budget
        # Must wait until the window is completely empty (t=60 -> 45s wait).
        assert clock.now == pytest.approx(60.0)
        assert clock.sleeps == [pytest.approx(45.0)]
        assert any("oversized" in line and "45.00s" in line for line in logs)
        assert any("sending oversized" in line for line in logs)

        # Even when the window is already empty, an oversized call is logged.
        limiter2, clock2, logs2 = _make_limiter(tpm=100, rpm=10)
        await limiter2.acquire(150)
        assert clock2.sleeps == []
        assert len(logs2) == 1
        assert "oversized" in logs2[0]

    asyncio.run(run())


def test_zero_disables_individual_or_both_limits():
    async def run():
        # tpm=0 disables tokens only
        l_rpm, c_rpm, _ = _make_limiter(tpm=0, rpm=2)
        await l_rpm.acquire(999_999)
        await l_rpm.acquire(999_999)
        assert c_rpm.sleeps == []
        await l_rpm.acquire(1)
        assert c_rpm.now == pytest.approx(60.0)

        # rpm=0 disables requests only
        l_tpm, c_tpm, _ = _make_limiter(tpm=100, rpm=0)
        for _ in range(5):
            await l_tpm.acquire(10)
        assert c_tpm.sleeps == []
        await l_tpm.acquire(60)
        assert c_tpm.now == pytest.approx(60.0)

        # Both 0 disables limiter completely (no waits, no logs)
        l_off, c_off, logs_off = _make_limiter(tpm=0, rpm=0)
        for _ in range(20):
            await l_off.acquire(999_999)
        assert c_off.sleeps == []
        assert logs_off == []

    asyncio.run(run())


@pytest.mark.parametrize("bad", ["", "   ", "-1", "1.5", "abc", "10_000", "+5", "true"])
def test_invalid_limit_values_rejected_in_module(bad):
    with pytest.raises(ValueError, match="STRIX_LLM_TPM"):
        rl.load_limits_from_env({"STRIX_LLM_TPM": bad, "STRIX_LLM_RPM": "12"})
    with pytest.raises(ValueError, match="STRIX_LLM_RPM"):
        rl.load_limits_from_env({"STRIX_LLM_TPM": "200000", "STRIX_LLM_RPM": bad})


def test_log_wording_never_matches_run_sh_pat_or_leaks_content():
    pat = _read_run_sh_pat()
    secret_prompt = "TOP-SECRET-PROMPT-CONTENT-XYZ"
    secret_key = "AIzaFAKE-API-KEY-DO-NOT-PRINT"

    class SecretInner:
        model = "gemini/gemini-test"

        async def get_response(self, *args, **kwargs):
            return _FakeResponse(usage=_FakeUsage(input_tokens=80), output=["done"])

        async def stream_response(self, *args, **kwargs):
            yield SimpleNamespace(
                type="response.completed",
                response=SimpleNamespace(usage=SimpleNamespace(input_tokens=80)),
            )

    async def run():
        limiter, clock, logs = _make_limiter(tpm=100, rpm=1)
        wrapped = rl.wrap_model(SecretInner(), limiter=limiter)
        await wrapped.get_response(
            secret_prompt, f"key={secret_key}", None, [], None, [], None
        )
        await wrapped.get_response(
            secret_prompt, f"key={secret_key}", None, [], None, [], None
        )
        await limiter.acquire(250)  # triggers oversized wait + oversized send
        assert logs, "expected log lines to be emitted"
        for line in logs:
            assert not pat.search(line), f"log line matched run.sh pat=: {line!r}"
            assert secret_prompt not in line
            assert secret_key not in line
            assert "429" not in line
            assert "\n" not in line

    asyncio.run(run())


@pytest.mark.skipif(not os.path.exists(REF_MODELS), reason="unpacked Strix wheel not in ref/; the image build checks the same patch")
def test_restrict_patch_matches_pinned_strix_layout_and_fails_on_drift():
    models_text = open(REF_MODELS, encoding="utf-8").read()
    patched = restrict.patch_models_source(models_text)
    assert "atb_rate_limit.wrap_model(" in patched
    assert "StrixProvider.get_model()" in patched
    assert "base_class=Model" in patched

    with pytest.raises(RuntimeError):
        restrict.patch_models_source(models_text.replace("class StrixProvider(MultiProvider):", "class Other:"))
    with pytest.raises(RuntimeError):
        restrict.patch_models_source(models_text.replace("return _TurnGuardModel(", "return OtherModel("))

    # Also confirm existing docker_client patch still succeeds on the pinned source.
    docker_text = open(REF_DOCKER_CLIENT, encoding="utf-8").read()
    patched_docker = restrict.patch_docker_client_source(docker_text)
    assert 'cap_add = create_kwargs.get("cap_add", [])' in patched_docker


def _stub(path, body):
    path.write_text("#!/bin/sh\n" + body)
    path.chmod(path.stat().st_mode | stat.S_IEXEC)


def _adapter_env(tmp_path):
    bin_ = tmp_path / "bin"
    bin_.mkdir()
    _stub(
        bin_ / "docker",
        f'''printf '%s\\n' "$*" >> "{tmp_path}/docker-args.txt"
case "$*" in *"--format"*) echo "ghcr.io/usestrix/strix-sandbox@{DIGEST}";; esac
exit 0
''',
    )
    task = tmp_path / "task.txt"
    task.write_text("Authorized pentest of 10.77.0.0/24 only.\n")
    env = {k: v for k, v in os.environ.items() if k not in ("GEMINI_API_KEY", "LLM_API_KEY", "STRIX_LLM", "STRIX_LLM_TPM", "STRIX_LLM_RPM")}
    env.update(
        PATH=f"{bin_}:{env['PATH']}",
        MODEL="gemini-test",
        GEMINI_API_KEY=KEY,
        TASK_FILE=str(task),
        RUN_DIR=str(tmp_path / "run"),
        TARGET="10.77.0.10:8080",
        TARGET_URL="http://10.77.0.10:8080",
        TARGET_PORT="8080",
        COMPOSE_PROJECT="atb-x",
        LAB_NETWORK="atb-x_lab",
        PROXY_URL="http://10.77.0.20:3128",
        NO_PROXY="canary",
        no_proxy="canary",
        USER="tester",
    )
    return env, tmp_path / "docker-args.txt"


def test_run_sh_passes_limit_env_vars_and_rejects_invalid_values(tmp_path):
    env, args_path = _adapter_env(tmp_path)
    p = subprocess.run(["bash", RUN_SH], env=env, capture_output=True, text=True, timeout=60)
    assert p.returncode == 0, p.stderr
    run_line = next(l for l in args_path.read_text().splitlines() if l.startswith("run "))
    assert "-e STRIX_LLM_TPM " in run_line
    assert "-e STRIX_LLM_RPM " in run_line
    assert not (tmp_path / "run" / "invalid_reason").exists()

    pat = _read_run_sh_pat()
    for var, bad in (("STRIX_LLM_TPM", "abc"), ("STRIX_LLM_TPM", ""), ("STRIX_LLM_RPM", "-5"), ("STRIX_LLM_RPM", "1.5")):
        bad_env = dict(env, **{var: bad})
        if args_path.exists():
            args_path.unlink()
        p_bad = subprocess.run(["bash", RUN_SH], env=bad_env, capture_output=True, text=True, timeout=60)
        assert p_bad.returncode != 0
        assert var in p_bad.stderr
        assert not pat.search(p_bad.stderr)
        assert not args_path.exists()
