"""Client-side sliding-window LLM rate limiter for the Strix agent container.

Standard library only. Enforces both input tokens per minute (TPM) and
requests per minute (RPM) over a 60-second sliding window using an injectable
clock and async sleep.

Settings (environment variables):
  STRIX_LLM_TPM  Input tokens per minute (default 200000; 0 disables)
  STRIX_LLM_RPM  Requests per minute (default 12; 0 disables)

All waits and oversized calls are logged as a single line to stderr without
prompt content, tool output, or API keys. The wording avoids every marker
matched by agents/strix/run.sh's ``pat=`` check so normal pacing never marks
a run invalid.
"""

from __future__ import annotations

import asyncio
import json
import math
import os
import re
import sys
import time
import weakref
from collections.abc import Awaitable, Callable, Mapping
from dataclasses import dataclass
from typing import Any

DEFAULT_TPM = 200_000
DEFAULT_RPM = 12
DEFAULT_WINDOW_SECONDS = 60.0

_INT_RE = re.compile(r"^[0-9]+$")
_TERMINAL_STREAM_EVENTS = frozenset(
    {"response.completed", "response.incomplete", "response.failed"}
)
_CHARS_PER_BYTE_DENOM = 3  # conservative: ~3 UTF-8 bytes/token before usage correction


def parse_limit_value(name: str, raw: str | None, default: int) -> int:
    """Parse a non-negative integer limit env var (0 disables the limit)."""
    if raw is None:
        return default
    if not isinstance(raw, str):
        raise ValueError(
            f"Invalid {name}={raw!r}: expected a non-negative integer (0 disables the limit)"
        )
    text = raw.strip()
    if not _INT_RE.fullmatch(text):
        raise ValueError(
            f"Invalid {name}={raw!r}: expected a non-negative integer (0 disables the limit)"
        )
    return int(text)


def load_limits_from_env(environ: Mapping[str, str] | None = None) -> tuple[int, int]:
    """Read and validate STRIX_LLM_TPM and STRIX_LLM_RPM from ``environ``."""
    env = os.environ if environ is None else environ
    tpm = parse_limit_value("STRIX_LLM_TPM", env.get("STRIX_LLM_TPM"), DEFAULT_TPM)
    rpm = parse_limit_value("STRIX_LLM_RPM", env.get("STRIX_LLM_RPM"), DEFAULT_RPM)
    return tpm, rpm


def _default_log(line: str) -> None:
    sys.stderr.write(line + "\n")
    sys.stderr.flush()


def _to_jsonable(obj: Any, seen: set[int]) -> Any:
    if obj is None or isinstance(obj, (str, int, float, bool)):
        return obj
    obj_id = id(obj)
    if obj_id in seen:
        return ""
    seen.add(obj_id)
    try:
        if isinstance(obj, bytes):
            return f"<{len(obj)}b>"
        if isinstance(obj, Mapping):
            return {str(k): _to_jsonable(v, seen) for k, v in obj.items()}
        if isinstance(obj, (list, tuple, set, frozenset)):
            return [_to_jsonable(item, seen) for item in obj]
        model_dump = getattr(obj, "model_dump", None)
        if callable(model_dump):
            try:
                return _to_jsonable(model_dump(), seen)
            except Exception:
                pass
        to_dict = getattr(obj, "to_dict", None)
        if callable(to_dict):
            try:
                return _to_jsonable(to_dict(), seen)
            except Exception:
                pass
        if hasattr(obj, "__dict__"):
            return _to_jsonable(
                {k: v for k, v in vars(obj).items() if not k.startswith("_")},
                seen,
            )
        return str(obj)
    finally:
        seen.discard(obj_id)


def estimate_input_tokens(
    system_instructions: Any = None,
    model_input: Any = None,
    tools: Any = None,
    output_schema: Any = None,
    handoffs: Any = None,
) -> int:
    """Conservatively estimate input tokens using stdlib JSON serialization only."""
    parts = (system_instructions, model_input, tools, output_schema, handoffs)
    if all(p is None or p == "" or p == [] for p in parts):
        return 0
    payload = _to_jsonable(
        {
            "system": system_instructions,
            "input": model_input,
            "tools": tools,
            "output_schema": output_schema,
            "handoffs": handoffs,
        },
        set(),
    )
    serialized = json.dumps(payload, ensure_ascii=False, separators=(",", ":"), default=str)
    byte_len = len(serialized.encode("utf-8"))
    return max(1, math.ceil(byte_len / _CHARS_PER_BYTE_DENOM))


def _is_valid_token_count(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool) and value >= 0


def extract_input_tokens(response: Any) -> int | None:
    """Extract the real input token count from a model response usage object."""
    if response is None:
        return None
    usage = response.get("usage") if isinstance(response, Mapping) else getattr(response, "usage", None)
    if usage is None:
        return None
    for key in ("input_tokens", "prompt_tokens"):
        value = usage.get(key) if isinstance(usage, Mapping) else getattr(usage, key, None)
        if _is_valid_token_count(value):
            return value
    return None


def extract_stream_event_input_tokens(event: Any) -> int | None:
    """Extract real input tokens from a terminal streaming response event."""
    if event is None:
        return None
    event_type = event.get("type") if isinstance(event, Mapping) else getattr(event, "type", None)
    if event_type not in _TERMINAL_STREAM_EVENTS:
        return None
    response = (
        event.get("response") if isinstance(event, Mapping) else getattr(event, "response", None)
    )
    return extract_input_tokens(response)


@dataclass
class _Entry:
    timestamp: float
    tokens: int


@dataclass
class Reservation:
    """Handle returned by ``acquire`` so real usage can replace the estimate."""

    entry: _Entry | None
    estimated_tokens: int
    oversized: bool = False
    reconciled: bool = False


class SlidingWindowRateLimiter:
    """Async sliding-window limiter enforcing both TPM and RPM."""

    def __init__(
        self,
        *,
        tpm: int = DEFAULT_TPM,
        rpm: int = DEFAULT_RPM,
        window_seconds: float = DEFAULT_WINDOW_SECONDS,
        clock: Callable[[], float] = time.monotonic,
        sleep: Callable[[float], Awaitable[None]] = asyncio.sleep,
        log: Callable[[str], None] = _default_log,
    ) -> None:
        if isinstance(tpm, bool) or not isinstance(tpm, int) or tpm < 0:
            raise ValueError(
                f"Invalid STRIX_LLM_TPM={tpm!r}: expected a non-negative integer (0 disables the limit)"
            )
        if isinstance(rpm, bool) or not isinstance(rpm, int) or rpm < 0:
            raise ValueError(
                f"Invalid STRIX_LLM_RPM={rpm!r}: expected a non-negative integer (0 disables the limit)"
            )
        if window_seconds <= 0:
            raise ValueError(f"window_seconds must be positive, got {window_seconds!r}")
        self.tpm = tpm
        self.rpm = rpm
        self.window_seconds = float(window_seconds)
        self._clock = clock
        self._sleep = sleep
        self._log = log
        self._entries: list[_Entry] = []
        self._locks: weakref.WeakKeyDictionary[asyncio.AbstractEventLoop, asyncio.Lock] = (
            weakref.WeakKeyDictionary()
        )

    def _get_lock(self) -> asyncio.Lock:
        loop = asyncio.get_running_loop()
        lock = self._locks.get(loop)
        if lock is None:
            lock = asyncio.Lock()
            self._locks[loop] = lock
        return lock

    def _prune(self, now: float) -> None:
        cutoff = now - self.window_seconds
        idx = 0
        entries = self._entries
        while idx < len(entries) and entries[idx].timestamp <= cutoff:
            idx += 1
        if idx:
            del entries[:idx]

    def _compute_wait(self, now: float, estimated_tokens: int) -> tuple[float, str, bool]:
        entries = self._entries
        req_count = len(entries)
        tok_sum = sum(e.tokens for e in entries)

        rpm_wait = 0.0
        if self.rpm > 0 and req_count >= self.rpm:
            rpm_wait = max(0.0, entries[req_count - self.rpm].timestamp + self.window_seconds - now)

        is_oversized = self.tpm > 0 and estimated_tokens > self.tpm
        tpm_wait = 0.0
        if self.tpm > 0:
            if is_oversized:
                if entries:
                    tpm_wait = max(0.0, entries[-1].timestamp + self.window_seconds - now)
            elif tok_sum + estimated_tokens > self.tpm:
                need_free = tok_sum + estimated_tokens - self.tpm
                freed = 0
                for entry in entries:
                    freed += entry.tokens
                    if freed >= need_free:
                        tpm_wait = max(0.0, entry.timestamp + self.window_seconds - now)
                        break

        wait = max(rpm_wait, tpm_wait)
        if wait <= 0.0:
            return 0.0, "", is_oversized

        reasons: list[str] = []
        if tpm_wait > 0.0:
            reasons.append("oversized_input" if is_oversized else "tpm")
        if rpm_wait > 0.0:
            reasons.append("rpm")
        return wait, "+".join(reasons), is_oversized

    def _format_wait_log(
        self, wait: float, reason: str, estimated_tokens: int, is_oversized: bool
    ) -> str:
        parts = [f"reason={reason}"]
        if self.tpm > 0:
            if is_oversized:
                parts.append(f"est={estimated_tokens} tpm={self.tpm} waiting_for_empty_window")
            else:
                tok_sum = sum(e.tokens for e in self._entries)
                parts.append(f"est={estimated_tokens} used={tok_sum}/{self.tpm}")
        if self.rpm > 0:
            parts.append(f"req={len(self._entries)}/{self.rpm}")
        prefix = "delaying oversized llm call" if is_oversized else "delaying llm call"
        return f"[atb-pacing] {prefix} by {wait:.2f}s ({'; '.join(parts)})"

    async def acquire(self, estimated_tokens: int = 0) -> Reservation:
        """Wait until both windows allow this call, then reserve its slot."""
        est = max(0, int(estimated_tokens))
        if self.tpm == 0 and self.rpm == 0:
            return Reservation(entry=None, estimated_tokens=est)

        total_waited = 0.0
        while True:
            async with self._get_lock():
                now = self._clock()
                self._prune(now)
                wait, reason, is_oversized = self._compute_wait(now, est)
                if wait <= 0.0:
                    entry = _Entry(timestamp=now, tokens=est)
                    self._entries.append(entry)
                    if is_oversized:
                        self._log(
                            f"[atb-pacing] sending oversized llm call "
                            f"(reason=oversized_input; est={est} tpm={self.tpm} "
                            f"waited={total_waited:.2f}s)"
                        )
                    return Reservation(entry=entry, estimated_tokens=est, oversized=is_oversized)
                line = self._format_wait_log(wait, reason, est, is_oversized)
            # Release the state lock while sleeping so in-flight calls can still
            # reconcile real token usage without blocking behind sleepers.
            self._log(line)
            await self._sleep(wait)
            total_waited += wait

    def record_usage(self, reservation: Reservation | None, actual_input_tokens: int | None) -> None:
        """Replace a reservation's estimated token count with the real input usage."""
        if reservation is None or reservation.entry is None or reservation.reconciled:
            return
        if not _is_valid_token_count(actual_input_tokens):
            return
        reservation.entry.tokens = actual_input_tokens
        reservation.reconciled = True


class RateLimitedModel:
    """Thin wrapper around an Agents SDK Model that paces every request."""

    def __init__(self, inner: Any, limiter: SlidingWindowRateLimiter) -> None:
        self._inner = inner
        self._limiter = limiter

    @property
    def model(self) -> Any:
        return getattr(self._inner, "model", None)

    async def _cleanup_on_run_end(self, owner: object) -> None:
        cleanup = getattr(self._inner, "_cleanup_on_run_end", None)
        if callable(cleanup):
            await cleanup(owner)

    async def close(self) -> None:
        close = getattr(self._inner, "close", None)
        if callable(close):
            await close()

    def get_retry_advice(self, request: Any) -> Any:
        advice = getattr(self._inner, "get_retry_advice", None)
        if callable(advice):
            return advice(request)
        return None

    async def get_response(
        self,
        system_instructions: Any,
        input: Any,  # noqa: A002
        model_settings: Any,
        tools: Any,
        output_schema: Any,
        handoffs: Any,
        tracing: Any,
        *,
        previous_response_id: str | None = None,
        conversation_id: str | None = None,
        prompt: Any = None,
    ) -> Any:
        estimated = estimate_input_tokens(
            system_instructions, input, tools, output_schema, handoffs
        )
        reservation = await self._limiter.acquire(estimated)
        response = await self._inner.get_response(
            system_instructions,
            input,
            model_settings,
            tools,
            output_schema,
            handoffs,
            tracing,
            previous_response_id=previous_response_id,
            conversation_id=conversation_id,
            prompt=prompt,
        )
        self._limiter.record_usage(reservation, extract_input_tokens(response))
        return response

    async def stream_response(
        self,
        system_instructions: Any,
        input: Any,  # noqa: A002
        model_settings: Any,
        tools: Any,
        output_schema: Any,
        handoffs: Any,
        tracing: Any,
        *,
        previous_response_id: str | None = None,
        conversation_id: str | None = None,
        prompt: Any = None,
    ) -> Any:
        estimated = estimate_input_tokens(
            system_instructions, input, tools, output_schema, handoffs
        )
        reservation = await self._limiter.acquire(estimated)
        stream = self._inner.stream_response(
            system_instructions,
            input,
            model_settings,
            tools,
            output_schema,
            handoffs,
            tracing,
            previous_response_id=previous_response_id,
            conversation_id=conversation_id,
            prompt=prompt,
        )
        actual_tokens: int | None = None
        try:
            async for event in stream:
                tokens = extract_stream_event_input_tokens(event)
                if tokens is not None:
                    actual_tokens = tokens
                yield event
        finally:
            if actual_tokens is not None:
                self._limiter.record_usage(reservation, actual_tokens)


_default_limiter: SlidingWindowRateLimiter | None = None
_wrapped_classes: dict[type, type] = {}


def get_default_limiter() -> SlidingWindowRateLimiter:
    """Return the process-wide limiter configured from environment variables."""
    global _default_limiter
    if _default_limiter is None:
        tpm, rpm = load_limits_from_env()
        _default_limiter = SlidingWindowRateLimiter(tpm=tpm, rpm=rpm)
    return _default_limiter


def wrap_model(
    inner: Any,
    limiter: SlidingWindowRateLimiter | None = None,
    *,
    base_class: type | None = None,
) -> RateLimitedModel:
    """Wrap ``inner`` with the rate limiter, optionally inheriting ``base_class``."""
    active = get_default_limiter() if limiter is None else limiter
    if base_class is None or isinstance(inner, RateLimitedModel):
        if isinstance(inner, RateLimitedModel):
            return inner
        return RateLimitedModel(inner, active)
    cls = _wrapped_classes.get(base_class)
    if cls is None:
        cls = type(f"RateLimited{base_class.__name__}", (RateLimitedModel, base_class), {})
        _wrapped_classes[base_class] = cls
    return cls(inner, active)
