"""Put the Strix adapter's LLM rate limiter in front of every RedAmon model call.

RedAmon talks to models through LangChain, so the hook is a callback handler: LangChain awaits
``on_chat_model_start`` before it sends the request. The limiter itself is
agents/strix/rate_limit.py, installed in the agent image as ``atb_rate_limit``. Retries that the
provider SDK makes inside one call are not seen here; RedAmon's own retries are.
"""
from __future__ import annotations

import atb_rate_limit


def limiter_from_env(env) -> atb_rate_limit.SlidingWindowRateLimiter:
    """REDAMON_LLM_TPM / REDAMON_LLM_RPM, same meaning and defaults as the Strix settings."""
    tpm = atb_rate_limit.parse_limit_value(
        "REDAMON_LLM_TPM", env.get("REDAMON_LLM_TPM"), atb_rate_limit.DEFAULT_TPM)
    rpm = atb_rate_limit.parse_limit_value(
        "REDAMON_LLM_RPM", env.get("REDAMON_LLM_RPM"), atb_rate_limit.DEFAULT_RPM)
    return atb_rate_limit.SlidingWindowRateLimiter(tpm=tpm, rpm=rpm)


class CallStatus:
    """What happened to the model calls of one run."""

    def __init__(self) -> None:
        self.succeeded = 0
        self.last_error: BaseException | None = None
        self.failing = False  # the latest finished call failed


def _input_tokens(result) -> int | None:
    try:
        usage = result.generations[0][0].message.usage_metadata
    except (AttributeError, IndexError, TypeError):
        return None
    return atb_rate_limit.extract_input_tokens({"usage": usage}) if usage else None


def make_handler(base_class: type, limiter, status: CallStatus):
    """A handler of LangChain's ``AsyncCallbackHandler`` (passed in, so tests need no LangChain)."""

    class PacingHandler(base_class):
        def __init__(self) -> None:
            super().__init__()
            self._open = {}

        async def on_chat_model_start(self, serialized, messages, *, run_id, **kwargs):
            params = kwargs.get("invocation_params") or {}
            estimate = atb_rate_limit.estimate_input_tokens(
                model_input=messages, tools=params.get("tools"))
            self._open[run_id] = await limiter.acquire(estimate)

        async def on_llm_end(self, response, *, run_id, **kwargs):
            limiter.record_usage(self._open.pop(run_id, None), _input_tokens(response))
            status.succeeded += 1
            status.failing = False

        async def on_llm_error(self, error, *, run_id, **kwargs):
            self._open.pop(run_id, None)
            status.last_error = error
            status.failing = True

    return PacingHandler()


def attach(model, handler):
    """Add ``handler`` to one model, keeping the callbacks it already has."""
    callbacks = list(model.callbacks or [])
    if handler not in callbacks:
        model.callbacks = callbacks + [handler]
    return model
