"""Build-time check of the adapter against the pinned RedAmon code. No network, no model call."""
import asyncio

from langchain_core.callbacks import AsyncCallbackHandler
from langchain_core.language_models.fake_chat_models import FakeListChatModel

import headless
import pacing


def main() -> None:
    import orchestrator  # noqa: F401  everything the run imports
    import decision_check  # noqa: F401
    from llm_builder import provider_error_kind  # noqa: F401
    from orchestrator_helpers import llm_setup
    from orchestrator_helpers.config import create_config  # noqa: F401

    limiter = pacing.limiter_from_env({"REDAMON_LLM_TPM": "1000", "REDAMON_LLM_RPM": "5"})
    status = pacing.CallStatus()
    handler = pacing.make_handler(AsyncCallbackHandler, limiter, status)

    # The hook must reach the model that RedAmon's own settings path builds.
    headless.hook_models(handler)
    built = llm_setup._build_llm_from_settings(
        "gpt-atb", {"USER_LLM_PROVIDERS": [{"providerType": "openai", "apiKey": "not-a-key"}]})
    if handler not in (built.callbacks or []):
        raise RuntimeError("RedAmon built a model without the rate limiter")

    fake = pacing.attach(FakeListChatModel(responses=["ok", "ok"]), handler)

    async def call():
        await fake.ainvoke("hello")
        return [chunk async for chunk in fake.astream("hello")]

    asyncio.run(call())
    if status.succeeded != 2 or len(limiter._entries) != 2:
        raise RuntimeError(f"calls not paced: ok={status.succeeded} windows={len(limiter._entries)}")
    if not headless.sandbox_spec().startswith("name redamon-kali-"):
        raise RuntimeError("unexpected sandbox name")


if __name__ == "__main__":
    main()
