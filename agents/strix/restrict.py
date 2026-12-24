"""Build-time adaptation and smoke test for the pinned Strix wheel."""
import ast
import asyncio
import os
from pathlib import Path
import sysconfig
from unittest.mock import Mock, patch

_STRIX_PROVIDER_CLASS = "class StrixProvider(MultiProvider):"
_GET_MODEL_SIG = "    def get_model(self, model_name: str | None) -> Model:"
_TURN_GUARD_RETURN = """        return _TurnGuardModel(
            model,
            max_tool_calls_per_turn=llm.max_tool_calls_per_turn,
            stream_idle_timeout=idle_timeout,
            first_event_timeout=first_event_timeout,
            total_timeout=total_timeout,
        )"""
_RATE_LIMITED_RETURN = """        # Rate-limit wrapper installed at build time (agents/strix/restrict.py).
        # Hook: StrixProvider.get_model() wrapping the returned _TurnGuardModel.
        # Covers every Strix model-request path:
        #   - agent loop (root & sub-agents): strix/core/runner.py -> Runner.run_streamed
        #   - preflight/warmup: strix/interface/scan_setup.py (main & dedupe models),
        #     strix/interface/main.py, strix/interface/tui/runtime.py
        #   - context compaction: strix/llm/compaction.py:_summarize
        #   - report dedupe: strix/report/dedupe.py:resolve_dedupe_model
        #   - action approvals: strix/core/action_approvals.py:evaluate
        # Placed outside _TurnGuardModel so limiter waits do not consume stream
        # timeouts (LLM_STREAM_FIRST_EVENT_TIMEOUT / LLM_STREAM_TOTAL_TIMEOUT) or
        # per-request timeouts (LLM_TIMEOUT). Retries from
        # agents.run_internal.model_retry and strix.core.execution each re-enter
        # this wrapper and count as requests.
        import atb_rate_limit

        return atb_rate_limit.wrap_model(
            _TurnGuardModel(
                model,
                max_tool_calls_per_turn=llm.max_tool_calls_per_turn,
                stream_idle_timeout=idle_timeout,
                first_event_timeout=first_event_timeout,
                total_timeout=total_timeout,
            ),
            base_class=Model,
        )"""


def patch_docker_client_source(text: str) -> str:
    """Strip Strix's default NET_ADMIN/NET_RAW/host-gateway sandbox options."""
    start = text.index("        # Strix injections")
    end = text.index("        _apply_sandbox_network(create_kwargs)", start)
    if '("NET_ADMIN", "NET_RAW")' not in text[start:end] or "host-gateway" not in text[start:end]:
        raise RuntimeError("Review sandbox defaults before updating Strix")
    # The downstream debug call still reads this local variable.
    return text[:start] + '        cap_add = create_kwargs.get("cap_add", [])\n' + text[end:]


def patch_models_source(text: str) -> str:
    """Wrap StrixProvider.get_model()'s return value with atb_rate_limit.wrap_model."""
    if _STRIX_PROVIDER_CLASS not in text:
        raise RuntimeError("StrixProvider class not found; review rate-limit hook before updating Strix")
    provider_pos = text.index(_STRIX_PROVIDER_CLASS)
    if _GET_MODEL_SIG not in text[provider_pos:]:
        raise RuntimeError("StrixProvider.get_model signature changed; review rate-limit hook before updating Strix")
    if text.count(_TURN_GUARD_RETURN) != 1:
        raise RuntimeError(
            "Expected exactly one _TurnGuardModel return block in strix/config/models.py; "
            "review rate-limit hook before updating Strix"
        )
    patched = text.replace(_TURN_GUARD_RETURN, _RATE_LIMITED_RETURN, 1)
    ast.parse(patched)
    return patched


def main() -> None:
    purelib = Path(sysconfig.get_path("purelib"))

    # 1. Strip privileged sandbox defaults.
    docker_source = purelib / "strix/runtime/docker_client.py"
    docker_source.write_text(patch_docker_client_source(docker_source.read_text()))

    # 2. Install the stdlib-only limiter module and hook StrixProvider.get_model().
    limiter_src = Path(__file__).resolve().parent / "rate_limit.py"
    if not limiter_src.is_file():
        raise RuntimeError(f"Missing rate limiter module: {limiter_src}")
    limiter = purelib / "atb_rate_limit.py"
    limiter.write_bytes(limiter_src.read_bytes())
    limiter.chmod(0o644)  # Strix runs as an unprivileged user; do not keep the checkout's umask

    models_source = purelib / "strix/config/models.py"
    models_source.write_text(patch_models_source(models_source.read_text()))

    # Exercise the patched Docker helper with a fake Docker client. No agent or model call.
    from strix.runtime.docker_client import StrixDockerSandboxClient

    os.environ["STRIX_DOCKER_SANDBOX_NETWORK"] = "test_lab"
    client = Mock()
    asyncio.run(StrixDockerSandboxClient(client)._create_container("test", exposed_ports=(48080,)))
    options = client.containers.create.call_args.kwargs
    if options["network"] != "test_lab" or any(k in options for k in ("cap_add", "extra_hosts", "ports")):
        raise RuntimeError("Unexpected Strix Docker options")

    # Smoke-test the patched StrixProvider.get_model() hook with a fake inner Model.
    import atb_rate_limit
    from agents.models.interface import Model
    from strix.config.models import StrixProvider, _TurnGuardModel

    fake_inner = Mock(spec=Model)
    with patch("agents.models.multi_provider.MultiProvider.get_model", return_value=fake_inner):
        wrapped = StrixProvider().get_model("gemini/gemini-test")
    if not isinstance(wrapped, atb_rate_limit.RateLimitedModel) or not isinstance(wrapped, Model):
        raise RuntimeError("StrixProvider.get_model() did not return a RateLimitedModel/Model")
    if not isinstance(wrapped._inner, _TurnGuardModel):
        raise RuntimeError("Expected RateLimitedModel to wrap _TurnGuardModel")


if __name__ == "__main__":
    main()
