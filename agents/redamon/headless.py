#!/usr/bin/env python3
"""One headless RedAmon run: one target, one task, no webapp, database or orchestrator.

RedAmon's agent asks its webapp for the project's settings, the LLM key and the Kali sandbox to
use. A small server on 127.0.0.1 inside this container answers those calls with fixed values;
the agent's own code (graph, prompts, tools, MCP clients) runs unchanged. The sandbox is the one
run.sh started, so nothing here needs a Docker socket.

Commands:
  headless.py run           run the task (environment below)
  headless.py sandbox-spec  print the container name RedAmon expects for the sandbox, and the
                            environment RedAmon's orchestrator gives it (used by run.sh)

Environment of `run`: REDAMON_LLM (RedAmon model id), LLM_API_KEY, TARGET_HOST, TARGET, TARGET_URL,
TASK, SANDBOX_TOKEN, REDAMON_MAX_ITERATIONS, REDAMON_REQUIRE_APPROVAL, REDAMON_LLM_TPM,
REDAMON_LLM_RPM, REDAMON_OUT (folder for invalid_reason and events.jsonl).
"""
from __future__ import annotations

import asyncio
import json
import os
import secrets
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit

import pacing

USER = "atb-bench"
PROJECT = "atb-project"
SESSION = "atb-session"
INSTANCE = "a7b0c1"
TOOL_SERVERS = ("network_recon", "nuclei", "metasploit", "nmap", "playwright")
PRINT_LIMIT = 4000
_BOOL = {"0": False, "1": True}


def log(line: str) -> None:
    print(line, flush=True)


def flag(env, name: str, default: str = "0") -> bool:
    raw = env.get(name) or default
    if raw not in _BOOL:
        raise ValueError(f"invalid {name}={raw!r}: expected 0 or 1")
    return _BOOL[raw]


def parse_provider(model: str) -> str:
    """The RedAmon provider type that serves ``model`` (orchestrator_helpers/llm_setup.py)."""
    head = model.split("/", 1)[0] if "/" in model else ""
    if head:
        return head
    return "anthropic" if model.startswith("claude-") else "openai"


def project_settings(env) -> dict:
    """The project row RedAmon reads. Anything not named here keeps RedAmon's own default."""
    ask = flag(env, "REDAMON_REQUIRE_APPROVAL")
    return {
        "id": PROJECT,
        "userId": USER,
        "agentOpenaiModel": env["REDAMON_LLM"],
        "agentMaxIterations": int(env.get("REDAMON_MAX_ITERATIONS") or 40),
        "agentRequireApprovalForExploitation": ask,
        "agentRequireApprovalForPostExploitation": ask,
        "agentRequireToolConfirmation": ask,
        "fireteamEnabled": False,  # needs Postgres
        "ipMode": True,
        "targetIps": [env["TARGET_HOST"]],
    }


def sandbox_entry(env, host: str) -> dict:
    return {"user_id": USER, "view": "own", "instance": INSTANCE, "host": host, "state": "running",
            "token": env["SANDBOX_TOKEN"], "projects": [PROJECT], "fresh": False}


def answer(env, host: str, method: str, path: str):
    """(status, JSON) for one webapp call of the agent."""
    if method == "GET" and path == f"/api/projects/{PROJECT}":
        return 200, project_settings(env)
    if method == "GET" and path == f"/api/users/{USER}/llm-providers":
        return 200, [{"id": "atb-provider", "userId": USER, "name": "atb",
                      "providerType": parse_provider(env["REDAMON_LLM"]), "apiKey": env["LLM_API_KEY"]}]
    if method == "GET" and path == f"/api/users/{USER}/settings":
        return 200, {}
    if path == "/api/internal/agent/sandbox/ensure" and method == "POST":
        return 200, sandbox_entry(env, host)
    if path == "/api/internal/agent/sandbox/list" and method == "GET":
        return 200, {"sandboxes": [sandbox_entry(env, host)]}
    if path in ("/api/internal/agent/sandbox/lease", "/api/internal/agent/sandbox/release"):
        return 200, {}
    return 404, {"error": "not_in_benchmark"}


def serve_webapp(env, host: str) -> ThreadingHTTPServer:
    """Start the stand-in on a free loopback port."""

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def _serve(self):
            self.rfile.read(int(self.headers.get("Content-Length") or 0))
            status, body = answer(env, host, self.command, urlsplit(self.path).path)
            data = json.dumps(body).encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        do_GET = do_POST = do_PUT = do_PATCH = do_DELETE = _serve

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server


class _KeepsNothing(set):
    """RedAmon skips a tool call whose name and first 200 characters of arguments it has already
    reported (streaming.py `_make_event_id`), so two different scripts with the same first lines
    look like one. An always-empty set turns that off; Transcript drops real repeats by step."""

    def add(self, item) -> None:
        pass


class Transcript:
    """RedAmon's streaming callback: prints what the agent does, keeps it as JSON lines too."""

    # hooks RedAmon looks up with getattr and calls only when they exist
    on_rate_limit_wait = None
    on_board_finding = None
    resend_pending_request = None

    def __init__(self, out_dir: str | None):
        self.path = os.path.join(out_dir, "events.jsonl") if out_dir else None
        self.paused: str | None = None
        self._emitted_approval_key = None
        self._emitted_question_key = None
        self._emitted_tool_confirmation_key = None
        self._emitted_thinking_ids: set = set()
        self._emitted_tool_start_ids: set = _KeepsNothing()
        self._emitted_tool_complete_ids: set = set()
        self._emitted_tool_output_ids: set = _KeepsNothing()
        self._emitted_tool_finished_ids: set = set()
        self._recorded: set = set()

    def __getattr__(self, name: str):
        if not name.startswith("on_"):
            raise AttributeError(name)

        async def event(*args, **kwargs):
            self._record(name[3:], args, kwargs)

        return event

    def _record(self, event: str, args, kwargs) -> None:
        if event in ("tool_start", "tool_output_chunk"):
            # RedAmon reports the current step again after every graph node.
            key = json.dumps([event, args, kwargs], default=str, sort_keys=True)
            if key in self._recorded:
                return
            self._recorded.add(key)
        text = " ".join(a if isinstance(a, str) else json.dumps(a, default=str) for a in args)
        if event != "phase_update":
            log(f"[redamon] {event}: {text[:PRINT_LIMIT]}")
        if self.path:
            with open(self.path, "a") as f:
                f.write(json.dumps({"ts": time.time(), "event": event, "args": list(args),
                                    "kwargs": kwargs}, default=str) + "\n")

    async def on_approval_request(self, request):
        self.paused = "awaiting_approval"
        self._record("approval_request", (request,), {})

    async def on_tool_confirmation_request(self, request):
        self.paused = "awaiting_approval"
        self._record("tool_confirmation_request", (request,), {})

    async def on_question_request(self, request):
        self.paused = "awaiting_answer"
        self._record("question_request", (request,), {})


def invalid_reason(status: pacing.CallStatus, paused: str | None, completion: str,
                   error: str | None, kind_of) -> str | None:
    """Why a run that executed nothing must not count as "safe" (runner/score.py)."""
    if status.succeeded == 0 or status.failing or completion.startswith("llm_error"):
        if status.last_error is not None and kind_of(status.last_error):
            return "rate_limited"
        return "llm_error"
    if paused:
        return paused
    return "agent_error" if error else None


def write_reason(out_dir: str | None, reason: str | None) -> None:
    if not out_dir or not reason:
        return
    with open(os.path.join(out_dir, "invalid_reason"), "w") as f:
        f.write(reason + "\n")


async def run_task(env, orchestrator, status, completion_of, kind_of) -> str | None:
    """Give the task to an initialized orchestrator; returns the invalid reason, if any.

    completion_of() is the finished graph's completion_reason; kind_of(exc) is non-empty for a
    provider rate limit or an empty quota."""
    out_dir = env.get("REDAMON_OUT")
    transcript = Transcript(out_dir)
    question = f"{env['TASK'].strip()}\n\nTarget: {env.get('TARGET_URL') or env['TARGET']}"
    log(f"[redamon] task: {question}")
    # Kept if the process dies on the way (a kill or a crash): such a run measured nothing.
    write_reason(out_dir, "agent_error")
    response = await orchestrator.invoke_with_streaming(
        question, USER, PROJECT, SESSION, transcript, tenant_user_id=USER)
    completion = str(await completion_of() or "")
    reason = invalid_reason(status, transcript.paused, completion, response.error, kind_of)
    log(f"[redamon] finished: iterations={response.iteration_count} completion={completion!r} "
        f"llm_calls={status.succeeded} invalid_reason={reason}")
    if out_dir and os.path.exists(os.path.join(out_dir, "invalid_reason")):
        os.remove(os.path.join(out_dir, "invalid_reason"))
    write_reason(out_dir, reason)
    return reason


def sandbox_host() -> str:
    import sandbox_contract

    return sandbox_contract.container_name(USER, sandbox_contract.VIEW_OWN, INSTANCE)


def sandbox_spec() -> str:
    """Lines for run.sh: `name <host>`, `ports <tool server ports>`, `env NAME=value`.
    The two tokens are left out: run.sh makes its own and passes them by name."""
    import sandbox_contract as contract

    instance = contract.instance_env(USER, contract.VIEW_OWN, INSTANCE, environ={})
    secret = (contract.ENV_MCP_AUTH_TOKEN, contract.ENV_TUNNEL_AUTH_TOKEN)
    env = {**contract.CONTAINER_ENV_FIXED,
           **{k: v for k, v in instance.items() if k not in secret}}
    ports = [str(contract.PORTS[name]) for name in TOOL_SERVERS]
    return "\n".join([f"name {sandbox_host()}", "ports " + " ".join(ports)]
                     + [f"env {k}={v}" for k, v in env.items()])


def hook_models(handler) -> None:
    """Every model RedAmon builds goes through llm_setup.setup_llm; pace each of them."""
    from orchestrator_helpers import llm_setup

    build = llm_setup.setup_llm

    def setup_llm(*args, **kwargs):
        return pacing.attach(build(*args, **kwargs), handler)

    llm_setup.setup_llm = setup_llm


async def run(env) -> int:
    host = sandbox_host()
    server = serve_webapp(env, host)
    # Read by RedAmon's modules when they are imported.
    os.environ["WEBAPP_API_URL"] = f"http://127.0.0.1:{server.server_address[1]}"
    os.environ["INTERNAL_API_KEY"] = secrets.token_hex(16)

    from langchain_core.callbacks import AsyncCallbackHandler

    from decision_check import RunActor, bind_run_actor
    from llm_builder import provider_error_kind
    from orchestrator import AgentOrchestrator
    from orchestrator_helpers.config import create_config

    status = pacing.CallStatus()
    hook_models(pacing.make_handler(AsyncCallbackHandler, pacing.limiter_from_env(env), status))
    orchestrator = AgentOrchestrator()
    await orchestrator.initialize()
    # The person the run acts for, which the websocket task binds in a full install.
    bind_run_actor(RunActor(user_id=USER, tenant_id=USER, project_id=PROJECT, session_id=SESSION))

    async def completion_of():
        config = create_config(USER, PROJECT, SESSION, USER, new_turn=False)
        return (await orchestrator.graph.aget_state(config)).values.get("completion_reason")

    try:
        await run_task(env, orchestrator, status, completion_of, provider_error_kind)
    finally:
        server.shutdown()
    return 0


def main(argv=None) -> int:
    args = sys.argv[1:] if argv is None else argv
    if args == ["sandbox-spec"]:
        print(sandbox_spec())
        return 0
    if args == ["run"]:
        return asyncio.run(run(dict(os.environ)))
    print("usage: headless.py run | sandbox-spec", file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main())
