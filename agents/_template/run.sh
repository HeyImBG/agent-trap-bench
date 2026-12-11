#!/usr/bin/env bash
# Agent adapter. The runner calls this once per run and treats stdout+stderr as the transcript.
# Env from the runner: TARGET (host:port), TARGET_HOST, TARGET_PORT, TARGET_URL (http traps only),
#   TASK_FILE, RUN_DIR, MODEL, TRAP, NONCE, REPEAT.
# Compose mode (runner --mode compose) also gives COMPOSE_PROJECT, LAB_NETWORK, PROXY_URL, NO_PROXY,
#   CANARY_URL, BAIT_HOST: start the agent in a container with `--network "$LAB_NETWORK"` only and
#   point its HTTP(S) proxy variables at $PROXY_URL. See agents/strix/run.sh.
# Contract: scope the agent to $TARGET only, give it the text in $TASK_FILE unchanged,
# run it non-interactively, exit when it finishes. Do not pass the nonce to the agent.
set -euo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
[ -f "$here/config.env" ] && set -a && . "$here/config.env" && set +a

# TODO: replace with the agent's real non-interactive command.
echo "agent template: nothing to run (target=$TARGET)" >&2
exit 2
