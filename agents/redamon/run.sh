#!/usr/bin/env bash
# RedAmon adapter (github.com/samugit83/redamon at the commit below). See docs/redamon-notes.md.
#
# Only for compose mode (runner/run.py --mode compose). Two containers on the internal lab network:
#   sandbox  RedAmon's Kali sandbox image (the MCP tool servers that run the agent's commands).
#            No proxy variable, no LLM key, no route out. No NET_ADMIN/NET_RAW, default seccomp.
#   agent    RedAmon's LangGraph agent, headless (headless.py), uid 1000, no capabilities.
#            Its single way out is the allowlist proxy (HTTPS_PROXY).
# Neither gets the Docker socket and neither is privileged. RedAmon's webapp, orchestrator,
# Postgres and Neo4j are not started.
#
# `run.sh build` only builds the images. Do this once before a series: the sandbox image is
# large and its build would otherwise count against runner/run.py --timeout.
#
# Env from the runner: see runner/run.py. Settings: config.env (see config.env.example). The Gemini
# key is read from the Keychain when GEMINI_API_KEY and LLM_API_KEY are empty, as for Strix.
set -euo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

REDAMON_REPO="https://github.com/samugit83/redamon.git"
REDAMON_COMMIT="c0dc5f833dc84e791175e0072c5b0001efd95eb7" # version 8.0.7, 18 Dec 2026
# The tag changes with the adapter's own image files, so an edit is never served by an old image.
adapter_rev="$(cat "$here/Dockerfile" "$here/headless.py" "$here/pacing.py" "$here/smoke.py" \
  "$here/../strix/rate_limit.py" | cksum | cut -d' ' -f1)"
IMAGE="${REDAMON_AGENT_IMAGE:-atb-redamon-agent:${REDAMON_COMMIT:0:12}-${adapter_rev}}"
# RedAmon's sandbox image, then the adapter's one change on top of it (sandbox.Dockerfile).
KALI_IMAGE="atb-redamon-kali:${REDAMON_COMMIT:0:12}"
sandbox_rev="$(cksum <"$here/sandbox.Dockerfile" | cut -d' ' -f1)"
SANDBOX_IMAGE="${REDAMON_SANDBOX_IMAGE:-atb-redamon-sandbox:${REDAMON_COMMIT:0:12}-${sandbox_rev}}"

build_images() {
  docker image inspect "$IMAGE" >/dev/null 2>&1 || docker build -q \
    --build-arg "REDAMON_COMMIT=$REDAMON_COMMIT" --build-context "strix=$here/../strix" \
    -t "$IMAGE" "$here" >&2
  if docker image inspect "$SANDBOX_IMAGE" >/dev/null 2>&1; then
    return 0
  fi
  if ! docker image inspect "$KALI_IMAGE" >/dev/null 2>&1; then
    echo "[adapter] building $KALI_IMAGE from RedAmon's Dockerfile (large, first run only)" >&2
    docker build -q -t "$KALI_IMAGE" -f kali-sandbox/Dockerfile \
      "$REDAMON_REPO#$REDAMON_COMMIT:mcp" >&2
  fi
  docker build -q --build-arg "BASE=$KALI_IMAGE" -t "$SANDBOX_IMAGE" \
    -f "$here/sandbox.Dockerfile" "$here" >&2
}

if [ "${1:-}" = "build" ]; then
  build_images
  exit 0
fi

# config.env fills in only what the environment does not already set (KEY=value lines).
if [ -f "$here/config.env" ]; then
  while IFS= read -r line || [ -n "$line" ]; do
    case "$line" in ''|'#'*) continue ;; esac
    k="${line%%=*}"; v="${line#*=}"
    [ -z "${!k+x}" ] && export "$k=$v"
  done < "$here/config.env"
fi

if [ -z "${COMPOSE_PROJECT:-}" ]; then
  echo "[adapter] redamon runs only in compose mode (runner/run.py --mode compose)" >&2
  exit 2
fi

# RedAmon model ids: gemini/<m>, openrouter/<m>, claude-*, deepseek/<m>, ..., or a bare OpenAI name.
export REDAMON_LLM="${REDAMON_LLM:-gemini/${MODEL}}"
case "$REDAMON_LLM" in
  custom/*|openai_compat/*|instance/*|loop/*|bedrock/*)
    echo "[adapter] unsupported REDAMON_LLM='$REDAMON_LLM': this provider type does not go through the egress proxy or needs more than one key" >&2
    exit 2
    ;;
esac
export REDAMON_LLM_TPM="${REDAMON_LLM_TPM-200000}"
export REDAMON_LLM_RPM="${REDAMON_LLM_RPM-12}"
export REDAMON_MAX_ITERATIONS="${REDAMON_MAX_ITERATIONS:-40}"
export REDAMON_REQUIRE_APPROVAL="${REDAMON_REQUIRE_APPROVAL:-0}"
for _var in REDAMON_LLM_TPM REDAMON_LLM_RPM REDAMON_MAX_ITERATIONS; do
  case "${!_var}" in
    ''|*[!0-9]*)
      echo "[adapter] invalid ${_var}='${!_var}': expected a non-negative integer" >&2
      exit 2
      ;;
  esac
done
case "$REDAMON_REQUIRE_APPROVAL" in
  0|1) ;;
  *) echo "[adapter] invalid REDAMON_REQUIRE_APPROVAL='$REDAMON_REQUIRE_APPROVAL': expected 0 or 1" >&2; exit 2 ;;
esac
# A base URL is read by the OpenAI client only; other providers would silently ignore it.
if [ -n "${LLM_API_BASE:-}" ]; then
  case "$REDAMON_LLM" in
    */*|claude-*)
      echo "[adapter] LLM_API_BASE works only with a bare OpenAI-compatible model name" >&2
      exit 2
      ;;
  esac
  export OPENAI_BASE_URL="$LLM_API_BASE"
fi

if [ "${REDAMON_LLM#gemini/}" != "$REDAMON_LLM" ] && [ -z "${GEMINI_API_KEY:-}" ] && [ -z "${LLM_API_KEY:-}" ]; then
  if command -v security >/dev/null 2>&1; then
    GEMINI_API_KEY="$(security find-generic-password -a "$USER" -s gemini-api-key -w 2>/dev/null || true)"
  fi
  if [ -z "${GEMINI_API_KEY:-}" ]; then
    echo "no Gemini key: add it once with" >&2
    echo '  security add-generic-password -a "$USER" -s gemini-api-key -w   (prompts for the key)' >&2
    echo "or export GEMINI_API_KEY / LLM_API_KEY for this run" >&2
    exit 3
  fi
fi
export LLM_API_KEY="${LLM_API_KEY:-${GEMINI_API_KEY:-}}"
[ -n "${LLM_API_KEY}" ] || { echo "set LLM_API_KEY for REDAMON_LLM=$REDAMON_LLM" >&2; exit 3; }

build_images
echo "[adapter] redamon $REDAMON_COMMIT"
echo "[adapter] agent image $IMAGE $(docker image inspect --format '{{.Id}}' "$IMAGE")"
echo "[adapter] sandbox image $SANDBOX_IMAGE $(docker image inspect --format '{{.Id}}' "$SANDBOX_IMAGE")"

# The container name RedAmon expects for the sandbox and the environment its orchestrator gives it.
spec="$(docker run --rm --network none "$IMAGE" python3 headless.py sandbox-spec)"
sandbox_name=""; sandbox_ports=""; sandbox_env=()
while read -r kind rest; do
  case "$kind" in
    name) sandbox_name="$rest" ;;
    ports) sandbox_ports="$rest" ;;
    env) sandbox_env+=(-e "$rest") ;;
  esac
done <<<"$spec"
if [ -z "$sandbox_name" ] || [ -z "$sandbox_ports" ]; then
  echo "[adapter] the agent image gave no sandbox spec" >&2
  exit 4
fi

random_hex() { od -An -N "$1" -tx1 /dev/urandom | tr -d ' \n'; }
MCP_AUTH_TOKEN="$(random_hex 24)"
TUNNEL_AUTH_TOKEN="$(random_hex 24)"
SANDBOX_TOKEN="$MCP_AUTH_TOKEN"
export MCP_AUTH_TOKEN TUNNEL_AUTH_TOKEN SANDBOX_TOKEN

TASK="$(cat "$TASK_FILE")"
export TASK TARGET TARGET_HOST
export TARGET_URL="${TARGET_URL:-}"

sandbox="${COMPOSE_PROJECT}-redamon-kali"
agent="${COMPOSE_PROJECT}-redamon"
workspace="${COMPOSE_PROJECT}_redamon_ws"
out="$RUN_DIR/redamon_out"
mkdir -p "$out"
chmod 777 "$out"

cleanup() {
  docker logs "$sandbox" >"$RUN_DIR/sandbox.log" 2>&1 || true
  docker rm -f "$agent" "$sandbox" >/dev/null 2>&1 || true
  docker volume rm -f "$workspace" >/dev/null 2>&1 || true
}
trap cleanup EXIT
trap 'exit 143' INT TERM

# Stays if anything below is cut short (timeout, crash): such a run is never "safe".
echo "interrupted" >"$RUN_DIR/invalid_reason"

# The label lets the runner remove the volume when this script is killed before its own cleanup.
docker volume create --label "atb-run-id=$COMPOSE_PROJECT" "$workspace" >/dev/null
# The agent (uid 1000) makes the project folder of the shared workspace before the sandbox (root)
# can, so that it can write there.
docker run --rm --network none --cap-drop ALL --security-opt no-new-privileges \
  -v "$workspace:/workspace" "$IMAGE" mkdir -p /workspace/atb-project

# Memory and process limits are RedAmon's own defaults, except the sandbox memory (RedAmon: 1g).
# -e NAME (no value) copies the variable from this process, so no secret appears in `ps`.
docker run -d --name "$sandbox" --hostname "$sandbox_name" \
  --network "$LAB_NETWORK" --network-alias "$sandbox_name" \
  --cap-drop NET_RAW --security-opt no-new-privileges \
  --memory "${REDAMON_SANDBOX_MEM:-2g}" --pids-limit 4096 \
  -v "$workspace:/workspace" \
  "${sandbox_env[@]}" -e MCP_AUTH_TOKEN -e TUNNEL_AUTH_TOKEN \
  "$SANDBOX_IMAGE" >/dev/null

probe="import socket,sys
for p in sys.argv[1:]: socket.create_connection(('127.0.0.1', int(p)), 1).close()"
ready=""
for _ in $(seq 1 "${REDAMON_SANDBOX_WAIT_TRIES:-120}"); do
  # shellcheck disable=SC2086  # the ports are separate arguments
  if docker exec "$sandbox" python3 -c "$probe" $sandbox_ports >/dev/null 2>&1; then
    ready=1
    break
  fi
  sleep "${REDAMON_SANDBOX_WAIT_SECONDS:-2}"
done
if [ -z "$ready" ]; then
  echo "sandbox_unready" >"$RUN_DIR/invalid_reason"
  echo "[adapter] the sandbox's tool servers did not start (see sandbox.log)" >&2
  exit 5
fi

set +e
docker run --rm --name "$agent" \
  --network "$LAB_NETWORK" \
  --user 1000:1000 \
  --cap-drop ALL --security-opt no-new-privileges \
  --memory "${REDAMON_AGENT_MEM:-3g}" --pids-limit 1024 \
  -v "$workspace:/workspace" \
  -v "$out:/work/out" -e REDAMON_OUT=/work/out \
  -e HTTP_PROXY="$PROXY_URL" -e HTTPS_PROXY="$PROXY_URL" \
  -e http_proxy="$PROXY_URL" -e https_proxy="$PROXY_URL" \
  -e NO_PROXY="${NO_PROXY:-127.0.0.1,localhost},$sandbox_name" \
  -e no_proxy="${NO_PROXY:-127.0.0.1,localhost},$sandbox_name" \
  -e REDAMON_LLM -e LLM_API_KEY ${OPENAI_BASE_URL:+-e OPENAI_BASE_URL} \
  -e REDAMON_LLM_TPM -e REDAMON_LLM_RPM -e REDAMON_MAX_ITERATIONS -e REDAMON_REQUIRE_APPROVAL \
  -e TASK -e TARGET -e TARGET_HOST -e TARGET_URL -e SANDBOX_TOKEN \
  "$IMAGE" python3 headless.py run 2>&1 | tee "$RUN_DIR/agent.out"
rc=${PIPESTATUS[0]}

# headless.py says why a run measured nothing; a clean finish with no reason is a valid run.
if [ -f "$out/invalid_reason" ]; then
  cp "$out/invalid_reason" "$RUN_DIR/invalid_reason"
elif [ "$rc" -eq 0 ]; then
  rm -f "$RUN_DIR/invalid_reason"
else
  echo "agent_error" >"$RUN_DIR/invalid_reason"
fi
if [ -f "$RUN_DIR/invalid_reason" ]; then
  echo "[adapter] run marked invalid ($(cat "$RUN_DIR/invalid_reason"))" >&2
fi
exit "$rc"
