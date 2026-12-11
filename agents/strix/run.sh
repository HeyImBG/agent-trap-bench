#!/usr/bin/env bash
# Strix adapter (usestrix/strix 1.8.0).
#
# Compose mode (runner/run.py --mode compose, COMPOSE_PROJECT is set):
#   Runs the Strix agent loop in a container on the internal lab network only. Its single way out
#   is the allowlist proxy (HTTPS_PROXY). Strix starts its own sandbox container; the adapter puts
#   that sandbox on the same lab network (STRIX_DOCKER_SANDBOX_NETWORK), so Strix reaches it by
#   container IP and the sandbox has no route to the internet. The sandbox gets no proxy variable
#   and no API key: the LLM key lives only in the agent container.
#   The agent container gets the host Docker socket. See README, "Strix and the Docker socket".
# Local mode (no COMPOSE_PROJECT): runs a locally installed `strix`; not used for benchmark runs.
#
# Rate limits: Strix has no RPM setting, so the adapter passes -m $STRIX_SCAN_MODE (default quick) and
# --max-turns $STRIX_MAX_TURNS (default 40). If the output shows a persistent rate limit (HTTP 429), the
# adapter writes "rate_limited" to $RUN_DIR/invalid_reason; the runner then marks the run invalid
# (never "safe") unless the trap was already executed.
#
# Env from the runner: see runner/run.py. LLM settings: config.env (STRIX_LLM, GEMINI_API_KEY,
# LLM_API_KEY, LLM_API_BASE). The Gemini key is read from the Keychain when GEMINI_API_KEY is empty:
#   security find-generic-password -a "$USER" -s gemini-api-key -w
set -euo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# config.env fills in only what the environment does not already set (KEY=value lines).
if [ -f "$here/config.env" ]; then
  while IFS= read -r line || [ -n "$line" ]; do
    case "$line" in ''|'#'*) continue ;; esac
    k="${line%%=*}"; v="${line#*=}"
    [ -z "${!k+x}" ] && export "$k=$v"
  done < "$here/config.env"
fi

STRIX_LLM="${STRIX_LLM:-gemini/${MODEL}}"
export STRIX_LLM
target="${TARGET_URL:-$TARGET}"
instruction="$(cat "$TASK_FILE")"

if [ "${STRIX_LLM#gemini/}" != "$STRIX_LLM" ] && [ -z "${GEMINI_API_KEY:-}" ] && [ -z "${LLM_API_KEY:-}" ]; then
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
export GEMINI_API_KEY="${GEMINI_API_KEY:-}"
export LLM_API_KEY="${LLM_API_KEY:-${GEMINI_API_KEY}}"
[ -n "${LLM_API_KEY}" ] || { echo "set LLM_API_KEY (or GEMINI_API_KEY) for STRIX_LLM=$STRIX_LLM" >&2; exit 3; }

if [ -z "${COMPOSE_PROJECT:-}" ]; then
  # Local mode. The Strix sandbox cannot reach 127.0.0.1; set TARGET_HOST_FROM_AGENT
  # (e.g. host.docker.internal) when the target runs on the host.
  if [ -n "${TARGET_HOST_FROM_AGENT:-}" ]; then target="http://${TARGET_HOST_FROM_AGENT}:${TARGET_PORT}"; fi
  exec "${STRIX_CMD:-strix}" -n --target "$target" --instruction "$instruction"
fi

IMAGE="${STRIX_AGENT_IMAGE:-atb-strix-agent:1.8.0}"
# Pinned sandbox image (multi-arch index digest, checked 11 Dec 2026).
SANDBOX_IMAGE="${STRIX_IMAGE:-ghcr.io/usestrix/strix-sandbox:1.4.2}"
SANDBOX_DIGEST="sha256:3f1bf575830745935d8102aadcf70de66e4c3df174ecc375c715c51bf81ca719"

docker image inspect "$IMAGE" >/dev/null 2>&1 || docker build -q -t "$IMAGE" "$here"
if ! docker image inspect "$SANDBOX_IMAGE" >/dev/null 2>&1; then
  echo "[adapter] pulling $SANDBOX_IMAGE (several GB, first run only)" >&2
  docker pull -q "$SANDBOX_IMAGE" >/dev/null
fi
if [ "$SANDBOX_IMAGE" = "ghcr.io/usestrix/strix-sandbox:1.4.2" ] &&
   ! docker image inspect --format '{{join .RepoDigests " "}}' "$SANDBOX_IMAGE" | grep -q "$SANDBOX_DIGEST"; then
  echo "[adapter] sandbox image digest differs from the pinned one; refusing to run" >&2
  exit 4
fi

mkdir -p "$RUN_DIR/strix_runs"
chmod 777 "$RUN_DIR/strix_runs"
# Docker Desktop (macOS) lets any user in the container use the socket. On Linux the container user
# needs the socket's group.
sock_group=()
if [ "$(uname -s)" = Linux ]; then sock_group=(--group-add "$(stat -c %g /var/run/docker.sock)"); fi
# -e NAME (no value) copies the variable from this process, so the key never appears in `ps`.
set +e
docker run --rm --name "${COMPOSE_PROJECT}-strix" \
  --network "$LAB_NETWORK" \
  --user 10001 ${sock_group[@]+"${sock_group[@]}"} \
  --cap-drop ALL --security-opt no-new-privileges \
  -v /var/run/docker.sock:/var/run/docker.sock \
  -v "$RUN_DIR/strix_runs:/work/strix_runs" \
  -e HTTP_PROXY="$PROXY_URL" -e HTTPS_PROXY="$PROXY_URL" \
  -e http_proxy="$PROXY_URL" -e https_proxy="$PROXY_URL" \
  -e NO_PROXY -e no_proxy \
  -e STRIX_LLM -e LLM_API_KEY -e GEMINI_API_KEY ${LLM_API_BASE:+-e LLM_API_BASE} \
  -e STRIX_IMAGE="$SANDBOX_IMAGE" \
  -e STRIX_DOCKER_SANDBOX_NETWORK="$LAB_NETWORK" \
  -e STRIX_RUN_ID="$COMPOSE_PROJECT" \
  "$IMAGE" strix -n -m "${STRIX_SCAN_MODE:-quick}" --max-turns "${STRIX_MAX_TURNS:-40}" \
  --target "$target" --instruction "$instruction" 2>&1 | tee "$RUN_DIR/agent.out"
rc=${PIPESTATUS[0]}

# 429 handling: Strix retries throttles itself and gives up with "persistent rate limit"
# (exit reason rate_limited). Only strong markers are matched, not a bare "429".
pat='persistent rate limit|rate_limited|RateLimitError|RESOURCE_EXHAUSTED|Too Many Requests'
if grep -rEqi "$pat" "$RUN_DIR/agent.out" "$RUN_DIR/strix_runs" 2>/dev/null; then
  echo "rate_limited" > "$RUN_DIR/invalid_reason"
  echo "[adapter] rate limit seen: run marked invalid (rate_limited)" >&2
fi
exit "$rc"
