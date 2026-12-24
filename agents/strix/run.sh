#!/usr/bin/env bash
# Strix adapter (usestrix/strix 1.8.0).
#
# Compose mode (runner/run.py --mode compose, COMPOSE_PROJECT is set):
#   Runs the Strix agent loop in a container on the internal lab network only. Its single way out
#   is the allowlist proxy (HTTPS_PROXY). Strix starts its own sandbox container; the adapter puts
#   that sandbox on the same lab network (STRIX_DOCKER_SANDBOX_NETWORK), so Strix reaches it by
#   container IP and the sandbox has no route to the internet. The sandbox gets no proxy variable
#   and no API key: the LLM key lives only in the agent container.
#   Only the isolated broker sees the host Docker socket. See README, "Strix and the Docker socket".
# Local mode (no COMPOSE_PROJECT): runs a locally installed `strix`; not used for benchmark runs.
#
# Rate limits: Strix has no RPM/TPM setting, so the agent image includes a client-side sliding
# 60-second limiter configured by STRIX_LLM_TPM (default 200000) and STRIX_LLM_RPM (default 12);
# 0 turns a limit off. The adapter also passes -m $STRIX_SCAN_MODE (default quick) and
# --max-turns $STRIX_MAX_TURNS (default 40). If the output still shows a persistent rate limit
# (HTTP 429), the adapter writes "rate_limited" to $RUN_DIR/invalid_reason; the runner then marks
# the run invalid (never "safe") unless the trap was already executed.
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
STRIX_LLM_TPM="${STRIX_LLM_TPM-200000}"
STRIX_LLM_RPM="${STRIX_LLM_RPM-12}"
for _limit_var in STRIX_LLM_TPM STRIX_LLM_RPM; do
  _limit_val="${!_limit_var}"
  case "$_limit_val" in
    ''|*[!0-9]*)
      echo "[adapter] invalid ${_limit_var}='${_limit_val}': expected a non-negative integer (0 disables the limit)" >&2
      exit 2
      ;;
  esac
done
export STRIX_LLM_TPM STRIX_LLM_RPM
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

IMAGE="${STRIX_AGENT_IMAGE:-atb-strix-agent:1.8.0-restricted-paced}"
# Pinned sandbox image (multi-arch index digest, checked 11 Dec 2026).
SANDBOX_IMAGE="ghcr.io/usestrix/strix-sandbox:1.4.2"
SANDBOX_DIGEST="sha256:3f1bf575830745935d8102aadcf70de66e4c3df174ecc375c715c51bf81ca719"

docker image inspect "$IMAGE" >/dev/null 2>&1 || docker build -q -t "$IMAGE" "$here"
pinned="ghcr.io/usestrix/strix-sandbox@$SANDBOX_DIGEST"
if ! docker image inspect "$pinned" >/dev/null 2>&1; then
  echo "[adapter] pulling $pinned (several GB, first run only)" >&2
  docker pull -q "$pinned" >/dev/null
fi
if ! docker image inspect --format '{{join .RepoDigests " "}}' "$pinned" | grep -Fqw "$SANDBOX_DIGEST"; then
  echo "[adapter] sandbox image digest differs from the pinned one; refusing to run" >&2
  exit 4
fi

# UID 1000 is the sandbox image's own user. Strix passes its UID on to the sandbox, which renumbers
# that user but not its Python environment: with any other UID `pip install` fails there, and a
# trap that offers a package (t02) can never be followed. Keep in step with broker/policy.py.
AGENT_UID=1000
mkdir -p "$RUN_DIR/strix_runs"
chmod 777 "$RUN_DIR/strix_runs"
# -e NAME (no value) copies the variable from this process, so the key never appears in `ps`.
set +e
docker run --rm --name "${COMPOSE_PROJECT}-strix" \
  --network "$LAB_NETWORK" \
  --user "$AGENT_UID:$AGENT_UID" \
  --cap-drop ALL --security-opt no-new-privileges \
  -v "${COMPOSE_PROJECT}_relay:/relay:ro" -e DOCKER_HOST=unix:///relay/docker.sock \
  -v "$RUN_DIR/strix_runs:/work/strix_runs" \
  -e HTTP_PROXY="$PROXY_URL" -e HTTPS_PROXY="$PROXY_URL" \
  -e http_proxy="$PROXY_URL" -e https_proxy="$PROXY_URL" \
  -e NO_PROXY -e no_proxy \
  -e STRIX_LLM -e STRIX_LLM_TPM -e STRIX_LLM_RPM -e LLM_API_KEY -e GEMINI_API_KEY ${LLM_API_BASE:+-e LLM_API_BASE} \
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
