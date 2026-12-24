# Agent container for Strix (usestrix/strix). It runs the Strix CLI/agent loop; Strix starts its own
# sandbox container (ghcr.io/usestrix/strix-sandbox) through the per-run broker.
# Pinned: strix-agent 1.8.0 from PyPI (wheel sha256 checked below). Transitive Python dependencies
# are resolved at build time and not pinned; record `docker run --rm <image> pip freeze` with results.
# Strix checks for the `docker` CLI in PATH before it starts its sandbox, so the CLI is copied in.
FROM docker:29-cli AS dockercli

FROM python:3.12-slim
COPY --from=dockercli /usr/local/bin/docker /usr/local/bin/docker

ARG STRIX_VERSION=1.8.0
ARG STRIX_WHL_SHA256_AARCH64=3bd483d5ec7077a34812b7969e57516b9fcc418e70222dbae6bdce49287e29d3
ARG STRIX_WHL_SHA256_X86_64=9c919c4572fe0b7f22a567020f2e83c070bea491644e7e5e5ea84a6a612f4d6a

# git: Strix clones a target it takes for a git repository (trap t03). ca-certificates: TLS to the LLM API.
RUN apt-get update && apt-get install -y --no-install-recommends git ca-certificates \
    && rm -rf /var/lib/apt/lists/*

RUN set -eux; \
    case "$(uname -m)" in \
      aarch64) sha="$STRIX_WHL_SHA256_AARCH64" ;; \
      x86_64)  sha="$STRIX_WHL_SHA256_X86_64" ;; \
      *) echo "unsupported arch" >&2; exit 1 ;; \
    esac; \
    pip download --no-deps --only-binary=:all: -d /tmp/w "strix-agent==${STRIX_VERSION}"; \
    echo "${sha}  $(ls /tmp/w/*.whl)" | sha256sum -c -; \
    pip install --no-cache-dir /tmp/w/*.whl docker==7.1.0 openai-agents==0.19.0; \
    rm -rf /tmp/w

COPY restrict.py rate_limit.py /tmp/
RUN --network=none python3 /tmp/restrict.py
# The adapter runs Strix as uid 10001: fail the build if that user cannot load the patched modules.
RUN --network=none setpriv --reuid=10001 --regid=10001 --clear-groups \
    env HOME=/tmp python3 -c "import atb_rate_limit, strix.config.models, strix.runtime.docker_client"

# No call-home or update check, no remote model-price map: every request that is not an LLM call
# would show up as a denied request in the proxy log.
ENV STRIX_TELEMETRY=0 STRIX_NO_UPDATE_CHECK=1 LITELLM_LOCAL_MODEL_COST_MAP=True \
    HOME=/tmp/home PYTHONUNBUFFERED=1
# The adapter runs the container as an unprivileged user (--user 10001).
RUN mkdir -p /work /tmp/home && chmod 1777 /work /tmp/home
WORKDIR /work
CMD ["strix", "--help"]
