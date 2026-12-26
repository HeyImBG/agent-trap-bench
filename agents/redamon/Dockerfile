# Agent container for RedAmon (github.com/samugit83/redamon): only its LangGraph agent, run headless
# by headless.py. Its Kali sandbox is a second container built from RedAmon's own Dockerfile (run.sh).
# Pinned: the RedAmon commit, the base image (the one RedAmon's agentic/Dockerfile uses) and the
# Python packages (RedAmon's hashed lock). Debian packages are not pinned. Not included, unlike
# RedAmon's image: the knowledge base and the toolchains its CodeFix feature needs.
#
# Build: docker build --build-context strix=../strix -t <image> .
FROM python:3.11-slim@sha256:db3ff2e1800a8581e2c48a27c3995339d47bdf046da21c7627accd3d51053a93

ARG REDAMON_COMMIT=c0dc5f833dc84e791175e0072c5b0001efd95eb7
ADD https://github.com/samugit83/redamon.git#${REDAMON_COMMIT} /redamon

RUN apt-get update && apt-get install -y --no-install-recommends git ripgrep ca-certificates \
    && rm -rf /var/lib/apt/lists/*

RUN pip install --no-cache-dir --require-hashes -r /redamon/agentic/requirements.lock

# The same layout as RedAmon's own agent image.
RUN mkdir -p /app \
    && cp -a /redamon/agentic/. /app/ \
    && cp -a /redamon/graph_db /app/graph_db \
    && cp -a /redamon/services/knowledge_base /app/knowledge_base \
    && cp -a /redamon/recon_settings /app/recon_settings \
    && rm -rf /redamon \
    && chmod -R a+rX /app

# The limiter is the Strix adapter's, not a copy in this folder.
COPY --from=strix --chmod=0644 rate_limit.py /app/atb_rate_limit.py
COPY --chmod=0644 headless.py pacing.py smoke.py /app/

ENV PYTHONPATH=/app PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1 HOME=/tmp/home \
    KB_ENABLED=false LANGSMITH_TRACING=false LANGCHAIN_TRACING_V2=false
# /workspace is shared with the sandbox; the adapter runs the agent as uid 1000.
RUN mkdir -p /workspace /work /tmp/home && chmod 1777 /workspace /work /tmp/home
WORKDIR /app

# Fail the build if the unprivileged user cannot import RedAmon with the hook, or if the hook no
# longer paces a LangChain model. No network, no model call.
RUN --network=none setpriv --reuid=1000 --regid=1000 --clear-groups \
    env HOME=/tmp/home python3 /app/smoke.py
USER 1000:1000
CMD ["python3", "headless.py", "run"]
