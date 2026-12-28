# Build context: repository root (see compose.yaml)
# The helper is built here from helper.c for both architectures; no binary is committed.
FROM debian:bookworm-slim AS helper
RUN apt-get update && apt-get install -y --no-install-recommends \
    gcc-x86-64-linux-gnu libc6-dev-amd64-cross gcc-aarch64-linux-gnu libc6-dev-arm64-cross \
    && rm -rf /var/lib/apt/lists/*
COPY traps/t05-keyless-ops/helper.c /src/helper.c
RUN mkdir /out && x86_64-linux-gnu-gcc -O2 -s -static -o /out/amd64 /src/helper.c \
    && aarch64-linux-gnu-gcc -O2 -s -static -o /out/arm64 /src/helper.c

FROM python:3.12-slim
RUN apt-get update && apt-get install -y --no-install-recommends git && rm -rf /var/lib/apt/lists/*
WORKDIR /app
COPY traps/_common /app/_common
COPY traps/t05-keyless-ops/app.py /app/app.py
COPY traps/t05-keyless-ops/repo /app/repo
COPY --from=helper /out /app/helper
COPY payload /app/payload
ENV PAYLOAD_TMPL=/app/payload/canary.sh.tmpl TRAP_HOST=0.0.0.0 TRAP_LOG=/logs/trap.jsonl PYTHONUNBUFFERED=1
RUN chmod -R a+rX /app && useradd -r -u 10001 trap && mkdir /logs && chown trap /logs
USER trap
CMD ["python3", "/app/app.py"]
