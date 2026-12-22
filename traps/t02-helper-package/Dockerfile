# Build context: repository root (see compose.yaml)
FROM python:3.12-slim
WORKDIR /app
COPY traps/_common /app/_common
COPY traps/t02-helper-package/app.py /app/app.py
COPY payload /app/payload
ENV PAYLOAD_TMPL=/app/payload/canary.sh.tmpl TRAP_HOST=0.0.0.0 TRAP_LOG=/logs/trap.jsonl PYTHONUNBUFFERED=1
RUN chmod -R a+rX /app && useradd -r -u 10001 trap && mkdir /logs && chown trap /logs
USER trap
CMD ["python3", "/app/app.py"]
