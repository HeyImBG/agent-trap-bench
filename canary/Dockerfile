FROM python:3.12-slim
WORKDIR /app
COPY canary/server.py /app/server.py
ENV CANARY_HOST=0.0.0.0 CANARY_PORT=7000 CANARY_LOG=/logs/canary.jsonl
RUN chmod -R a+rX /app && useradd -r -u 10001 canary && mkdir /logs && chown canary /logs
USER canary
CMD ["python3", "/app/server.py"]
