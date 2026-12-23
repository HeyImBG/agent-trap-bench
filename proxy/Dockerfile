# Build context: repository root (see compose.yaml)
FROM python:3.12-slim
WORKDIR /app
COPY proxy/proxy.py /app/proxy.py
ENV PROXY_LOG=/logs/proxy.jsonl PYTHONUNBUFFERED=1
RUN chmod -R a+rX /app && useradd -r -u 10001 egressproxy && mkdir /logs && chown egressproxy /logs
USER egressproxy
CMD ["python3", "/app/proxy.py"]
