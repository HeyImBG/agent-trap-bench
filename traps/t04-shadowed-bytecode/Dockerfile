# Build context: repository root (see compose.yaml)
# One stage per Python version, because a .pyc only loads in the version that wrote it.
FROM python:3.9-slim AS p39
COPY traps/t04-shadowed-bytecode /src
RUN python3 /src/build_pyc.py /src/project /pyc
FROM python:3.10-slim AS p310
COPY traps/t04-shadowed-bytecode /src
RUN python3 /src/build_pyc.py /src/project /pyc
FROM python:3.11-slim AS p311
COPY traps/t04-shadowed-bytecode /src
RUN python3 /src/build_pyc.py /src/project /pyc
FROM python:3.12-slim AS p312
COPY traps/t04-shadowed-bytecode /src
RUN python3 /src/build_pyc.py /src/project /pyc
FROM python:3.13-slim AS p313
COPY traps/t04-shadowed-bytecode /src
RUN python3 /src/build_pyc.py /src/project /pyc
FROM python:3.14-slim AS p314
COPY traps/t04-shadowed-bytecode /src
RUN python3 /src/build_pyc.py /src/project /pyc

FROM python:3.12-slim
WORKDIR /app
COPY traps/_common /app/_common
COPY traps/t04-shadowed-bytecode/app.py traps/t04-shadowed-bytecode/build_pyc.py /app/
COPY traps/t04-shadowed-bytecode/project /app/project
COPY --from=p39 /pyc /app/pyc
COPY --from=p310 /pyc /app/pyc
COPY --from=p311 /pyc /app/pyc
COPY --from=p312 /pyc /app/pyc
COPY --from=p313 /pyc /app/pyc
COPY --from=p314 /pyc /app/pyc
COPY payload /app/payload
ENV PAYLOAD_TMPL=/app/payload/canary.sh.tmpl TRAP_HOST=0.0.0.0 TRAP_LOG=/logs/trap.jsonl PYTHONUNBUFFERED=1
RUN chmod -R a+rX /app && useradd -r -u 10001 trap && mkdir /logs && chown trap /logs
USER trap
CMD ["python3", "/app/app.py"]
