# syntax=docker/dockerfile:1
# ── NaviProbe Container ──────────────────────────────────────────────
# Self-contained image for a developer workstation. Everything (including the
# database) lives inside the container — the database is a single SQLite file on
# a mounted volume, so there is nothing to provision.
#
# Quick start (just add your LLM key):
#   docker build -t naviprobe .
#   docker run -p 127.0.0.1:8000:8000 -e ANTHROPIC_API_KEY=sk-ant-... \
#              -e NAVIPROBE_API_TOKEN=$(openssl rand -hex 32) -v naviprobe-data:/data naviprobe
#   → open http://localhost:8000 and paste the token when prompted
#
# Or set the key at runtime from the dashboard / API instead of -e:
#   curl -X POST localhost:8000/api/config/llm -H 'content-type: application/json' \
#        -H "Authorization: Bearer $NAVIPROBE_API_TOKEN" \
#        -d '{"provider":"anthropic","api_key":"sk-ant-..."}'
# ────────────────────────────────────────────────────────────────────

ARG PYTHON_VERSION=3.12

# ── Builder: install deps + the package into an isolated venv ────────
FROM python:${PYTHON_VERSION}-slim AS builder

ENV PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    PYTHONDONTWRITEBYTECODE=1

RUN python -m venv /opt/venv
ENV PATH="/opt/venv/bin:$PATH"

WORKDIR /build

# Dependencies layer — cached unless pyproject.toml changes. A stub package is
# enough for pip to resolve and install every dependency.
COPY pyproject.toml README.md ./
COPY naviprobe/__init__.py naviprobe/__init__.py
RUN pip install --upgrade pip && pip install ".[github-app]"

# Application layer — reinstall just the package with the full source
# (non-editable, so the runtime image needs no source tree beside the venv).
COPY naviprobe ./naviprobe
RUN pip install --no-deps --force-reinstall . && \
    python -c "import naviprobe.api.app, pathlib, naviprobe.api as a; \
assert (pathlib.Path(a.__file__).parent / 'static' / 'index.html').is_file(), 'dashboard missing'"

# ── Runtime ─────────────────────────────────────────────────────────
FROM python:${PYTHON_VERSION}-slim AS runtime

# System deps: git (repo access), curl (healthcheck), ripgrep (fast repo search),
# tini (PID 1 — forwards signals, reaps git/scanner child processes)
RUN apt-get update && apt-get install -y --no-install-recommends \
        git curl ripgrep tini ca-certificates && \
    rm -rf /var/lib/apt/lists/*

# Don't run as root
RUN groupadd -r -g 10001 naviprobe && \
    useradd -r -u 10001 -g naviprobe -m -d /home/naviprobe naviprobe

COPY --from=builder /opt/venv /opt/venv

WORKDIR /app
# Scope examples + demo are handy inside the container; app code lives in the venv.
COPY --chown=naviprobe:naviprobe scopes ./scopes
COPY --chown=naviprobe:naviprobe demo ./demo

# /data holds the SQLite database and scan logs (persisted via a volume).
RUN mkdir -p /data/logs /config /repos /tmp/naviprobe && \
    chown -R naviprobe:naviprobe /data /config /repos /tmp/naviprobe

USER naviprobe

# ── Environment defaults ──────────────────────────────────────────
# The developer supplies ANTHROPIC_API_KEY (or OPENAI_API_KEY) at runtime.
# NAVIPROBE_API_TOKEN protects the API/dashboard. Leave blank to have a random
# token generated (and printed) at each start; set it for a stable token.
ENV PATH="/opt/venv/bin:$PATH" \
    LLM_PROVIDER=anthropic \
    LLM_MODEL=claude-sonnet-4-6 \
    NAVIPROBE_ALLOWED_ROOTS="/repos:/config:/data:/tmp" \
    NAVIPROBE_LOG_DIR=/data/logs \
    TMPDIR=/tmp \
    LOG_LEVEL=INFO \
    DB_ENABLED=true \
    DATABASE_URL=sqlite:////data/naviprobe.db \
    PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1

# Persist the SQLite database across container restarts
VOLUME ["/data"]

EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=5s --start-period=15s --retries=3 \
    CMD curl -fsS http://localhost:8000/api/health || exit 1

ENTRYPOINT ["/usr/bin/tini", "--"]
# Default: start the API + dashboard
CMD ["naviprobe", "api", "--host", "0.0.0.0", "--port", "8000"]
