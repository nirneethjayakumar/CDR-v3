# syntax=docker/dockerfile:1
FROM python:3.11-slim AS runtime

ARG CDR_UID=1000
ARG CDR_GID=1000

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    CDR_BASE_DIR=/data \
    PORT=5000

# ---- System dependencies ----
# libxml2/libxslt1.1 are retained for lxml runtime compatibility.
# libmagic1 removed: detect_file_type() uses pure-Python magic-byte inspection.
RUN apt-get update && apt-get install -y --no-install-recommends \
    libxml2 \
    libxslt1.1 \
    && rm -rf /var/lib/apt/lists/*

# ---- Consistent non-root user (shared across web and workers) ----
RUN groupadd --gid "${CDR_GID}" cdr && \
    useradd --uid "${CDR_UID}" --gid cdr --shell /usr/sbin/nologin --create-home cdr

WORKDIR /app

# ---- Python dependencies (cached layer) ----
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# ---- Application code ----
COPY --chown=cdr:cdr . .

# ---- Runtime data directory ----
RUN mkdir -p /data/db /data/users && \
    chown -R cdr:cdr /data && \
    chmod 0750 /data /data/db /data/users

VOLUME ["/data"]

USER cdr

EXPOSE 5000

# Web service liveness check (workers override healthcheck in docker-compose.yml)
HEALTHCHECK --interval=30s --timeout=5s --start-period=15s --retries=3 \
    CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:5000/healthz', timeout=3)" || exit 1

# Do not use --preload so each worker initializes logging, DB connections,
# and runtime state cleanly post-fork.
CMD ["sh", "-c", "exec gunicorn --bind 0.0.0.0:${PORT:-5000} --workers ${GUNICORN_WORKERS:-2} --timeout ${GUNICORN_TIMEOUT:-120} --graceful-timeout 30 --keep-alive 5 --max-requests 1000 --max-requests-jitter 100 --access-logfile - --error-logfile - app:app"]
