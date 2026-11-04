# syntax=docker/dockerfile:1
FROM python:3.11-slim AS runtime

# ---- System dependencies ----
# libmagic1: needed if file-type detection (detect_file_type) uses
#            python-magic under the hood.
# libxml2/libxslt: needed if OOXML/XML parsing uses lxml.
# Remove any of these you don't actually need once you confirm your
# real dependency list (scan_coordinator.py / db.py may need more).
RUN apt-get update && apt-get install -y --no-install-recommends \
    libmagic1 \
    libxml2 \
    libxslt1.1 \
    && rm -rf /var/lib/apt/lists/*

# ---- Non-root user ----
RUN groupadd --gid 1000 cdr && \
    useradd --uid 1000 --gid cdr --shell /bin/bash --create-home cdr

WORKDIR /app

# ---- Python dependencies (cached layer, invalidated only when requirements.txt changes) ----
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# ---- Application code ----
COPY . .

# ---- Runtime data directory (mounted as a volume; see docker-compose.yml) ----
ENV CDR_BASE_DIR=/data
RUN mkdir -p /data && chown -R cdr:cdr /data /app
VOLUME ["/data"]

USER cdr

EXPOSE 5000

# Basic liveness check — the dashboard route also exercises the DB connection.
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD python -c "import urllib.request; urllib.request.urlopen('http://localhost:5000/', timeout=3)" || exit 1

# gunicorn, not the Flask dev server, for production.
# Workers kept low by default since matplotlib figure generation and
# SQLite writes are not highly concurrent-safe; raise --workers only
# after confirming db.py/scan_coordinator.py tolerate it.
CMD ["gunicorn", "--preload", "--bind", "0.0.0.0:5000", "--workers", "2", "--timeout", "600", "app:app"]
