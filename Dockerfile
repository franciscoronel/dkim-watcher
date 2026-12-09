# Dockerfile for the DKIM monitor prototype
# Base pinned BY DIGEST for reproducible builds (the old floating tag made the
# "pinned" comment untrue). A digest never receives base-image security updates
# on its own - re-pin to a newer digest when you want them.
FROM python:3.13.16-slim@sha256:cf50a4f6ac4f026458b08d5222023d700ac806410dff5e9ca8728fa44f2b850f

# System packages actually used: ca-certificates + curl (healthcheck and the
# cloudflared download). cron was removed: the in-container cron layer never
# ran (it targeted port 8000 while uvicorn listens on 8001); periodic checks
# are handled by APScheduler in main.py and DB backups by the host-side cron.
# Acquire::Check-Valid-Until=false: the mirror's trixie-updates/trixie-security
# InRelease files can lag behind their Valid-Until window, so a strict
# `apt-get update` fails with exit 100 even though the packages are fine. We
# still fetch from the official mirror; we only skip the expiry-metadata check.
RUN apt-get update -o Acquire::Check-Valid-Until=false && \
    apt-get install -y --no-install-recommends ca-certificates curl && \
    rm -rf /var/lib/apt/lists/*

# cloudflared pinned to a specific release, verified against its SHA256 (computed
# from the release asset; cloudflared publishes no checksum file). 2026.12.0
# clears the "version outdated" warning that 2026.10.0 logged at runtime.
ARG CLOUDFLARED_VERSION=2026.12.0
ARG CLOUDFLARED_SHA256=55a73f40dfac9bee4a3bde83d8e8ff9364ba35816c4921adca949dc4fb9ba3ef
RUN curl -fsSL "https://github.com/cloudflare/cloudflared/releases/download/${CLOUDFLARED_VERSION}/cloudflared-linux-amd64" -o /usr/local/bin/cloudflared && \
    echo "${CLOUDFLARED_SHA256}  /usr/local/bin/cloudflared" | sha256sum -c - && \
    chmod +x /usr/local/bin/cloudflared

# Create app directory and non-root user
WORKDIR /app

# Create non-root user pinned to uid/gid 997/996 — the owner of the bind-mounted
# db directory on the testbed (a previous image used these ids; a mismatch makes
# SQLite writes fail with 500s on POST).
RUN groupadd -r -g 996 appuser && useradd -r -u 997 -g appuser -d /app -s /sbin/nologin appuser

# Set ownership of app directory
RUN chown -R appuser:appuser /app

# Install Python dependencies. The bulk COPY below already carries static/,
# so the redundant per-path copy of it is removed.
COPY app/ /app
COPY requirements.txt /app/requirements.txt
RUN pip install --no-cache-dir -r requirements.txt

# Create data directory and set permissions
RUN mkdir -p /opt/data/db && chown -R appuser:appuser /opt/data

# Start script (already carried by the bulk COPY above; just ensure exec bit)
RUN chmod +x /app/start.sh

# Switch to non-root user
USER appuser

# Expose FastAPI port
EXPOSE 8001

CMD ["/app/start.sh"]
