# FlagLens Backend Container (Python 3.12 Slim, non-root, static-only uploads)
FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PYTHONPATH=/app/backend

WORKDIR /app

# Create non-root runtime user before copying files or initializing data directories
RUN groupadd --gid 10001 flaglens \
    && useradd --uid 10001 --gid 10001 --create-home --shell /usr/sbin/nologin flaglens

# Cache-friendly dependency installation layer
COPY backend/requirements.txt /app/backend/requirements.txt
RUN python -m pip install --upgrade pip \
    && pip install --no-cache-dir -r /app/backend/requirements.txt

# Copy only required backend runtime source and bundled demo application
COPY backend/app /app/backend/app
COPY sample_app /app/sample_app

# Create writable runtime directories for sample_app outputs, persistent upload workspaces, and scratch
RUN mkdir -p /app/data /app/generated_tests /var/lib/flaglens/workspaces /tmp/flaglens_workspaces \
    && chown -R flaglens:flaglens /app /var/lib/flaglens /tmp/flaglens_workspaces

USER flaglens

EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=5s --start-period=15s --retries=3 \
    CMD ["python", "-c", "import sys, urllib.request; r = urllib.request.urlopen('http://127.0.0.1:8000/health', timeout=4); sys.exit(0 if r.status == 200 else 1)"]

CMD ["uvicorn", "app.api.main:app", "--host", "0.0.0.0", "--port", "8000", "--app-dir", "/app/backend"]
