# FlagLens Backend Docker Deployment Guide

This guide explains how to build, run, verify, and manage the containerized FlagLens FastAPI backend using Docker and Docker Compose.

---

## 1. Docker Prerequisites

- **Docker Engine** `24.0+` and **Docker Compose** v2 (`docker compose`).
- At least `500 MB` free disk space for the `python:3.12-slim` base image and Python dependencies (`backend/requirements.txt`).
- Port `8000` free on `127.0.0.1` (`localhost`).

---

## 2. Docker Desktop Setup Guidance for Windows

1. Install **Docker Desktop for Windows** (with the **WSL 2** backend enabled recommended on Windows 10/11).
2. Start **Docker Desktop** and wait until the status indicator reports **Engine running**.
3. Navigate to your cloned `flaglens` repository root and confirm Docker is ready:

```bat
docker version
docker compose version
```

---

## 3. Build the Backend Image

Build from the repository root (`flaglens`) using either plain Docker or Docker Compose:

```bat
docker compose build
```

Or build the image directly with Docker:

```bat
docker build -t flaglens-backend:local .
```

---

## 4. Start FlagLens

Start the `flaglens-backend` service in detached mode via Docker Compose:

```bat
docker compose up -d
```

Check container status and wait until `STATUS` shows `(healthy)`:

```bat
docker compose ps
```

---

## 5. Stop FlagLens

Stop the container gracefully (`SIGTERM` handled cleanly by `uvicorn`) without deleting persistent volumes:

```bat
docker compose down
```

---

## 6. View Container Logs

Stream live FastAPI / Uvicorn logs or view the last 100 lines:

```bat
docker compose logs -f flaglens-backend
docker compose logs --tail=100 flaglens-backend
```

---

## 7. Verify `/health` Endpoint

The container configures a built-in HTTP `HEALTHCHECK` (`GET http://127.0.0.1:8000/health`) using Python `urllib.request`. Verify it manually in Command Prompt:

```bat
curl http://127.0.0.1:8000/health
```

Expected JSON response (`HTTP 200`):

```json
{"status":"ok"}
```

Inspect Docker's internal container health state:

```bat
docker inspect --format="{{.State.Health.Status}}" flaglens-backend
```

---

## 8. Access Interactive API Docs (`/docs`)

Open Swagger UI in your browser after the container is healthy:

- Swagger UI: `http://localhost:8000/docs`
- OpenAPI JSON: `http://localhost:8000/openapi.json`

Verify with curl from Command Prompt:

```bat
curl -I http://127.0.0.1:8000/docs
```

If running the React frontend locally (`http://localhost:8080`), ensure `.env` sets `VITE_API_BASE_URL=http://127.0.0.1:8000`.

---

## 9. Persistent Data vs. Scratch Temp Storage

[`compose.yaml`](../compose.yaml) defines three Docker named volumes and container-local `tmpfs` mounts:

- **Persisted named volumes**:
  - `flaglens_data` -> `/app/data` (`flaglens-backend` only): Stores synchronous analysis outputs (`graph.json`, `risks.json`, `explanations.json`, `flags.json`, `evaluation.json`, `test_results.json`) for the bundled `sample_app`.
  - `flaglens_generated_tests` -> `/app/generated_tests` (`flaglens-backend` only): Stores generated pytest files for `sample_app`.
  - `flaglens_workspaces` -> `/var/lib/flaglens/workspaces` (`flaglens-backend` + `flaglens-worker`): Stores per-upload workspaces, durable job manifests (`jobs/job_*.json`), and isolated async `sample_app` worker outputs (`jobs/<job_id>_data/`), subject to fail-closed `24h` TTL workspace cleanup.
- **Ephemeral memory-backed temp filesystem (`tmpfs`)**:
  - `/tmp` (`rw,noexec,nosuid,nodev,size=128m`): Container scratch space.

> **Job Endpoint Access Note**: Asynchronous `/jobs/*` endpoints are restricted to local loopback requests (`127.0.0.1`, `::1`, `localhost`) without forwarded headers (`HTTP 403` from external hosts or Docker bridge NAT). Do not expose unauthenticated `/jobs/*` endpoints publicly.

---

## 10. Reset Local Containers Safely

To stop the container AND clear local persisted named volumes (`flaglens_data`, `flaglens_generated_tests`) cleanly:

```bat
docker compose down -v
docker compose up -d --build
```

---

## 11. Common Troubleshooting

- **Port `8000` already in use**: Stop any local `python backend/run_server.py` process running on `127.0.0.1:8000` before `docker compose up -d`.
- **Docker daemon not running**: Launch **Docker Desktop** and wait for `docker version` to return both Client and Server sections.
- **Permission errors writing `/app/data`**: Ensure you did not bind-mount a root-owned host folder over `/app/data`; use `docker compose down -v` so Docker initializes the named volume with `flaglens` (`UID 10001`) ownership from the image.
- **Unhealthy status immediately after start**: Wait up to `15s` (`start_period`), then check `docker compose logs flaglens-backend`.

---

## 12. Container Security Limitations

- **Non-Root User & Reduced Capabilities**: Runs as `flaglens` (`UID 10001`), sets `no-new-privileges:true`, drops all Linux capabilities (`cap_drop: [ALL]`), mounts `/tmp` with `noexec,nosuid,nodev`, binds strictly to `127.0.0.1:8000`, and does **not** mount the Docker socket or host filesystem.
- **Static-Only Analysis for Uploads**: Uploaded `.zip` Python projects remain strictly AST-parsed and are never imported, `eval`/`exec`-executed, or run via `pytest`. Runtime verification applies only to the trusted bundled `sample_app`.
- **Not Production Hosting**: This setup targets reproducible local deployment and CI smoke verification without TLS termination, authentication, external databases, or orchestration.
