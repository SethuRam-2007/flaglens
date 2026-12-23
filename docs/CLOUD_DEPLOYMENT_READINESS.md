# FlagLens Cloud Deployment Readiness Guide

This document defines the hardened configuration, security boundaries, and remaining operational gaps for deploying FlagLens outside local development.

---

## 1. Architecture

```text
HTTPS Reverse Proxy (TLS termination)
        | (127.0.0.1:8000)
        v
+--------------------+        +--------------------+
| flaglens-backend   | -----> | redis (internal)   |
| (FastAPI + Auth)   |        | flaglens_internal  |
+--------------------+        +--------------------+
        |                               ^
        | shared persistent volume      | BLMOVE / LREM
        v                               |
  flaglens_workspaces  <----->  flaglens-worker (non-root, static-only)
  (metadata, jobs, auth)
```

- **Local development**: [compose.yaml](../compose.yaml) binds API to `127.0.0.1:8000`, defaults CORS to explicit loopback dev origins, and connects to unauthenticated local Redis on `flaglens_internal`.
- **Hardened deployment**: [compose.prod.yaml](../compose.prod.yaml) enables `FLAGLENS_ENV=production` + `FLAGLENS_STRICT_CONFIG=true`, enforces mandatory auth secrets, explicit HTTPS CORS origins, and Redis authentication (`--requirepass`).

---

## 2. Required Environment Variables

See [`.env.example`](../.env.example) for backend configuration and `VITE_API_BASE_URL` for the React frontend build.

| Variable | Required in Deployment | Default (Dev) | Purpose |
| :--- | :---: | :--- | :--- |
| `FLAGLENS_ENV` | Yes (`production`) | `development` | Enables strict startup validation |
| `FLAGLENS_STRICT_CONFIG` | Yes (`true`) | `false` | Fails closed on weak secrets or unsafe CORS |
| `FLAGLENS_AUTH_SECRET` | **Yes** (`>= 32` chars) | Unset *(fail closed `503`)* | HMAC-SHA512 key for `itsdangerous` signed session tokens |
| `FLAGLENS_CORS_ORIGINS` | **Yes** (HTTPS origins) | `http://localhost:8080`, `127.0.0.1:8080`, `5173` | Explicit trusted browser origins (no `*` allowed) |
| `FLAGLENS_REDIS_PASSWORD` | **Yes** (`compose.prod.yaml`) | Unset | Authenticates Redis (`--requirepass`) on `flaglens_internal` |
| `FLAGLENS_REDIS_URL` | Yes | `redis://127.0.0.1:6379/0` | Redis connection URI (includes password in deployment) |
| `FLAGLENS_ALLOW_REGISTRATION` | Recommended `false` | `true` | Controls public `POST /auth/register` availability |
| `FLAGLENS_BOOTSTRAP_USERS_JSON` | Optional | Empty | Pre-provisioned `scrypt$` accounts for invite-only deployments |
| `FLAGLENS_SESSION_TTL_SECONDS` | Optional | `3600` | Signed bearer token & session TTL |
| `FLAGLENS_WORKSPACES_ROOT` | Yes | `<temp>/flaglens_workspaces` | Persistent path for workspaces, durable jobs, and auth stores |
| `FLAGLENS_WORKSPACE_TTL_HOURS` | Optional | `24` | Upload workspace cleanup retention |
| `FLAGLENS_JOB_TIMEOUT_SECONDS` | Optional | `120` | Subprocess analysis timeout in worker |

Frontend build configuration:
- Set `VITE_API_BASE_URL` at build time to the **HTTPS** API origin (for example `https://api.flaglens.example.com`). Never embed auth secrets or demo passwords in frontend environment variables or source code.

---

## 3. Secret Configuration

1. Generate `FLAGLENS_AUTH_SECRET` with at least 32 random bytes (`openssl rand -hex 32`) and `FLAGLENS_REDIS_PASSWORD` cleanly via secret manager or root-only `.env` (`chmod 600`).
2. Keep secrets out of Git history, container images (`Dockerfile`), and Compose defaults (`compose.prod.yaml` fails Compose interpolation if unset).
3. If disabling public registration (`FLAGLENS_ALLOW_REGISTRATION=false`), pre-generate `scrypt$` password hashes (`app.projects.auth.hash_password`) and supply them via `FLAGLENS_BOOTSTRAP_USERS_JSON`.

---

## 4. Authentication Requirements

- All analysis, upload, workspace listing, deletion, and job routes require `Authorization: Bearer <token>`.
- Only `/health`, `/auth/config`, `/auth/register`, `/auth/login`, and OpenAPI docs are reachable unauthenticated (plus `/auth/logout` with an active token).
- Tokens are signed with `itsdangerous.URLSafeTimedSerializer` and verified against durable session manifests (`<workspaces_root>/auth/sessions.json`), ensuring immediate revocation upon `POST /auth/logout` and deterministic expiry.
- Passwords are hashed using Python OpenSSL `hashlib.scrypt` (`16`-byte random salt, constant-time digest check).
- Missing or short `FLAGLENS_AUTH_SECRET` fails closed (`RuntimeError` at boot when `FLAGLENS_ENV=production`; `HTTP 503` on protected and auth routes otherwise).
- All uploaded projects (`proj_*`) and queued jobs (`job_*`) store `owner_id`; cross-user access fails with `HTTP 403`. Legacy unowned records fail closed (`403`) until migrated explicitly via admin helper.

---

## 5. Persistent Storage

Mount durable volumes with proper permissions (`UID 10001` `flaglens` ownership):
- `flaglens_workspaces` (`/var/lib/flaglens/workspaces`): Holds user workspaces, `auth/` (`users.json`, `sessions.json`), `jobs/`, and leases. Must be shared by `flaglens-backend` and `flaglens-worker`.
- `flaglens_data` (`/app/data`) & `flaglens_generated_tests` (`/app/generated_tests`): Holds `sample_app` state on backend (`flaglens-worker` intentionally omits these mounts).
- `flaglens_redis_data` (`/data` on `redis` in `compose.prod.yaml`): Persists AOF/RDB queue snapshots cleanly.

---

## 6. Network Restrictions

- **API Binding**: Published solely on `127.0.0.1:8000:8000`; terminate HTTPS externally via Nginx, Caddy, or a cloud load balancer.
- **CORS**: Explicit trusted origin list only (`FLAGLENS_CORS_ORIGINS`), `allow_credentials=True`, explicit methods (`GET`, `POST`, `DELETE`, `OPTIONS`), explicit headers (`Authorization`, `Content-Type`, `Idempotency-Key`). No `*` wildcard.
- **Redis & Worker**: Connected exclusively to `flaglens_internal` (`internal: true`) with zero host-published ports and zero external egress.
- **Job Loopback Guard**: `_ensure_local_job_request` restricts `/jobs/*` to trusted loopback clients and rejects `X-Forwarded-For` / `Forwarded` (`HTTP 403`). It is **preserved** intentionally; remote browser access to `/jobs/*` requires adding explicit trusted reverse-proxy identity/rate-limit policy rather than weakening loopback checks.

---

## 7. Container Security

Both [Dockerfile](../Dockerfile) and [compose.prod.yaml](../compose.prod.yaml) enforce:
- Non-root runtime UID/GID (`10001` `flaglens`, `redis` on Redis container)
- `cap_drop: [ALL]` and `security_opt: [no-new-privileges:true]`
- `read_only: true` root filesystems with size-bounded `noexec,nosuid,nodev` `/tmp` `tmpfs`
- PID caps (`pids_limit: 128` backend, `256` worker, `64` redis) and memory/CPU limits (`mem_limit`, `cpus`)
- Strict static-only AST parsing (`ast.parse`) for all uploaded ZIPs; untrusted uploaded code is never executed.

---

## 8. Health Monitoring

- **Backend**: `GET /health` returns `200 {"status": "ok"}` (container `HEALTHCHECK` every `30s`).
- **Redis**: `REDISCLI_AUTH="$REDIS_PASSWORD" redis-cli ping` (every `5s`).
- **Worker**: Python `redis.Redis.from_url(...).ping()` (every `15s`).

---

## 9. Remaining Deployment Blockers

Before exposing FlagLens to untrusted public internet traffic, address these documented architectural limits:
1. **Single-Worker & File-Backed State**: Auth (`users.json`/`sessions.json`), job manifests (`jobs/*.json`), and workspace locks (`CrossProcessFileLock`) assume a single host volume and single analysis worker; horizontal multi-replica scaling requires moving state to a transactional database (e.g. PostgreSQL).
2. **Loopback Restriction on `/jobs/*`**: Existing `/jobs/*` endpoints intentionally block non-loopback / forwarded proxy requests (`HTTP 403`), limiting background job polling to local or same-host UI/proxy topologies until proxy-trusted authorization and rate limiting are introduced.
3. **Edge TLS & Rate Limiting**: Uvicorn itself runs HTTP on `127.0.0.1:8000` and relies on an external reverse proxy (Nginx/Caddy/ALB) for HTTPS, request-size caps, and brute-force login/upload rate limiting.
4. **Backup & Secret Rotation**: Automated snapshots of `flaglens_workspaces` and secret-rotation overlap (`URLSafeTimedSerializer` multi-key rollout) are operational tasks not automated in Compose.

---

## 10. Deployment Verification Checklist

1. Generate `FLAGLENS_AUTH_SECRET` (`>= 32` chars) and `FLAGLENS_REDIS_PASSWORD`; set `FLAGLENS_ENV=production` and `FLAGLENS_CORS_ORIGINS=https://<your-domain>`.
2. Validate config syntax: `docker compose -f compose.prod.yaml config -q`.
3. Verify unauthenticated startup failure when `FLAGLENS_AUTH_SECRET` is absent (`strict_config=True` raises `RuntimeError`) and non-strict fails closed (`HTTP 503`).
4. Build and launch stack behind TLS proxy (`docker compose -f compose.prod.yaml up -d --wait`) and verify all 3 services reach `healthy`.
5. Confirm `GET /health` returns `200`, unauthenticated `GET /projects` and `POST /analyze` return `401`, and `redis` / `flaglens-worker` expose zero public ports (`docker compose ps`).
6. Sign in from the HTTPS frontend origin, upload a sample ZIP project, verify second user receives `403` on the first user's `project_id` and `job_id`, verify `POST /auth/logout` revokes the token (`401`), and verify cleanup/non-execution guarantees.
