# FlagLens Security Model (Milestones 4 & 5)

## 1. Threat Model & Trust Boundaries

1. **Multi-user Project & Job Isolation**: Clients must never gain access to another user's uploaded Python workspaces, analysis results, or durable jobs merely by supplying a `project_id`, `job_id`, or `idempotency_key`.
2. **Fail-Closed Secret & Deployment Configuration**: Missing or short signing secrets, missing/expired/revoked bearer tokens, corrupted metadata, and wildcard credentialed CORS origins in deployment must deny access (`HTTP 503` / `HTTP 401` / `HTTP 403` / startup error) rather than degrading to unauthenticated mode.
3. **Static-Only Upload Boundary**: Uploaded archives remain parsed exclusively via `ast.parse(...)` and are never executed (`pytest` remains restricted to bundled `sample_app`).
4. **Redis Queue & Worker Integrity**: Redis carries only validated `job_id` references; authoritative `owner_id` and `project_id` live solely in file-locked `JobStore` manifests and workspace `metadata.json`. Worker transitions must verify and preserve ownership without trusting queue messages.

---

## 2. Authentication & Session Design

- **Token Cryptography**: `itsdangerous.URLSafeTimedSerializer` (`itsdangerous>=2.2.0`, HMAC-SHA512 signed, URL-safe timestamped tokens) keyed by `FLAGLENS_AUTH_SECRET` (`>= 32` UTF-8 characters required).
- **Password Hashing**: Python standard library OpenSSL `hashlib.scrypt` (`n=16384`, `r=8`, `p=1`, `dklen=32`) with per-user `16`-byte random salts (`secrets.token_bytes(16)`) and constant-time digest verification (`hmac.compare_digest`). No hardcoded or default demo passwords exist in source code or container configuration.
- **Session Store & Logout Revocation**:
  - Issued tokens encode `{ "uid": user_id, "uname": username, "sid": session_id }`.
  - Durable session manifests in `<workspaces_root>/auth/sessions.json` (protected by `CrossProcessFileLock`) record `sid`, `user_id`, `created_at`, `expires_at`, and `revoked_at`.
  - `POST /auth/logout` revokes `sid` immediately; presenting a revoked token or a token past `FLAGLENS_SESSION_TTL_SECONDS` (default `3600` seconds) returns `HTTP 401`.
- **Credential Provisioning**:
  - `POST /auth/register` creates a user account when `FLAGLENS_ALLOW_REGISTRATION` is enabled (`true` by default; set `false` for invite-only deployments).
  - Optional environment-driven bootstrapping via `FLAGLENS_BOOTSTRAP_USERS_JSON` (pre-hashed `scrypt$` entries or explicit operator env credentials) when registration is disabled.
- **Fail-Closed Policy**:
  - When `FLAGLENS_AUTH_SECRET` is unset or `< 32` chars:
    - In `FLAGLENS_ENV=production` (`FLAGLENS_STRICT_CONFIG=true`), `create_app()` fails at startup with `RuntimeError`.
    - Otherwise, `/health` and `/auth/config` remain reachable for health probes and diagnostics (`auth_ready: false`), while all `/auth/*` credential endpoints and all protected routes (`/projects*`, `/analyze`, `/jobs/*`, `/flags`, `/graph`, `/risks`, `/generate-tests`, `/run-tests`, `/results`, `/explanations`) fail closed with `HTTP 503`.

---

## 3. Ownership & Per-Resource Authorization

- **Uploaded Projects (`proj_*`)**:
  - `POST /projects/upload` requires an authenticated user and persists `"owner_id": user.user_id` inside `<workspaces_root>/<project_id>/metadata.json`.
  - `GET /projects` lists `sample_app` plus only uploaded workspaces whose `owner_id == user.user_id`.
  - `GET /projects/{project_id}`, `DELETE /projects/{project_id}`, `POST /analyze`, `POST /jobs/analyze`, `GET /flags`, `GET /graph`, `GET /risks`, `GET /results`, `GET /explanations` verify `owner_id == user.user_id` for uploaded workspaces. Requests targeting another user's or unowned project fail with `HTTP 403`.
- **Trusted Bundled Demo (`sample_app`)**:
  - Visible and executable (including `/generate-tests` and `/run-tests`) to authenticated users, preserving the local trusted demonstration without allowing uploaded project code execution.
- **Durable Jobs (`job_*`)**:
  - `JobStore.create_job(project_id, owner_id=..., idempotency_key=...)` persists `"owner_id"` inside `jobs/job_*.json` and scopes idempotency/active-job deduplication by `(owner_id, project_id, idempotency_key)` so even on shared `sample_app` no user can hijack or deduce another user's job.
  - `GET /jobs/{job_id}` and `GET /jobs/{job_id}/results` enforce **both** loopback protection (`_ensure_local_job_request`) and `job["owner_id"] == user.user_id` (`HTTP 403` on mismatch).
  - `AnalysisWorker.process_job` reads `owner_id` strictly from `JobStore`, cross-checks uploaded workspace `metadata["owner_id"] == job["owner_id"]` before execution, and preserves `owner_id` across all `JobStore.transition_job` updates.

---

## 4. Legacy Metadata Migration Safety

- Pre-Milestone-4 workspaces (`metadata.json` without `owner_id`) and pre-Milestone-4 jobs (`job_*.json` without `owner_id`) remain schema-readable by cleanup and `JobStore` consistency checks (`attempt`, `version`, `status` preserved), **never crash**, and **never auto-claim** ownership.
- Because `owner_id` is absent/`None`, all authenticated HTTP requests deny access (`HTTP 403`) and omit legacy unowned projects from `GET /projects`, failing closed while still permitting 24h TTL expiration cleanup.
- An explicit administrative helper (`migrate_legacy_ownership`) supports assigning legacy unowned records only when explicitly invoked by an operator with a target `user_id`.

---

## 5. Network & CORS Hardening

- Wildcard credentialed CORS (`allow_origins=["*"]` + `allow_credentials=True`) is eliminated.
- `FLAGLENS_CORS_ORIGINS` specifies explicit trusted origins; in development it defaults to local loopback frontend URLs (`http://localhost:8080`, `http://127.0.0.1:8080`, `http://localhost:5173`, `http://127.0.0.1:5173`). In `FLAGLENS_ENV=production`, `FLAGLENS_CORS_ORIGINS` must be explicitly configured without `*`.
- Loopback restriction `_ensure_local_job_request` on `/jobs/*` remains enabled by default; Redis and Worker remain bound exclusively to the internal Docker network (`flaglens_internal`) with no published host ports.
