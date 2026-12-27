# FlagLens: Static Feature-Flag Dependency & Interaction Risk Analyzer

FlagLens is an authenticated Python static-analysis tool, REST API, worker pipeline, and CI quality gate that discovers feature flags from Python source code via AST inspection, maps flag-to-function-to-state dependencies with NetworkX, computes explainable heuristic interaction risk scores (`0–100`), and produces code-backed explanations.

- **Trusted Bundled Demo (`sample_app`)**: Explicitly selectable demonstration workspace supporting static analysis plus targeted `pytest` test generation and runtime verification.
- **Uploaded Python Projects (`.zip`)**: Processed strictly in **static-analysis-only mode** inside per-user isolated workspaces. Uploaded Python code is **never** imported, evaluated, or executed.

> **Research & Scope Framing**: FlagLens is a static flag-discovery, dependency-mapping, and explainable risk-screening system—not a formal semantic verifier. Numeric risk scores (`0–100`) are heuristic structural signals backed by AST evidence rather than proven probabilities of runtime failures.

---

## Table of Contents

1. [Project Purpose & Overview](#1-project-purpose--overview)
2. [Verified Features](#2-verified-features)
3. [System Architecture](#3-system-architecture)
4. [Supported Feature-Flag Patterns](#4-supported-feature-flag-patterns)
5. [Technology Stack](#5-technology-stack)
6. [Repository Structure](#6-repository-structure)
7. [Authentication & Environment Configuration (`FLAGLENS_AUTH_SECRET`)](#7-authentication--environment-configuration-flaglens_auth_secret)
8. [Windows & Cross-Platform Local Setup](#8-windows--cross-platform-local-setup)
9. [Synchronous vs. Asynchronous Analysis (Redis + Worker)](#9-synchronous-vs-asynchronous-analysis-redis--worker)
10. [Docker Compose Setup (`compose.yaml` & `compose.prod.yaml`)](#10-docker-compose-setup-composeyaml--composeprodyaml)
11. [ZIP Upload Workflow & Static-Only Security](#11-zip-upload-workflow--static-only-security)
12. [API Endpoints](#12-api-endpoints)
13. [Frontend Integration](#13-frontend-integration)
14. [Testing & GitHub Actions CI](#14-testing--github-actions-ci)
15. [Single-Parse AST Performance](#15-single-parse-ast-performance)
16. [Benchmark Results & Honest Interpretation](#16-benchmark-results--honest-interpretation)
17. [Known Limitations](#17-known-limitations)

---

## 1. Project Purpose & Overview

Testing every combination of $N$ active feature flags scales exponentially ($2^N$). FlagLens parses Python repositories statically using Python's `ast` module, identifies flag checks across module (`<module>`), function, and class scopes, builds a directed dependency graph across synchronous call chains, shared symbols, and Celery async dispatches, and surfaces potentially conflicting pairs (such as conditional state omission combined with an unguarded `raise`) before deployment.

---

## 2. Verified Features

- **Conservative Multi-Framework Flag Discovery (`backend/app/discovery/scanner.py`)**: Recognizes `is_enabled(...)` (plus `is_enabled(<dynamic>)` diagnostics for unresolved arguments), Pyramid `request.feature(...)` / `self.request.feature(...)`, Django Waffle function calls and `@waffle_switch` / `@waffle_flag` decorators, and Read the Docs `project.has_feature(Feature.<MEMBER>)`.
- **Single-Parse AST & Binding Reuse (`ParsedProject`, `DiscoveryBundle`)**: Parses each `.py` file once per analysis run, collects per-file framework bindings once, and skips unreadable files or syntax errors safely in tolerant mode (`skip_syntax_errors=True`).
- **Branch-, Class-, & Async-Aware Dependency Graphs (`backend/app/dependencies/analyzer.py`)**: Maps flag checks, synchronous calls, `<module>` top-level flows, `ClassName.method` / `self.attr` usage, shared dictionary keys/globals, and conservative Celery `.delay()` / `.apply_async()` edges (`relation="dispatches_async"`).
- **Guard-Aware Heuristic Risk Scoring & Explainability (`backend/app/risk/detector.py`, `backend/app/explainability/explainer.py`)**: Evaluates branch polarity, conditional omission, nested `event_id` ownership, non-raising defensive guards (`is not None`, `.get(...)`, `in`), `if`/`elif` precedence (`CONDITIONAL_PRECEDENCE`), multi-flag DNF `AND`/`OR`/negation guard sufficiency (`multi_flag_context` + `MULTI_FLAG_GUARD`), and conservative async task semantics.
- **Authentication & Per-User Workspace Isolation (`backend/app/projects/auth.py`)**: `itsdangerous` signed bearer tokens backed by `scrypt` password hashes, session revocation (`POST /auth/logout`), fail-closed `FLAGLENS_AUTH_SECRET`, and strict per-user project/job ownership checks.
- **Hardened ZIP Uploads & TTL Workspaces (`backend/app/projects/archive.py`, `backend/app/projects/manager.py`)**: `64 KiB` chunked upload enforcement (`HTTP 413` over `5 MiB`), ZIP-slip/symlink/executable rejection, static-only upload isolation, and `24h` fail-closed workspace TTL cleanup.
- **Asynchronous Queue + Isolated Worker (`backend/app/projects/jobs.py`, `queue.py`, `leases.py`, `worker.py`)**: Durable JSON job manifests locked across processes, Redis list queue (`RPUSH` / `BLMOVE` / `LREM`), heartbeat workspace leases, and timeout-bounded worker subprocesses (`FLAGLENS_JOB_TIMEOUT_SECONDS=120`).
- **Targeted `pytest` Demo Verification (`backend/app/testgen/generator.py`, `verification/verifier.py`)**: Available strictly for the trusted bundled `sample_app` demo; rejected with `HTTP 400` (`ProjectExecutionForbiddenError`) on uploaded projects.
- **Static CI/CD CLI Gate (`backend/flaglens_ci.py`, `.github/workflows/flaglens-ci.yml`)**: Outputs JSON/Markdown reports and supports `--fail-on {none,medium,high}` without executing target source code.

---

## 3. System Architecture

```text
React Dashboard (separate repo: SethuRam-2007/pixel-perfect-recreation-2453)
      |
      v  (Bearer Auth + Explicit Origin CORS + Multipart ZIP / JSON)
FastAPI Backend (backend/app/api/main.py)
      |
      +---> POST /analyze (Synchronous)
      |           |
      |           v
      |     ProjectManager.analyze_project() -> Static Analyzer -> data/ or workspace JSON
      |
      +---> POST /jobs/analyze (Asynchronous, Loopback-Only, HTTP 202 / 200 idempotent)
                  |
                  v
            Redis Queue (flaglens:queue:analyze / processing)
                  |
                  v
            Isolated Worker (python -m app.worker -> bounded subprocess)
                  |
                  v
            Single-Parse Static Pipeline:
              parse_project -> discover_flags_with_bundle -> build_graph -> detect_risks -> generate_explanations
                  |
                  v
            Durable JSON Storage (workspaces/jobs/<job_id>.json & project/job artifacts)
```

---

## 4. Supported Feature-Flag Patterns

Verified directly in [`backend/app/discovery/scanner.py`](backend/app/discovery/scanner.py) and tested in `test_discovery.py`, `test_request_feature_recognition.py`, `test_waffle_recognition.py`, `test_readthedocs_recognition.py`, `test_dependencies.py`, and `test_risks.py`:

| Mechanism / Framework | Recognized Forms | Scope & Resolution Rules | Diagnostics / Exclusions |
| :--- | :--- | :--- | :--- |
| **Core `is_enabled(...)`** | `is_enabled(MY_FLAG)`, `is_enabled("MY_FLAG")`, `is_enabled(flag=MY_FLAG)`, `flags.is_enabled(MY_FLAG)`, `is_enabled(flags.MY_FLAG)` | Resolves literal strings, `NAME = "NAME"` constants, imported aliases (`from flags import X as alias`), and local aliases; zero-arg `obj.is_enabled()` getters and comments/strings ignored | Unresolved calls with arguments (e.g. `is_enabled(var)`, `is_enabled(f"X_{y}")`) emit `is_enabled(<dynamic>)` diagnostics with file/line; `getenv`, `is_feature_enabled`, `feature_enabled`, `flag_enabled`, `has_flag`, `get_flag` emit unsupported warnings |
| **Pyramid `request.feature(...)`** | `request.feature("FLAG")`, `self.request.feature("FLAG")` | Single non-empty, single-line string literal across function, class method, and `<module>` scopes | Dynamic calls flagged as `request.feature(<dynamic>)`; arbitrary `<obj>.feature(...)` receivers excluded conservatively |
| **Django Waffle Calls & Decorators** | `waffle.switch_is_active("FLAG")`, `sample_is_active("FLAG")`, `flag_is_active(request, "FLAG")`, `@waffle_switch("FLAG")`, `@waffle_flag("FLAG")` (plus keyword/aliased imports) | Statically verified `import waffle` / `from waffle ...` / `from waffle.decorators ...` imports with parameter shadowing checks and hyphenated flag names | Dynamic call arguments emit `waffle.<fn>(<dynamic>)`; dynamic decorators emit `waffle.<decorator>(<dynamic>)`; shadowed/non-Waffle imports ignored |
| **Read the Docs `Feature.has_feature(...)`** | `project.has_feature(Feature.FLAG)`, `<obj>.project.has_feature(...)`, `*_project.has_feature(...)`, `self.has_feature(Feature.X)` inside `class *Project` | Enum class and member must resolve statically to a verified `class Feature` definition/import (`feature=` / `feature_id=` kwargs supported) | Dynamic arguments on verified receivers emit `project.has_feature(<dynamic>)`; unannotated receivers (e.g. `self.instance.has_feature(...)`) excluded |
| **Celery Async Tasks (Call Graph)** | `@shared_task`, `@task`, `@app.task` (on verified `Celery(...)` apps) dispatched via `.delay(...)` or `.apply_async(...)` | Statically resolved local, imported, and module-qualified task targets added as `dispatches_async` edges | Does not infer guaranteed execution order or in-process shared-state conflicts across workers; `send_task(...)` and canvases excluded |

---

## 5. Technology Stack

- **Backend (`backend/requirements.txt`)**: Python `3.12+` (tested locally on `3.14.7`), `fastapi>=0.115`, `uvicorn>=0.30`, `networkx>=3.0`, `pydantic`, `pytest>=8.0`, `httpx>=0.27`, `python-multipart>=0.0.9`, `redis>=5.0`, `itsdangerous>=2.2`.
- **Queue & Containers**: Redis (`redis:7-alpine`), Docker & Docker Compose v2, GitHub Actions (`ubuntu-latest`).
- **Frontend (separate repo `pixel-perfect-recreation-2453`)**: React `19`, TypeScript, TanStack Start / Router / Query, Vite `8`, Tailwind CSS `v4`, Vitest.

---

## 6. Repository Structure

```text
flaglens/
├── .env.example                          # Template backend configuration variables
├── .github/workflows/flaglens-ci.yml     # 24-suite CI gate, docker-smoke, compose-e2e, prod security
├── Dockerfile                            # Non-root Python 3.12-slim backend/worker image (UID 10001)
├── compose.yaml                          # Local/dev API + Redis + Worker stack
├── compose.prod.yaml                     # Hardened deployment Compose template (strict secrets + Redis auth)
├── backend/
│   ├── app/
│   │   ├── api/main.py                   # FastAPI routes, auth guards, CORS, bounded upload streaming
│   │   ├── discovery/scanner.py          # Single-parse AST flag discovery & unsupported diagnostics
│   │   ├── dependencies/analyzer.py      # NetworkX call, class/module, shared-state, & Celery edges
│   │   ├── risk/detector.py              # Branch, precedence, guard, async & multi-flag risk engine
│   │   ├── risk/models.py                # Risk dataclasses & multi-flag guard structures
│   │   ├── explainability/explainer.py   # Code-backed explanations & static vs runtime disclaimers
│   │   ├── projects/
│   │   │   ├── auth.py                   # scrypt user store, bearer sessions, logout revocation
│   │   │   ├── archive.py                # Hardened ZIP extraction (.py-only, traversal/symlink guards)
│   │   │   ├── manager.py                # Workspace isolation, ownership checks, TTL cleanup, analysis orchestration
│   │   │   ├── jobs.py                   # Atomic JSON durable job metadata & transitions
│   │   │   ├── leases.py                 # Cross-process Redis/file workspace leases with heartbeat
│   │   │   ├── locks.py                  # Cross-process file locking
│   │   │   └── queue.py                  # Redis list queue wrapper
│   │   ├── testgen/generator.py          # Targeted pytest generation (sample_app only)
│   │   ├── verification/verifier.py      # Trusted sample_app pytest verification runner
│   │   └── worker.py                     # Standalone Redis worker executing jobs in subprocesses
│   ├── flaglens_ci.py                    # Standalone static CI gate CLI
│   ├── run_server.py                     # Local Uvicorn launcher (127.0.0.1:8000)
│   ├── verify_compose_e2e.py             # Compose E2E auth, upload, queue, worker, isolation check
│   ├── requirements.txt                  # Python dependencies
│   └── test_*.py                         # 24 backend unit, security, recognition, & integration suites
├── benchmark/                            # Synthetic v5/v6 benchmarks & exploratory external reports
├── docs/                                 # CI_CD_INTEGRATION.md & DOCKER_DEPLOYMENT.md
└── sample_app/                           # Trusted bundled e-commerce demo application
```

---

## 7. Authentication & Environment Configuration (`FLAGLENS_AUTH_SECRET`)

FlagLens enforces bearer-token authentication on all workspace, project, analysis, and job endpoints (`/projects*`, `/analyze`, `/jobs/*`, `/flags`, `/graph`, `/risks`, `/generate-tests`, `/run-tests`, `/results`, `/explanations`, `/auth/me`, `/auth/logout`). Only `/health`, `/auth/config`, `/auth/login`, and `/auth/register` are unauthenticated.

- **`FLAGLENS_AUTH_SECRET` (Required, `>= 32` characters)**: Signs bearer session tokens via `itsdangerous.URLSafeTimedSerializer`.
  - In `development` mode, starting the API without `FLAGLENS_AUTH_SECRET` leaves authentication unconfigured (`auth_ready: false`) so `/auth/login`, `/auth/register`, and protected endpoints fail closed with `HTTP 503`.
  - In strict/production mode (`FLAGLENS_ENV=production` or `FLAGLENS_STRICT_CONFIG=true`), `create_app()` raises `RuntimeError` immediately if `FLAGLENS_AUTH_SECRET` (<32 chars) or `FLAGLENS_CORS_ORIGINS` is missing, wildcard `*` is used, or non-HTTPS non-loopback origins are given.
- **Additional Configuration Variables (`.env.example`)**:
  - `FLAGLENS_ENV` (`development` | `production`) and `FLAGLENS_STRICT_CONFIG` (`false` | `true`)
  - `FLAGLENS_ALLOW_REGISTRATION` (`true` for local dev; recommended `false` in production alongside `FLAGLENS_BOOTSTRAP_USERS_JSON`)
  - `FLAGLENS_SESSION_TTL_SECONDS` (default `3600`)
  - `FLAGLENS_CORS_ORIGINS` (comma-separated explicit origins; defaults in dev to `http://localhost:8080,http://127.0.0.1:8080,http://localhost:5173,http://127.0.0.1:5173`)
  - `FLAGLENS_REDIS_URL` (e.g. `redis://127.0.0.1:6379/0`), `FLAGLENS_REDIS_PASSWORD` (required by `compose.prod.yaml`)
  - `FLAGLENS_WORKSPACES_ROOT`, `FLAGLENS_WORKSPACE_TTL_HOURS` (default `24`), `FLAGLENS_JOB_TIMEOUT_SECONDS` (default `120`)

---

## 8. Windows & Cross-Platform Local Setup

### Backend Installation & API Startup (Windows PowerShell)

Run from the `flaglens` repository root:

```powershell
python -m pip install --upgrade pip
pip install -r backend/requirements.txt

$env:FLAGLENS_ENV = "development"
$env:FLAGLENS_ALLOW_REGISTRATION = "true"
$env:FLAGLENS_CORS_ORIGINS = "http://localhost:8080,http://127.0.0.1:8080,http://localhost:8081,http://127.0.0.1:8081,http://localhost:5173,http://127.0.0.1:5173"
$env:FLAGLENS_AUTH_SECRET = (python -c "import secrets; print(secrets.token_hex(32))")
python backend/run_server.py
```

The FastAPI server starts on `http://127.0.0.1:8000` (OpenAPI docs at `http://127.0.0.1:8000/docs`).

*(On Linux/macOS bash, export the same variables with `export FLAGLENS_AUTH_SECRET="$(openssl rand -hex 32)"`.)*

### Optional Async Worker Process (Windows PowerShell)

To enable **Analyze Async** (`POST /jobs/analyze`) locally outside Docker, start Redis (for example on `127.0.0.1:6379`) and run the worker in a second terminal from the `flaglens` root sharing the same `FLAGLENS_WORKSPACES_ROOT` and `FLAGLENS_REDIS_URL`:

```powershell
$env:PYTHONPATH = "backend"
$env:FLAGLENS_REDIS_URL = "redis://127.0.0.1:6379/0"
python -m app.worker
```

### Standalone Static CI Gate (No API Server Required)

```powershell
python backend/flaglens_ci.py --project sample_app --output-dir flaglens-reports --fail-on none --format both
```

*(Optional `--fail-on medium` or `--fail-on high` exits with status `2` when matching risk pairs are found.)*

---

## 9. Synchronous vs. Asynchronous Analysis (Redis + Worker)

| Aspect | Synchronous (`POST /analyze`) | Asynchronous (`POST /jobs/analyze`) |
| :--- | :--- | :--- |
| **Prerequisites** | FastAPI backend only | FastAPI backend + healthy **Redis** + running **`python -m app.worker`** sharing workspace storage |
| **Network Policy** | Accessible via authenticated API + allowed CORS origins | **Loopback-only** (`127.0.0.1`, `::1`, `localhost`) with no `X-Forwarded-For` / `Forwarded` headers (`HTTP 403` otherwise) |
| **Execution** | Runs inside the API request lifecycle via `ProjectManager.analyze_project(...)` | Persists durable `queued` job (`HTTP 202`, or `HTTP 200` idempotent reuse), pushes `job_id` to Redis (`flaglens:queue:analyze`), worker runs timeout-bounded child subprocess (`--run-job-task`) with workspace lease heartbeat |
| **Failure When Queue Down** | Not affected | Fails closed with **`HTTP 503`** (`QueueUnavailableError`) without writing phantom queued jobs |
| **State Lifecycle** | Updates workspace artifacts (`flags.json`, `graph.json`, `risks.json`, `explanations.json`) | `queued` → `running` → `succeeded` / `failed` / `cancelled` / `expired`; results retrieved at `GET /jobs/{job_id}/results` |

---

## 10. Docker Compose Setup (`compose.yaml` & `compose.prod.yaml`)

### Development Compose (`compose.yaml`)

Launches `flaglens-backend` (`127.0.0.1:8000:8000`, non-root `UID 10001`, read-only rootfs, `cap_drop: ALL`), `redis` (`redis:7-alpine`, internal-only `flaglens_internal` network, no published host ports), and `flaglens-worker` (`python -m app.worker`, non-root, read-only rootfs, `flaglens_internal`):

```powershell
$env:FLAGLENS_AUTH_SECRET = (python -c "import secrets; print(secrets.token_hex(32))")
docker compose up --build -d --wait
docker compose ps
docker compose logs -f
docker compose down
```

### Hardened Deployment Template (`compose.prod.yaml`)

Requires explicit secrets and strict HTTPS origins (unless localhost loopback) before startup—empty secrets fail closed:

```powershell
$env:FLAGLENS_AUTH_SECRET = (python -c "import secrets; print(secrets.token_hex(32))")
$env:FLAGLENS_REDIS_PASSWORD = (python -c "import secrets; print(secrets.token_hex(24))")
$env:FLAGLENS_CORS_ORIGINS = "https://your-flaglens-domain.example"
docker compose -f compose.prod.yaml up --build -d --wait
```

See [`docs/DOCKER_DEPLOYMENT.md`](docs/DOCKER_DEPLOYMENT.md) for container troubleshooting.

---

## 11. ZIP Upload Workflow & Static-Only Security

1. **Authenticated Ownership**: Every uploaded ZIP is associated with `user.user_id`. Users can list (`GET /projects`), inspect (`GET /projects/{project_id}`), analyze, and delete (`DELETE /projects/{project_id}`) only their own uploaded workspaces (`HTTP 403` across users).
2. **Bounded Streaming & Archive Validation (`archive.py`, `main.py`)**:
   - Streamed in `64 KiB` chunks; aborts with `HTTP 413` above **`5 MiB`** compressed upload size using actual received bytes.
   - Enforces **`10 MiB`** maximum extracted size, **`200`** maximum archive entries, **`10`** max path depth, unencrypted ZIP format, and UTF-8 `.py` text files.
   - Rejects `..` path traversal, drive letters, UNC/absolute paths, Windows reserved names (`CON`, `PRN`, `AUX`, `NUL`, `COM1–9`, `LPT1–9`), symlinks, nested archives (`.zip`, `.tar`, `.whl`, `.egg`, etc.), and binary/executable files (`.exe`, `.dll`, `.so`, `.pyc`, `.sh`, etc.).
3. **Optional `sample_app` Demonstration**: On initial login, the React dashboard starts with an **empty workspace (`No project selected`, `0` metrics)** and does **not** automatically load `sample_app`. Users upload their own `.zip` or click **Load Sample Demo** / select `sample_app` from the workspace selector.
4. **Static-Only Boundary**: Uploaded projects run AST discovery, dependency graphing, heuristic risk analysis, and explanation generation only. `POST /generate-tests` and `POST /run-tests` are rejected (`HTTP 400`) for uploaded projects; `GET /results` reports `runtime_verification_status: "Not Executed"`. Workspaces expire automatically after `24` hours unless protected by an active worker lease (cleaning fails closed if Redis lease checks fail).

---

## 12. API Endpoints

Defined in [`backend/app/api/main.py`](backend/app/api/main.py):

| Endpoint | Access & Constraints | Purpose |
| :--- | :--- | :--- |
| `GET /health` | Public | Health check (`{"status": "ok"}`). |
| `GET /auth/config`, `POST /auth/register`, `POST /auth/login` | Public (gated by `FLAGLENS_AUTH_SECRET` & `FLAGLENS_ALLOW_REGISTRATION`) | Auth readiness config and scrypt + bearer token issuance (`HTTP 503` if secret unconfigured). |
| `GET /auth/me`, `POST /auth/logout` | Bearer auth | Session identity inspection and durable token/session revocation. |
| `POST /projects/upload` | Bearer auth | Bounded `.zip` → `.py` extraction into per-user workspace (`400` invalid ZIP, `413` >5 MiB). |
| `GET /projects`, `GET /projects/{project_id}`, `DELETE /projects/{project_id}` | Bearer auth + ownership | Lists `sample_app` + caller's uploads; inspects or deletes caller-owned uploads (`403` cross-user, `409` active conflict). |
| `POST /analyze` | Bearer auth + ownership | Synchronous static Discovery → Graph → Risk → Explanations (`source_dir` restricted strictly to `sample_app`). |
| `POST /jobs/analyze`, `GET /jobs/{job_id}`, `GET /jobs/{job_id}/results` | Bearer auth + ownership + **loopback-only** | Redis-backed async job submission (`202` / `200` idempotent / `503` queue unavailable), status polling, and results retrieval (`409` not ready / `410` expired). |
| `GET /flags`, `GET /graph`, `GET /risks`, `GET /explanations` | Bearer auth + ownership | Project-scoped static analysis artifacts. |
| `POST /generate-tests`, `POST /run-tests` | Bearer auth + **`sample_app` only** | Generates and runs targeted `pytest` checks for `sample_app` (`HTTP 400` on uploaded projects). |
| `GET /results` | Bearer auth + ownership | Returns `sample_app` verification results, or `"Not Executed"` status JSON for uploaded projects. |

---

## 13. Frontend Integration

The React dashboard lives in **`C:\Users\aseth\OneDrive\Desktop\pixel-perfect-recreation-2453`** ([`SethuRam-2007/pixel-perfect-recreation-2453`](https://github.com/SethuRam-2007/pixel-perfect-recreation-2453)).

Quick start (PowerShell):

```powershell
cd C:\Users\aseth\OneDrive\Desktop\pixel-perfect-recreation-2453
Set-Content -Path .env -Value "VITE_API_BASE_URL=http://127.0.0.1:8000"
npm install
npm run dev
```

*(Ensure the port printed by `npm run dev`—for example `http://localhost:8080` or `http://localhost:8081`—is listed in the backend's `FLAGLENS_CORS_ORIGINS`.)*

---

## 14. Testing & GitHub Actions CI

### Backend Regression Suites (`24 / 24` in `.github/workflows/flaglens-ci.yml`)

Run sequentially from `flaglens` root:

```powershell
python backend/test_discovery.py
python backend/test_dependencies.py
python backend/test_risks.py
python backend/test_generator_tests.py
python backend/test_verification.py
python backend/test_explainability.py
python backend/test_integration.py
python backend/test_v2_upload_and_isolation.py
python backend/test_v3_branch_aware_risks.py
python backend/test_v4_class_aware.py
python backend/test_v5_benchmark.py
python backend/test_v6_risk_accuracy.py
python backend/test_v7_ci.py
python backend/test_v8_docker.py
python backend/test_v8_security.py
python backend/test_v8_module_scope.py
python backend/test_request_feature_recognition.py
python backend/test_waffle_recognition.py
python backend/test_readthedocs_recognition.py
python backend/test_workspace_lifecycle.py
python backend/test_jobs_milestone1.py
python backend/test_worker_milestone2.py
python backend/test_auth_and_cloud_security.py
python backend/test_external_evaluation.py
```

All `24 / 24` suites passed locally after commit `dda9470` (`test_v8_docker.py` skips live Docker CLI execution when Docker is not running locally; `test_worker_milestone2.py` exercises `AnalysisWorker` against `MiniRespServer`).

### GitHub Actions Workflows ([`.github/workflows/flaglens-ci.yml`](.github/workflows/flaglens-ci.yml))

1. `flaglens-ci` — Runs all `24` backend test suites, runs `flaglens_ci.py`, and uploads CI report artifacts.
2. `docker-smoke` — Builds the Docker image, verifies non-root `UID`, `cap_drop=ALL`, `/health`, `/docs`, auth registration/login, and `POST /analyze`.
3. `docker-compose-e2e` — Runs `compose.yaml` (`flaglens-backend`, `redis`, `flaglens-worker`), executes `backend/verify_compose_e2e.py` (authenticated upload, async queue → worker execution, cross-user `403` isolation, logout revocation, Redis `--redis-down` `503`), and validates `compose.prod.yaml` strict fail-closed secrets, Redis password enforcement, and non-published Redis ports.

---

## 15. Single-Parse AST Performance

- **Single-Parse `ParsedProject` & `DiscoveryBundle` Context (`scanner.py`, `analyzer.py`, `detector.py`, `manager.py`)**: Each full analysis run parses every `.py` file **once** (verified at `1` `ast.parse` call per file across all `7` files in `sample_app`), reuses per-file framework bindings across discovery, dependency graphing, and risk analysis, and passes the already-built NetworkX graph directly into `detect_risks(...)`.
- **Invocation-Scoped Reachability Memoization (`detector.py`)**: Caches `nx.descendants` results strictly within a single `detect_risks(...)` invocation (`descendants_cache`) so mutable global state is never shared across projects or requests.

*(Note: Historical OSS timings reported in [`benchmark/FINAL_COMPATIBILITY_REPORT.md`](benchmark/FINAL_COMPATIBILITY_REPORT.md) were recorded prior to implementing `ParsedProject` single-parse reuse.)*

---

## 16. Benchmark Results & Honest Interpretation

FlagLens separates **controlled synthetic benchmarks** from **external open-source compatibility testing**. Do not treat synthetic benchmark scores as proven real-world precision or recall.

### A. Synthetic / Curated Pairwise Benchmarks (`v5` & `v6`, Immutable SHA-256 Preserved)

Thresholds: **FlagLens `MEDIUM+`** triggers at `risk_score >= 35`; **FlagLens `HIGH`** triggers at `risk_score >= 70`.

| Split / Version | Model | Pairs (`Pos / Neg`) | TP | FP | TN | FN | Precision | Recall | F1-Score | FPR | Source |
| :--- | :--- | :---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | :--- |
| `v5 dev` | FlagLens `MEDIUM+` & `HIGH` | `28` (`4 / 24`) | 4 | 0 | 24 | 0 | 1.0000 | 1.0000 | 1.0000 | 0.0000 | [`summary_metrics.csv`](benchmark/results/summary_metrics.csv) |
| `v5 dev` | Overlap Baseline | `28` (`4 / 24`) | 4 | 24 | 0 | 0 | 0.1429 | 1.0000 | 0.2500 | 1.0000 | [`summary_metrics.csv`](benchmark/results/summary_metrics.csv) |
| `v5 held_out` | FlagLens `MEDIUM+ (>=35)` | `58` (`7 / 51`) | 6 | 5 | 46 | 1 | 0.5455 | 0.8571 | 0.6667 | 0.0980 | [`summary_metrics.csv`](benchmark/results/summary_metrics.csv) |
| `v5 held_out` | Overlap Baseline | `58` (`7 / 51`) | 7 | 51 | 0 | 0 | 0.1207 | 1.0000 | 0.2154 | 1.0000 | [`summary_metrics.csv`](benchmark/results/summary_metrics.csv) |
| `v6 on v5 held_out` | FlagLens `MEDIUM+ (>=35)` | `58` (`7 / 51`) | 7 | 2 | 49 | 0 | 0.7778 | 1.0000 | 0.8750 | 0.0392 | [`v6_evaluation_summary.json`](benchmark/results/v6_evaluation_summary.json) |
| `v6 blind synthetic` | FlagLens `MEDIUM+ (>=35)` | `56` (`4 / 52`) | 4 | 0 | 52 | 0 | 1.0000 | 1.0000 | 1.0000 | 0.0000 | [`V6_EVALUATION_REPORT.md`](benchmark/V6_EVALUATION_REPORT.md) |
| `v6 blind synthetic` | Overlap Baseline | `56` (`4 / 52`) | 4 | 40 | 12 | 0 | 0.0909 | 1.0000 | 0.1667 | 0.7692 | [`V6_EVALUATION_REPORT.md`](benchmark/V6_EVALUATION_REPORT.md) |

*(Important caveat: True-positive counts per split are small — `4`, `7`, and `4` pairs.)*

### B. External Open-Source Compatibility & Exploratory Evaluation

Across `3` pinned Python open-source applications (`3,055` `.py` files, `451,965` LOC documented in [`benchmark/FINAL_COMPATIBILITY_REPORT.md`](benchmark/FINAL_COMPATIBILITY_REPORT.md)):
- **`hypothesis/h` (`30ef997a`)**: `12 / 16` call sites recognized (`12 / 15` core), `10` flags, `45` pairs (`0 H / 0 M / 45 L`)
- **`mozilla/kitsune` (`b17e2457`)**: `16 / 17` call sites recognized, `13` flags, `78` pairs (`0 H / 0 M / 78 L`)
- **`readthedocs/readthedocs.org` (`6bf28791`)**: `31 / 40` call sites recognized (`28 / 31` core), `18` flags, `153` pairs (`0 H / 0 M / 153 L`)
- **Total**: `59 / 73` (`80.8%`) full-repo call sites (`56 / 63` / `88.9%` core non-test) prior to adding Waffle decorator & Celery edge support; **`0 / 276` pairs scored `MEDIUM` or `HIGH`** because real-world web apps split state across HTTP/JSON exports (`_js_config`), ORM persistence, and remote services.
- **External Precision/Recall Unverified**: Independent human ground truth in [`benchmark/external_review_blind.csv`](benchmark/external_review_blind.csv) remains unpopulated (`0 / 11` human labels; [`benchmark/EXTERNAL_EVALUATION_STATUS.md`](benchmark/EXTERNAL_EVALUATION_STATUS.md)), so external precision/recall/F1 are intentionally withheld (`python backend/evaluate_external.py`).

---

## 17. Known Limitations

1. **Static & Framework Coverage Bounds**: Non-`request` Pyramid receivers (e.g. `req.feature(...)`), unannotated `ModelForm` receivers (`self.instance.has_feature(...)`), inheritance/MRO/`super()`, `getattr`/`eval`, ORM database models, HTTP→frontend JS config exports, and `celery_app.send_task(...)` / canvas chains are not resolved statically.
2. **Heuristic Scoring & Class-Level Aliasing**: Risk weights and `CONDITIONAL_PRECEDENCE` cues are heuristics, not calibrated runtime bug probabilities; instance attributes (`ClassName.attr`) are tracked per class rather than per distinct runtime instance.
3. **Storage & Worker Topology**: Workspace metadata, auth user/session stores, and job manifests use local JSON files with `CrossProcessFileLock` and a single worker consumer rather than a multi-node SQL database or multi-worker deployment.
4. **Loopback Async Restriction**: `/jobs/*` endpoints intentionally block non-loopback / forwarded clients (`HTTP 403`) in the current prototype until proxy-trusted remote job policies are introduced.
5. **Large-Graph Frontend Tables**: Very large repositories (`7,500+` nodes) render full node/edge DOM lists on `/graph` without pagination/virtualization, and unflagged Celery task callers appear in the **Asynchronous Celery Dispatches** card and edge list rather than standalone focal-canvas columns.
