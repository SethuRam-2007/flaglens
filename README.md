# FlagLens: Static Feature-Flag Dependency & Interaction Risk Analyzer

FlagLens is a Python static-analysis tool, REST API, and CI quality gate that discovers feature flags from Python source code via AST inspection, maps flag-to-function-to-state dependencies with NetworkX, computes explainable heuristic interaction risk scores (`0–100`), and generates code-backed explanations.

- **Trusted Bundled Demo (`sample_app`)**: Supports end-to-end static analysis plus targeted `pytest` test generation and runtime verification.
- **Uploaded Python Projects (`.zip`)**: Processed strictly in **static-analysis-only mode** inside isolated per-project workspaces. Uploaded Python code is **never** imported, evaluated, or executed.

> **Research & Scope Framing**: FlagLens is a static flag-discovery, dependency-mapping, and explainable risk-screening system—not a formal runtime verifier. Numeric risk scores (`0–100`) are heuristic indicators backed by structural AST evidence, not proven probabilities of production bugs.

---

## Table of Contents

1. [Project Overview](#1-project-overview)
2. [Problem Statement](#2-problem-statement)
3. [Key Features](#3-key-features)
4. [System Architecture](#4-system-architecture)
5. [Supported Feature-Flag Patterns](#5-supported-feature-flag-patterns)
6. [Technology Stack](#6-technology-stack)
7. [Repository Structure](#7-repository-structure)
8. [Installation Requirements](#8-installation-requirements)
9. [Local Backend Setup](#9-local-backend-setup)
10. [Redis + Worker Architecture](#10-redis--worker-architecture)
11. [Docker Compose Setup](#11-docker-compose-setup)
12. [API Endpoints](#12-api-endpoints)
13. [Frontend Integration](#13-frontend-integration)
14. [Running Tests & CI Verification](#14-running-tests--ci-verification)
15. [Benchmark Results & Compatibility Evaluation](#15-benchmark-results--compatibility-evaluation)
16. [Security Boundaries](#16-security-boundaries)
17. [Known Limitations](#17-known-limitations)
18. [Future Improvements](#18-future-improvements)

---

## 1. Project Overview

Modern software teams gate rollouts behind feature flags, but testing every combination of active flags scales exponentially ($2^N$). FlagLens parses Python repositories statically using Python's `ast` module, identifies flag-controlled execution branches across module, function, and class scopes, builds a directed dependency graph across call chains and shared state, and flags risky flag pairs (e.g., conditional state omission combined with an unguarded `raise`) before deployment.

---

## 2. Problem Statement

Two feature flags often pass isolated unit tests yet fail when enabled together because:
- One flag conditionally skips initializing or deletes shared state (`dict` keys, module globals, `self.attribute`) that another flag later relies on.
- Conflicting mutations overwrite the same state along a shared call pipeline.
- Early `if` branches in an `if/elif` chain silently shadow downstream fallback/safety checks (`elif`).

Manual review across large codebases misses indirect cross-function interactions, while naive co-occurrence rules ("two flags appear in the same function") flood developers with false positives.

---

## 3. Key Features

- **Conservative Multi-Framework Flag Discovery** (`backend/app/discovery/scanner.py`): Recognizes explicit `is_enabled(...)`, Pyramid `request.feature(...)`, Django Waffle checks, and Read the Docs `Feature` enum checks while surfacing unresolved `<dynamic>` expressions as warnings.
- **Branch- & Class-Aware Dependency Mapping** (`backend/app/dependencies/analyzer.py`): Builds NetworkX graphs linking flags, functions, `ClassName.method` callables, files, and shared symbols/attributes.
- **Explainable Heuristic Risk Detection** (`backend/app/risk/detector.py`, `backend/app/explainability/explainer.py`): Tracks branch polarity, conditional omission, nested `event_id` ownership, non-raising defensive guards (`is not None`, `.get(...)`, `in`), `if/elif` precedence (`CONDITIONAL_PRECEDENCE`), and exception guards.
- **Targeted `pytest` Verification (Trusted Demo Only)** (`backend/app/testgen/generator.py`, `backend/app/verification/verifier.py`): Generates AST-validated tests for `sample_app` (`HIGH` candidates + baselines) and records pass/fail evidence. Blocked (`HTTP 403`) on uploaded ZIPs.
- **Hardened ZIP Uploads & TTL Workspaces** (`backend/app/projects/archive.py`, `backend/app/projects/manager.py`): Bounded streaming upload (`5 MiB`), ZIP-slip/symlink/binary rejection, workspace isolation, and fail-closed `24h` TTL cleanup.
- **Upload hardening & test coverage**: Implemented and verified across 23 backend regression suites.
- **Asynchronous Queue + Single Worker Pipeline** (`backend/app/projects/jobs.py`, `backend/app/projects/queue.py`, `backend/app/worker.py`): Durable job manifests backed by Redis lists, cross-process file locks, workspace leases with heartbeats, and timeout-bounded subprocess execution.
- **Static CI/CD Quality Gate** (`backend/flaglens_ci.py`, `.github/workflows/flaglens-ci.yml`): Produces JSON/Markdown reports and enforces opt-in `--fail-on` thresholds without executing target code.

---

## 4. System Architecture

```text
React Frontend (separate repo: SethuRam-2007/pixel-perfect-recreation-2453)
      |
      v  (HTTP JSON / ZIP upload)
FastAPI Backend (backend/app/api/main.py)
      |
      +---> Synchronous path: POST /analyze --> ProjectManager --> Static Analyzer
      |
      +---> Asynchronous path: POST /jobs/analyze (loopback-only, HTTP 202)
                  |
                  v
            Redis Job Queue (flaglens:queue:analyze / processing)
                  |
                  v
            Isolated Worker (backend/app/worker.py -> timeout-bounded subprocess)
                  |
                  v
            Static Analyzer (discovery/scanner.py -> dependencies/analyzer.py)
                  |
                  v
            Risk Analysis & Explainability (risk/detector.py -> explainability/explainer.py)
                  |
                  v
            JSON Results Storage (per-workspace data/ or workspaces/jobs/<job_id>_data/)
```

### Synchronous vs. Asynchronous Analysis

- **Synchronous (`POST /analyze`)**: Used by the frontend dashboard for immediate interactive analysis of either `sample_app` or an uploaded `project_id`. Runs static Discovery, Dependency Graph construction, Risk Detection, and Explanation generation inside `ProjectManager.analyze_project(...)` and persists JSON outputs (`flags.json`, `graph.json`, `risks.json`, `explanations.json`, `evaluation.json`).
- **Asynchronous (`POST /jobs/analyze`, `GET /jobs/{job_id}`, `GET /jobs/{job_id}/results`)**: Restricted to trusted local loopback clients without forwarded headers (`HTTP 403` otherwise). Persists durable job metadata (`queued` -> `running` -> `succeeded` / `failed` / `cancelled` / `expired`), pushes the `job_id` to Redis (`RPUSH`), and returns `HTTP 202` (or `HTTP 200` with `deduplicated: true` when matching an `Idempotency-Key` or existing active/completed job). The worker executes the static pipeline inside an isolated subprocess and writes results back to shared storage—never importing or running uploaded Python code.

---

## 5. Supported Feature-Flag Patterns

Verified directly against [`backend/app/discovery/scanner.py`](backend/app/discovery/scanner.py) and its regression test suites (`test_discovery.py`, `test_request_feature_recognition.py`, `test_waffle_recognition.py`, `test_readthedocs_recognition.py`):

| Mechanism / Framework | Recognized Python Forms | Scopes & Rules | Unsupported / Diagnostic Behavior |
| :--- | :--- | :--- | :--- |
| **Core `is_enabled(...)`** | `is_enabled(MY_FLAG)`, `is_enabled("MY_FLAG")`, `is_enabled(flag=MY_FLAG)`, `flags.is_enabled(MY_FLAG)`, `is_enabled(flags.MY_FLAG)` | Constants (`MY_FLAG = "MY_FLAG"`), `from flags import MY_FLAG [as alias]`, local aliases; comments/docstrings/plain strings ignored | `os.getenv(...)`, `is_feature_enabled(...)`, `feature_enabled(...)`, `flag_enabled(...)` flagged as unsupported warnings |
| **Pyramid `request.feature(...)`** | `request.feature("FLAG_NAME")`, `self.request.feature("FLAG_NAME")` | Requires a single non-empty, single-line string literal argument across function, class method, and module scopes | Arbitrary `<obj>.feature(...)` ignored to avoid false positives; dynamic expressions logged as `request.feature(<dynamic>)` |
| **Django Waffle** | `waffle.switch_is_active("FLAG")`, `waffle.sample_is_active("FLAG")`, `waffle.flag_is_active(request, "FLAG")` (plus keyword forms like `switch_name=`, `sample_name=`, `flag_name=`, `flag=`, `name=`) | Statically verified module imports (`import waffle [as w]`) and direct imports (`from waffle import switch_is_active [as alias]`); respects shadowing and hyphenated names | Dynamic names logged as `waffle.<fn>(<dynamic>)`; unrelated similarly named functions ignored; decorators like `@waffle_switch` not modeled |
| **Read the Docs `Feature.has_feature(...)`** | `project.has_feature(Feature.FLAG_NAME)`, `<obj>.project.has_feature(...)`, `*_project.has_feature(...)`, `self.has_feature(Feature.X)` inside `class *Project` | Argument enum/class must resolve statically to a `class Feature` definition or import containing `<MEMBER>`; supports module/class import aliases and `feature=` / `feature_id=` kwargs | Non-literal/dynamic arguments on verified project receivers flagged as `project.has_feature(<dynamic>)`; unannotated receivers like `self.instance.has_feature(...)` excluded conservatively |

---

## 6. Technology Stack

- **Backend & Static Engine**: Python `3.12+`, FastAPI (`>=0.115`), Uvicorn (`>=0.30`), Pydantic, NetworkX (`>=3.0`), `redis-py` (`>=5.0`), Pytest (`>=8.0`), Python `ast`.
- **Queue & Infrastructure**: Redis (`redis:7-alpine`), Docker & Docker Compose v2, GitHub Actions (`ubuntu-latest`).
- **Frontend (separate repository)**: React 19, TypeScript, Vite, TanStack Start / Router / Query, Tailwind CSS, shadcn/ui / Radix UI, Vitest.

---

## 7. Repository Structure

```text
flaglens/
├── .github/workflows/flaglens-ci.yml   # GitHub Actions CI, docker-smoke, docker-compose-e2e
├── Dockerfile                          # Non-root Python 3.12-slim backend/worker image (UID 10001)
├── compose.yaml                        # flaglens-backend + redis + flaglens-worker stack
├── backend/
│   ├── app/
│   │   ├── api/main.py                 # FastAPI endpoints & bounded upload reader
│   │   ├── discovery/scanner.py        # AST feature-flag & unsupported pattern scanner
│   │   ├── dependencies/analyzer.py    # NetworkX call, module, class, & shared-state mapper
│   │   ├── risk/detector.py            # Branch/class/guard/precedence heuristic risk engine
│   │   ├── explainability/explainer.py # Structured evidence & rationale generator
│   │   ├── projects/
│   │   │   ├── archive.py              # Safe ZIP validation & Python-only extraction
│   │   │   ├── manager.py              # Workspaces, TTL cleanup, sync/async orchestration
│   │   │   ├── jobs.py                 # Atomic file-backed durable job manifests & state machine
│   │   │   ├── leases.py               # Cross-process Redis/file workspace leases
│   │   │   ├── locks.py                # Cross-process file locking helper
│   │   │   └── queue.py                # Redis RPUSH / BLMOVE / LREM queue wrapper
│   │   ├── testgen/generator.py        # AST-validated pytest generation (sample_app only)
│   │   ├── verification/verifier.py    # Trusted sample_app pytest runner
│   │   └── worker.py                   # Isolated single-worker consumer & subprocess runner
│   ├── flaglens_ci.py                  # Standalone static-only CI/CD CLI
│   ├── run_server.py                   # Local Uvicorn dev launcher (127.0.0.1:8000)
│   ├── verify_compose_e2e.py           # Docker Compose loopback E2E verification script
│   ├── requirements.txt                # Backend Python dependencies
│   └── test_*.py                       # 23 backend regression, security, & evaluation test suites
├── benchmark/                          # Dev, held-out, v6 blind datasets, results, & reports
├── docs/                               # CI_CD_INTEGRATION.md & DOCKER_DEPLOYMENT.md
├── sample_app/                         # Trusted bundled e-commerce demo application
└── test_fixtures/                      # Independent local test fixtures
```

*(The React UI lives in its own repository: [`SethuRam-2007/pixel-perfect-recreation-2453`](https://github.com/SethuRam-2007/pixel-perfect-recreation-2453).)*

---

## 8. Installation Requirements

- **Local Backend**: Python `3.12+` and `pip`.
- **Docker Stack (API + Redis + Worker)**: Docker Engine `24.0+` and Docker Compose v2 (`docker compose`).
- **Separate Frontend UI**: Node.js `18+` / `20+` and `npm`.

---

## 9. Local Backend Setup

Run all commands from the `flaglens` repository root:

```bash
python -m pip install --upgrade pip
pip install -r backend/requirements.txt
python backend/run_server.py
```

The FastAPI server listens at `http://127.0.0.1:8000` (Swagger UI at `http://127.0.0.1:8000/docs`).

To run the static CI/CD gate locally from the repository root without starting the API server:

```bash
python backend/flaglens_ci.py --project sample_app --output-dir flaglens-reports --fail-on none --format both
```

*(Optional `--fail-on medium` or `--fail-on high` returns exit code `2` when matching risks are detected; `--fail-on none` exits `0`.)*

---

## 10. Redis + Worker Architecture

For asynchronous job execution (`POST /jobs/analyze`):
1. **Queue (`backend/app/projects/queue.py`)**: Uses `RPUSH` on `flaglens:queue:analyze` and atomic `BLMOVE` (`LEFT` -> `RIGHT`) into `flaglens:queue:processing`, acknowledging completed or safely failed jobs with `LREM`. If Redis is unreachable, `POST /jobs/analyze` returns `HTTP 503` without writing phantom job files.
2. **Durable Job Store (`backend/app/projects/jobs.py`)**: Stores job JSON manifests under `<workspaces_root>/jobs/job_*.json` with cross-process locking (`CrossProcessFileLock`), validated transitions (`queued`, `running`, `succeeded`, `failed`, `cancelled`, `expired`), and idempotency keys.
3. **Single Isolated Worker (`backend/app/worker.py`)**:
   - On startup, reclaims orphaned `running` jobs whose leases expired (`WORKER_INTERRUPTED`).
   - Acquires a workspace lease (`WorkspaceLeaseManager`, `60s` TTL renewed via heartbeat thread) so 24-hour TTL cleanup never deletes an active job's workspace (and TTL cleanup fails closed if Redis cannot be reached).
   - Executes analysis inside a bounded child subprocess (`python -m app.worker --run-job-task`, default `FLAGLENS_JOB_TIMEOUT_SECONDS=120`).
   - Isolates `sample_app` worker outputs into `<workspaces_root>/jobs/<job_id>_data/` so read-only worker containers do not require write access to `/app/data`.

---

## 11. Docker Compose Setup

[`compose.yaml`](compose.yaml) launches three hardened services:
- `flaglens-backend`: Exposed strictly on `127.0.0.1:8000:8000`, non-root `flaglens` (`UID 10001`), `read_only: true`, `cap_drop: [ALL]`, `no-new-privileges:true`, attached to `flaglens_edge` and `flaglens_internal`.
- `redis` (`flaglens-redis`): `redis:7-alpine` running directly as non-root `user: redis`, `cap_drop: [ALL]`, `no-new-privileges:true`, `128m` memory limit, no published host ports, isolated strictly on `flaglens_internal` (`internal: true`).
- `flaglens-worker`: Same hardened image running `python -m app.worker`, non-root `UID 10001`, `read_only: true`, `cap_drop: [ALL]`, `1024m` memory limit, isolated strictly on `flaglens_internal` with no `/app/data` mount.

### Common Commands (from `flaglens` root)

```bash
# Build images and wait for all services (redis, flaglens-backend, flaglens-worker) to report healthy
docker compose up --build -d --wait

# Inspect container health status
docker compose ps

# Verify API health
curl http://127.0.0.1:8000/health

# Follow logs (or filter to one service)
docker compose logs -f
docker compose logs --tail=100 flaglens-worker

# Stop services while preserving named volumes
docker compose down

# Stop services and delete persistent named volumes
docker compose down -v
```

### Persistent Volumes vs. Temp Storage

- `flaglens_data` -> `/app/data`: Synchronous `sample_app` API outputs.
- `flaglens_generated_tests` -> `/app/generated_tests`: Generated `sample_app` pytest modules.
- `flaglens_workspaces` -> `/var/lib/flaglens/workspaces`: Uploaded workspaces, durable job manifests, and async `sample_app` job outputs.
- `/tmp` (`tmpfs`, `rw,noexec,nosuid,nodev,size=128m`): Scratch space for API/worker containers.

> **Access Control Warning**: `/jobs/*` endpoints have no user authentication or authorization layer and are restricted to local loopback requests (`127.0.0.1`, `::1`, `localhost`) without `X-Forwarded-For` / `Forwarded` headers (`HTTP 403` otherwise). Do **not** expose `/jobs/*` publicly or place an unauthenticated reverse proxy in front of them without adding authentication and tenant ownership checks.

See [`docs/DOCKER_DEPLOYMENT.md`](docs/DOCKER_DEPLOYMENT.md) for Windows-specific troubleshooting.

---

## 12. API Endpoints

Defined in [`backend/app/api/main.py`](backend/app/api/main.py):

| Method & Path | Access / Mode | Purpose |
| :--- | :--- | :--- |
| `GET /health` | Public local API | Health probe (`{"status": "ok"}`). |
| `POST /projects/upload` | Uploaded ZIP (`.zip` -> `.py` only, max `5 MiB`) | Streams, validates, and extracts untrusted archive into isolated workspace; returns `400` on validation errors or `413` over limit. |
| `GET /projects` | API | Lists `sample_app` and valid active upload workspaces. |
| `GET /projects/{project_id}` | API | Returns sanitized metadata for `sample_app` or an upload. |
| `POST /analyze` | Sync (`?project_id=...`, `source_dir` restricted to `sample_app`) | Runs Discovery -> Graph -> Risk -> Explanations synchronously. |
| `POST /jobs/analyze` | **Loopback-only** (`HTTP 202` queued / `200` deduplicated / `403` external / `503` Redis down) | Enqueues async static analysis job with optional `Idempotency-Key` header. |
| `GET /jobs/{job_id}` | **Loopback-only** (`400` / `403` / `404` / `500`) | Returns durable job status, stage, attempts, and sanitized errors. |
| `GET /jobs/{job_id}/results` | **Loopback-only** (`200` / `403` / `404` / `409` not ready / `410` workspace expired) | Returns completed job analysis summary from shared storage. |
| `GET /flags` | API (`?project_id=...`) | Returns discovered feature flags and warnings. |
| `GET /graph` | API (`?project_id=...`) | Returns NetworkX nodes, edges, and shared variables. |
| `GET /risks` | API (`?project_id=...`) | Returns pairwise risk scores (`0–100`), levels, and evidence. |
| `POST /generate-tests` | **`sample_app` only** (`HTTP 403` for uploads) | Generates AST-validated pytest tests for high-risk candidates and baselines. |
| `POST /run-tests` | **`sample_app` only** (`HTTP 403` for uploads) | Executes generated pytest suite on `sample_app`. |
| `GET /results` | API (`?project_id=...`) | Returns verification results for `sample_app` (returns `"Not Executed"` status on uploads). |
| `GET /explanations` | API (`?project_id=...`) | Returns evidence-backed risk explanations. |

---

## 13. Frontend Integration

The React dashboard lives in a separate repository: **[`SethuRam-2007/pixel-perfect-recreation-2453`](https://github.com/SethuRam-2007/pixel-perfect-recreation-2453)**.

Verified setup commands from that repository's `package.json` and `.env.example`:

```bash
git clone https://github.com/SethuRam-2007/pixel-perfect-recreation-2453.git
cd pixel-perfect-recreation-2453

# Point Vite at the running FlagLens FastAPI backend
echo VITE_API_BASE_URL=http://127.0.0.1:8000 > .env

npm install
npm run dev
```

Frontend verification scripts in `pixel-perfect-recreation-2453`:

```bash
npx tsc --noEmit   # TypeScript typecheck
npm test           # Vitest suite (vitest run)
npm run build      # Production Vite build (vite build)
```

*(Note: The frontend API client (`src/lib/flaglens-api.ts` in `pixel-perfect-recreation-2453`) uses the synchronous endpoints `/health`, `/projects*`, `/analyze`, `/flags`, `/graph`, `/risks`, `/generate-tests`, `/run-tests`, `/results`, and `/explanations`; the loopback `/jobs/*` endpoints are used by backend integration checks.)*

---

## 14. Running Tests & CI Verification

All **23** backend test suites live under `backend/` and match [`.github/workflows/flaglens-ci.yml`](.github/workflows/flaglens-ci.yml):

```bash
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
python backend/test_external_evaluation.py
```

### Coverage Breakdown

- **Core Pipeline & Integration**: `test_discovery.py`, `test_dependencies.py`, `test_risks.py`, `test_generator_tests.py`, `test_verification.py`, `test_explainability.py`, `test_integration.py`.
- **Branch, OOP, Scope, & Pattern Accuracy**: `test_v3_branch_aware_risks.py`, `test_v4_class_aware.py`, `test_v6_risk_accuracy.py`, `test_v8_module_scope.py`, `test_request_feature_recognition.py`, `test_waffle_recognition.py`, `test_readthedocs_recognition.py`.
- **Security & Lifecycle Hardening**: `test_v2_upload_and_isolation.py` (ZIP bombs/traversal/isolation), `test_v8_security.py` (413 streaming cap, `source_dir` containment, generated-test AST injection/execution blocks), `test_workspace_lifecycle.py` (24h TTL expiry, symlink safety).
- **CI, Benchmarks, Containers, & Async Queue**: `test_v5_benchmark.py`, `test_v6_risk_accuracy.py`, `test_external_evaluation.py` (external blind-review validation, zero-denominator guards, & SHA-256 immutability checks), `test_v7_ci.py`, `test_v8_docker.py`, `test_jobs_milestone1.py`, `test_worker_milestone2.py` (simulated RESP queue + `AnalysisWorker` + lease safety).

### Local vs. Hosted GitHub Actions Testing

- **Local Windows checks**: All `23 / 23` backend suites pass locally with Python; `test_v8_docker.py` validates Compose/Dockerfile structure and Uvicorn runtime behavior, while live `docker` container execution is skipped locally when Docker CLI is absent, and `test_worker_milestone2.py` uses an in-process minimal RESP server (`MiniRespServer`) plus `AnalysisWorker`. `backend/verify_compose_e2e.py` has also been exercised locally against live Uvicorn + `MiniRespServer` + `AnalysisWorker` (with Redis `info`/`lrange` stats stubbed).
- **Hosted GitHub Actions (`ubuntu-latest`)**: [`.github/workflows/flaglens-ci.yml`](.github/workflows/flaglens-ci.yml) defines three jobs:
  1. `flaglens-ci`: Runs all `23` suites, runs `flaglens_ci.py`, and uploads `flaglens-ci-reports`.
  2. `docker-smoke`: Builds the image, verifies non-root UID, `cap_drop=ALL`, `/health`, `/docs`, and `POST /analyze`.
  3. `docker-compose-e2e`: Starts real `flaglens-backend`, `redis:7-alpine`, and `flaglens-worker` via `docker compose up -d --wait`, verifies worker non-root UID / read-only rootfs / `CapEff == 0000000000000000` / isolated network / `HTTP 403` on non-loopback `/jobs/*`, and executes `backend/verify_compose_e2e.py` (including real Redis `RPUSH`/`LREM` checks and `--redis-down` `HTTP 503` check). Always verify these hosted jobs directly in GitHub Actions after pushing.

---

## 15. Benchmark Results & Compatibility Evaluation

FlagLens separates **small synthetic/curated accuracy benchmarks** (`benchmark/held_out/`, `benchmark/v6_independent/`) from **external open-source compatibility testing**. Do not interpret synthetic scores as proven production-level accuracy.

### A. Synthetic / Curated Pairwise Evaluation (v5 & v6)

Thresholds: **FlagLens `MEDIUM+`** triggers at `risk_score >= 35`; **FlagLens `HIGH`** triggers at `risk_score >= 70`. Function-Overlap Baseline predicts positive whenever two flags share a reachable function or common orchestrator pipeline.

| Split / Version | Model | Pairs (`Pos / Neg`) | TP | FP | TN | FN | Precision | Recall | F1-Score | FPR | Sources |
| :--- | :--- | :---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | :--- |
| `v5 dev` | FlagLens `MEDIUM+` & `HIGH` | `28` (`4 / 24`) | 4 | 0 | 24 | 0 | 1.0000 | 1.0000 | 1.0000 | 0.0000 | [`summary_metrics.csv`](benchmark/results/summary_metrics.csv) |
| `v5 dev` | Overlap Baseline | `28` (`4 / 24`) | 4 | 24 | 0 | 0 | 0.1429 | 1.0000 | 0.2500 | 1.0000 | [`summary_metrics.csv`](benchmark/results/summary_metrics.csv) |
| `v5 held_out` *(unseen to v4)* | FlagLens `MEDIUM+ (>=35)` | `58` (`7 / 51`) | 6 | 5 | 46 | 1 | 0.5455 | 0.8571 | 0.6667 | 0.0980 | [`summary_metrics.csv`](benchmark/results/summary_metrics.csv) |
| `v5 held_out` *(unseen to v4)* | FlagLens `HIGH (>=70)` | `58` (`7 / 51`) | 5 | 3 | 48 | 2 | 0.6250 | 0.7143 | 0.6667 | 0.0588 | [`summary_metrics.csv`](benchmark/results/summary_metrics.csv) |
| `v5 held_out` | Overlap Baseline | `58` (`7 / 51`) | 7 | 51 | 0 | 0 | 0.1207 | 1.0000 | 0.2154 | 1.0000 | [`summary_metrics.csv`](benchmark/results/summary_metrics.csv) |
| `v6 diagnostic on v5 held_out` | FlagLens `MEDIUM+ (>=35)` | `58` (`7 / 51`) | 7 | 2 | 49 | 0 | 0.7778 | 1.0000 | 0.8750 | 0.0392 | [`v6_evaluation_summary.json`](benchmark/results/v6_evaluation_summary.json) |
| `v6 blind synthetic` | FlagLens `MEDIUM+ (>=35)` | `56` (`4 / 52`) | 4 | 0 | 52 | 0 | 1.0000 | 1.0000 | 1.0000 | 0.0000 | [`V6_EVALUATION_REPORT.md`](benchmark/V6_EVALUATION_REPORT.md) |
| `v6 blind synthetic` | Overlap Baseline | `56` (`4 / 52`) | 4 | 40 | 12 | 0 | 0.0909 | 1.0000 | 0.1667 | 0.7692 | [`V6_EVALUATION_REPORT.md`](benchmark/V6_EVALUATION_REPORT.md) |

*(Note the small positive sample counts: `4`, `7`, and `4` true interactions per split.)*

### B. External Open-Source Compatibility & AI-Assisted Exploratory Evaluation

FlagLens separates quantitative synthetic accuracy (`v5` / `v6`) from external real-world compatibility testing and exploratory source analysis ([`benchmark/FINAL_COMPATIBILITY_REPORT.md`](benchmark/FINAL_COMPATIBILITY_REPORT.md), [`benchmark/AI_ASSISTED_EXPLORATORY_EXTERNAL_EVALUATION.md`](benchmark/AI_ASSISTED_EXPLORATORY_EXTERNAL_EVALUATION.md), [`benchmark/EXTERNAL_EVALUATION_STATUS.md`](benchmark/EXTERNAL_EVALUATION_STATUS.md)):

| Repository (Pinned Commit) | Scanned `.py` Files / LOC | Recognized Call Sites (Core Non-Test / Full) | Unique Flags | Pairs (`H / M / L`) | Runtime / Peak RSS |
| :--- | :---: | :---: | ---: | :---: | :---: |
| `hypothesis/h` (`30ef997a`) | `929` / `110,931` | `12 / 15` (`80.0%`) / `12 / 16` (`75.0%`) | `10` | `45` (`0 / 0 / 45`) | `23.0 s` / `280.7 MB` |
| `mozilla/kitsune` (`b17e2457`) | `1,130` / `193,122` | `16 / 17` (`94.1%`) / `16 / 17` (`94.1%`) | `13` | `78` (`0 / 0 / 78`) | `56.9 s` / `606.8 MB` |
| `readthedocs/readthedocs.org` (`6bf28791`) | `996` / `147,912` | `28 / 31` (`90.3%`) / `31 / 40` (`77.5%`) | `18` | `153` (`0 / 0 / 153`) | `37.0 s` / `379.1 MB` |
| **Combined Totals** | **`3,055` / `451,965`** | **`56 / 63` (`88.9%`) / `59 / 73` (`80.8%`)** | **`41`** | **`276` (`0 / 0 / 276`)** | — |

- **Static Analyzer Baseline**: Flag-check recognition reached `80.8%` overall (`88.9%` core non-test), while **all `276` generated pairs scored `LOW` (`0` `MEDIUM`/`HIGH`)** because cross-request HTTP exports, Celery task queues, ORM tables, and remote builders lie outside FlagLens's intra-Python call graph.
- **AI-Assisted Exploratory External Evaluation (`11` Candidate Pairs)**: Two independent AI-assisted static audits ([`benchmark/independent_ai_source_review.csv`](benchmark/independent_ai_source_review.csv) vs. a deep multi-file & companion-repo trace inspecting `hypothesis/client` and `readthedocs/readthedocs-builder`) examined `11` pairs across the three pinned repositories (`5 / 11` matches, `6 / 11` disagreements documented in [`benchmark/AI_ASSISTED_EXPLORATORY_EXTERNAL_EVALUATION.md`](benchmark/AI_ASSISTED_EXPLORATORY_EXTERNAL_EVALUATION.md)). Key source-level findings include:
  - `ext_readthedocs_04` (`SKIP_SYNC_BRANCHES` + `SKIP_SYNC_TAGS`): `readthedocs-builder` short-circuits when both skip flags are enabled, whereas the legacy `SyncRepositoryMixin` path lacks that guard and passes empty branch and tag lists together into `delete_versions_from_db`.
  - `ext_kitsune_02` (`cleanup-expired-users` + `enable-account-deletion`): `cleanup_expired_users` schedules `delete_user_pipeline` directly for inactive users without consulting `enable-account-deletion`, while `anonymize_user` preserves `User.last_login`.
  - `ext_readthedocs_01` (`BUILD_NO_ACKS_LATE` + `USE_BUILD_ISOLATED`): `prepare_build` sets `acks_late=False` only on legacy tasks and `submit_to_build_isolated` drops it before dispatching to `readthedocs-builder` (which configures `task_acks_late = True`).
  - `ext_h_02`–`ext_h_04`: Cross-repo / in-repo React TSX traces showed mostly independent or additive UI/OIDC behaviors (aside from a minor Group Settings **Moderation** tab hiding asymmetry under `ext_h_03` `OFF/ON` and a single-flag mid-session `inert` UI hazard under `ext_h_01`).
- **Why External Precision/Recall/F1 Cannot Currently Be Established**: Both source audits are **AI-assisted exploratory analyses** without runtime execution or domain-maintainer ground truth. `benchmark/external_review_blind.csv` remains unpopulated (`0 / 11` human labels, with no human review planned for this stage), so `python backend/evaluate_external.py` intentionally withholds external accuracy metrics rather than computing precision, recall, or F1 from unvalidated AI labels.

---

## 16. Security Boundaries

- **Static-Only Uploaded Analysis**: Uploaded ZIP code is parsed solely with `ast.parse(...)` and is never imported, `eval`/`exec`-run, or passed to `pytest`.
- **Upload Size & Archive Guards**: Bounded `64 KiB` chunk streaming aborts and returns `HTTP 413` above `5 MiB` compressed upload size; `archive.py` enforces `10 MiB` decompressed total, `200` max entries, `10` max depth, `.py`-only extensions, and rejects `..` traversal, absolute/UNC paths, drive letters, Windows reserved names, nested archives, binaries, and symlinks.
- **Workspace & Path Containment**: `POST /analyze` rejects arbitrary client `source_dir` overrides on uploaded projects and verifies canonical containment for `sample_app`.
- **Generated Test Isolation**: `testgen` and `verifier` encode flag strings safely, validate AST syntax with `ast.parse()`, restrict writes to `generated_tests/`, and return `HTTP 403` if `/generate-tests` or `/run-tests` is invoked on an uploaded project.
- **Container & Loopback Hardening**: Containers run non-root (`UID 10001` or `user: redis`), drop all Linux capabilities (`cap_drop: [ALL]`), set `no-new-privileges:true`, mount read-only root filesystems on backend/worker, isolate Redis & worker on `flaglens_internal`, and block non-loopback/forwarded requests to `/jobs/*` with `HTTP 403`.

---

## 17. Known Limitations

1. **Static AST & Framework Blind Spots**: Only the four explicit flag mechanisms listed in Section 5, direct calls, module/dict state, and direct top-level `ClassName.attr` are modeled. Dynamic expressions (`f"..."`, constants like `DARK_MODE_FLAG`), decorators (`@waffle_switch`), templates, inheritance/MRO/`super()`, dynamic dispatch (`getattr`), cross-process HTTP/Celery/ORM flows, and compound `or` / loop mutations are not resolved.
2. **Heuristic Scoring & Conflated Edge Cases**:
   - Risk weights and `CONDITIONAL_PRECEDENCE` cues (`FALLBACK`, `AUDIT`, `REVIEW`, `CACHE`, etc.) are uncalibrated heuristics.
   - Pairwise analysis cannot resolve $k \ge 3$ conditional interactions (producing false positives in `release_orchestrator`).
   - Instance attributes are keyed by class (`ClassName.attr`) rather than per-object points-to identity, conflating two distinct instances of the same class.
3. **Limited Benchmark & External Ground-Truth Coverage**: Synthetic benchmarks (`28`/`58`/`56` pairs) have small positive counts, and external OSS interaction evaluation remains exploratory only—human ground truth is unavailable (`0 / 11` human labels in [`benchmark/external_review_blind.csv`](benchmark/external_review_blind.csv), with no human review planned for this stage), leaving external precision/recall/F1 unverified (`0/276 MEDIUM/HIGH` observed statically across the 3 OSS web apps).
4. **Deployment & Auth Boundaries**:
   - Single-worker deployment only (horizontal worker scaling is not yet implemented; JSON files serve as workspace/job storage rather than a transactional database).
   - No user authentication or tenant authorization on `/jobs/*` (mitigated strictly by loopback-only `HTTP 403` enforcement; general dev API routes still use `allow_origins=["*"]` for local frontend convenience).
   - Uploaded ZIPs remain static-only; runtime verification executes solely on trusted `sample_app`.
5. **Performance Cost on Large Repos**: The pipeline re-parses `.py` files `5–6` times per analysis and constructs full-repo graphs (`56.9 s` / `606.8 MB` RSS on `mozilla/kitsune`). See [`benchmark/AST_REUSE_DESIGN.md`](benchmark/AST_REUSE_DESIGN.md) for the unimplemented single-parse design.

---

## 18. Future Improvements

- Optionally gather independent human ground-truth annotation on [`benchmark/external_review_blind.csv`](benchmark/external_review_blind.csv) under [`benchmark/EXTERNAL_LABELING_PROTOCOL.md`](benchmark/EXTERNAL_LABELING_PROTOCOL.md) if future work measures quantitative external precision and recall on real OSS interactions.
- Implement single-pass AST + discovery caching ([`benchmark/AST_REUSE_DESIGN.md`](benchmark/AST_REUSE_DESIGN.md)) to cut redundant parsing and peak RSS on `100k+` LOC projects.
- Add token/session authentication and project ownership checks before relaxing `/jobs/*` loopback restrictions or scaling beyond a single worker.
- Extend analysis toward lifecycle hygiene (dead/stale/write-only flags) and framework-aware interprocedural dataflow (decorators, Celery tasks, $k \ge 3$ conjunctions).
