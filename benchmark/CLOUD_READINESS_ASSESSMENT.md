# FlagLens: Cloud Architecture Readiness Assessment

**Scope & Constraints**: Strictly read-only architectural assessment of the FlagLens backend, frontend integration, Docker configuration, CI workflow, security boundaries, and measured performance behavior. No source files, frontend code, risk-scoring logic, or benchmark files were modified; no infrastructure was provisioned; no cloud pricing figures are fabricated.

---

## 1. Current Architecture (Observed Source-to-Storage Trace)

FlagLens currently operates as a **single-container, single-process monolith** combining an HTTP API, synchronous static analysis engine, trusted `sample_app` test runner, and container-local file/tmpfs storage.

| Question | Current Behavior (Verified) | Source References |
| :--- | :--- | :--- |
| **1. How users upload Python projects** | The React frontend validates `.zip` extension, non-empty size, and `<= 5 MB` client-side, then `POST /projects/upload` (`multipart/form-data`) streams chunks via `_read_bounded_upload` (`64 KiB` chunks) into an in-memory `bytes` buffer (`BytesIO`) up to `MAX_UPLOAD_BYTES = 5 MiB`, returning `HTTP 413` on overage before invoking `extract_python_archive`. On upload `onSuccess`, the UI immediately triggers `POST /analyze?project_id=...`. | Frontend: [`project-upload-panel.tsx:55-107`](../../pixel-perfect-recreation-2453/src/components/flaglens/project-upload-panel.tsx), [`flaglens-api.ts:132-160`](../../pixel-perfect-recreation-2453/src/lib/flaglens-api.ts)<br>Backend: [`main.py:31-60, 124-159`](../backend/app/api/main.py), [`archive.py:10, 78-107`](../backend/app/projects/archive.py) |
| **2. Where uploaded files are stored** | `ProjectManager` stores each accepted upload in an isolated UUID folder under `workspaces_root / proj_<YYYYMMDD_HHMMSS>_<8hex>/` containing `source/` (`.py` files only), `data/`, and `metadata.json`. By default, `default_workspaces_root()` resolves to `<tempdir>/flaglens_workspaces` (`/tmp/flaglens_workspaces` in Docker). | [`manager.py:36-38, 65-109`](../backend/app/projects/manager.py), [`Dockerfile:24-25`](../Dockerfile) |
| **3. How analysis requests are processed** | `POST /analyze` calls synchronous `manager.analyze_project(...)`, sequentially running `discover_flags_with_diagnostics` $\rightarrow$ `collect_unsupported_constructs` $\rightarrow$ `build_graph` $\rightarrow$ `save_graph` $\rightarrow$ `detect_risks` $\rightarrow$ `save_risks` $\rightarrow$ `generate_explanations` $\rightarrow$ `save_explanations`. Only `sample_app` may call `POST /generate-tests` and `POST /run-tests`. | [`main.py:176-201, 230-289`](../backend/app/api/main.py), [`manager.py:184-327`](../backend/app/projects/manager.py) |
| **4. Whether requests block the API** | **Yes.** `analyze` (`POST /analyze`) and `GET /flags`, `GET /graph`, `GET /risks`, `GET /explanations` are synchronous `def` FastAPI routes; `POST /analyze` holds the HTTP connection open until all 4 AST/graph/risk/explanation stages finish. Frontend `fetch` has no client-side `AbortController` timeout and waits for completion. | [`main.py:177, 203-228, 319`](../backend/app/api/main.py), [`flaglens-api.ts:93-121`](../../pixel-perfect-recreation-2453/src/lib/flaglens-api.ts), [`use-flaglens.ts:204-224`](../../pixel-perfect-recreation-2453/src/hooks/use-flaglens.ts) |
| **5. How concurrent requests are handled** | `Dockerfile` and `run_server.py` launch a **single `uvicorn` worker process** (no `--workers` flag). `upload_project` runs on the asyncio event loop (`async def`), while synchronous `def` routes run in Starlette/AnyIO's default threadpool inside that single Python process—meaning concurrent CPU-bound AST/NetworkX analyses contend on the **CPython GIL** and share the same container RAM and disk. | [`Dockerfile:34`](../Dockerfile), [`run_server.py:15-21`](../backend/run_server.py), [`main.py:125, 177`](../backend/app/api/main.py) |
| **6. How analysis results are stored** | Flat JSON files on local/volume filesystem: `workspace_dir/data/{graph.json, risks.json, explanations.json, flags.json, evaluation.json}` + `metadata.json` for uploaded projects; `/app/data/*` (named Docker volume `flaglens_data`) + `/app/generated_tests/*` (`flaglens_generated_tests`) for `sample_app`. Subsequent `GET` endpoints read JSON files from disk. | [`manager.py:209, 232, 240, 260, 290, 338-418`](../backend/app/projects/manager.py), [`compose.yaml:17-19, 35-37`](../compose.yaml) |
| **7. How uploaded workspaces are cleaned up** | **No automated or API-triggered cleanup exists after acceptance.** `shutil.rmtree(workspace_dir)` executes *only* if archive extraction fails (`manager.py:79, 82`). Successful upload workspaces persist indefinitely until container restart wipes `/tmp`. | [`manager.py:78-83`](../backend/app/projects/manager.py), repo search for `rmtree`/`unlink` |
| **8. Current deployment capabilities** | Containerized backend (`python:3.12-slim`, non-root user `flaglens`, `/health` check, `cap_drop: ALL`, `no-new-privileges:true`, `127.0.0.1:8000` bind in `compose.yaml`) plus GitHub Actions CI + Ubuntu `docker-smoke` job. Frontend runs separately via Vite (`http://localhost:8080`, `VITE_API_BASE_URL` env var) and has no container or static CDN build in `Dockerfile`/`compose.yaml`. | [`Dockerfile`](../Dockerfile), [`compose.yaml`](../compose.yaml), [`.github/workflows/flaglens-ci.yml`](../.github/workflows/flaglens-ci.yml), [`flaglens-api.ts:15-22`](../../pixel-perfect-recreation-2453/src/lib/flaglens-api.ts) |

---

## 2. Cloud-Readiness Limitations (Verified vs. Potential Risks)

### A. Verified Architectural Limitations (Directly Observed in Code, Config & Measurements)

1. **Synchronous Blocking HTTP Analysis (`POST /analyze`)**:
   - Observed in `main.py:176-201` and `FINAL_PERFORMANCE_AUDIT.md`: while small projects (`sample_app`, `4` files) finish in `~167 ms`, larger Python codebases (`929–1,130` files) take **`37.7s–90.4s`** even after `scanner.py` and `detector.py` optimizations. In cloud environments behind reverse proxies, API gateways, or load balancers (often enforcing `30s–60s` HTTP request timeouts), synchronous `POST /analyze` triggers `504 Gateway Timeout` even while analysis continues burning server CPU.
2. **Statefulness & Local Filesystem Coupling Breaks Horizontal Scaling**:
   - Observed in `manager.py:36-38, 175-182` and `compose.yaml:17-21`: uploaded source code and result JSONs live on local container `/tmp` (`tmpfs`), and `GET /projects`, `/flags`, `/graph`, `/risks`, `/explanations` look up `workspaces_root / project_id` locally. Adding a second backend replica causes `404 Project not found` whenever upload, analysis, and read requests hit different instances.
3. **Zero Workspace TTL / Retention Cleanup Inside `128 MiB` `tmpfs` (`compose.yaml:20-21`)**:
   - Observed in `compose.yaml:21` (`/tmp:rw,noexec,nosuid,nodev,size=128m`) and `manager.py:65-109` (zero post-analysis cleanup or `DELETE` route): ~`13` maximal `10 MiB` extracted uploads (plus generated `graph.json`/`risks.json`, where `kitsune.json` alone reached `~10.4 MB` during capture) will **exhaust the `128 MiB` `/tmp` `tmpfs` limit**, causing `ENOSPC` upload/analysis failures for all users on that container.
4. **Single-Process GIL Contention & CPU/Memory Spikes**:
   - Observed in `Dockerfile:34` (single `uvicorn` process) and `FINAL_PERFORMANCE_AUDIT.md`: a single large static scan consumes **`285.9–612.5 MB` Peak RSS** (`hypothesis/h` – `mozilla/kitsune`), largely driven by holding all parsed `ast.Module` trees and NetworkX graphs in RAM (`AST_REUSE_DESIGN.md`), and performs `6x` redundant `ast.parse` passes. Running multiple analyses concurrently inside one container lacks per-job memory isolation and starves lightweight `/health` or `/flags` probes via GIL/CPU saturation.
5. **Unbounded `GET /projects` Directory Scan**:
   - `manager.py:111-128` calls `iterdir()` across `workspaces_root` and reads/parses every `metadata.json` file synchronously on every `GET /projects` call (`O(N_uploads)` disk I/O).
6. **Missing Authentication, Rate Limiting & Permissive CORS**:
   - Verified zero auth checks across `main.py` routes and `allow_origins=["*"]` with `allow_credentials=True` (`main.py:83-89`, non-compliant with browsers for credentialed cross-origin requests and overly permissive in public deployments). Anyone reaching the API can upload projects and trigger CPU-intensive `analyze` runs without quotas or ownership isolation.
7. **Minimal Application Observability**:
   - Verified zero `logging`/`getLogger` instrumentation, zero structured request/job correlation IDs, and no Prometheus/OpenTelemetry metrics endpoints in `backend/app/`. `/health` (`main.py:120-122`) checks only HTTP liveness, not disk/`tmpfs` headroom or worker readiness.
8. **ASGI Multipart Buffering Caveat & Unbounded `compose.yaml` Container Limits**:
   - `_read_bounded_upload` (`main.py:34-60`) caps bytes inside the Python endpoint after FastAPI/Starlette multipart parsing begins (`python-multipart`), rather than at a reverse proxy (`client_max_body_size`). Neither `compose.yaml` nor `Dockerfile` enforces container CPU/memory limits or read-only root filesystem (`read_only: true`).

### B. Potential Risks Under Public Multi-Tenant Cloud Traffic

- **OOM Kills Under Concurrent Large Analyses**: Even with `5 MiB` compressed / `10 MiB` extracted upload caps, complex call graphs or pathological Python ASTs (high node count per KB, dense `combinations(flags, 2)` graphs) in 3–5 concurrent threads could exceed small cloud VM memory limits (e.g., `512 MB–1 GB` containers) and trigger kernel OOM-kills that terminate unrelated active requests.
- **Cross-Tenant Data Visibility**: Without user/session ownership tokens, `GET /projects` returns metadata for *all* uploaded workspaces on the instance (`manager.py:111-128`), exposing uploaded project names, file paths, flag names, and risk evidence across users.
- **Unverified Hosted Container Runtime**: As recorded in `FINAL_PERFORMANCE_AUDIT.md`, `docker` and `gh` CLIs are absent locally, so Linux container behavior under load remains verified only by workflow definition until executed on GitHub-hosted runners.

---

## 3. Architecture Options Comparison

*(Note: No cloud vendor pricing figures are fabricated; operational resource footprints are described qualitatively.)*

| Dimension | Option A: Minimal Hardened Monolith Container | Option B: API + Job Queue + Isolated Stateless Worker *(Recommended)* | Option C: Full Managed Cloud Services Stack |
| :--- | :--- | :--- | :--- |
| **Summary** | Keep current single FastAPI container (`compose.yaml`); add proxy upload/timeout limits, workspace TTL sweeper, structured logs, basic API key/rate limit, and container resource limits. | Split HTTP control plane (**FastAPI API**) from CPU-heavy static analysis (**Worker container(s)**) via lightweight **Redis + job queue** and a **shared workspace/artifact store** (shared volume or S3-compatible MinIO/object store); `POST /analyze` returns `202 Accepted` (`job_id`) + `GET /jobs/{job_id}` polling. | Managed container platform (ECS/Cloud Run/AKS), managed Postgres/DynamoDB metadata store, managed S3 object storage, managed queue (SQS/PubSub), Auth0/Cognito OAuth, WAF, and CloudWatch/Grafana APM. |
| **Benefits** | Lowest implementation effort (`1–2` days); zero new moving parts; preserves synchronous UX verbatim. | Eliminates HTTP timeouts; isolates CPU/RAM spikes from API `/health` & UI reads; clean producer-consumer cloud pattern; enables horizontal worker scaling and per-job memory/time limits (`timeout` / `max-memory`). | Fully managed HA, auto-scaling, IAM, TLS, durable persistence, and centralized telemetry out of the box. |
| **Implementation Complexity** | **Low** | **Low–Moderate** (small job-state model + worker loop + frontend polling hook update). | **High** (IaC/Terraform, IAM, managed DB schemas, OAuth integration, multi-service CI/CD). |
| **Cloud Computing Relevance** | **Low**: essentially containerized local server; still synchronous and non-scalable horizontally due to local disk + GIL. | **High**: directly demonstrates core cloud engineering primitives—decoupled async compute, ephemeral stateless workers, shared artifact storage, backpressure/quotas, TTL lifecycle management, and observability. | **Very High** conceptually, but heavy managed-service scaffolding outweighs core analyzer focus for a B.Tech capstone. |
| **Security Implications** | Still mixes HTTP ingress and heavy untrusted AST parsing in one process; local `/tmp` exhaustion remains possible without strict disk quotas; single-tenant unless auth added. | **Strong isolation**: API process never parses complex multi-file ASTs; workers can run with strict `cap_drop: ALL`, `read_only`, no egress (`network_mode: none` or internal network), per-job temp dir cleaned immediately, and job timeouts. | Strongest managed perimeter/IAM, but expands IAM/secret misconfiguration surface area. |
| **Operational Cost Footprint** | Single small VM/container; lowest footprint, zero extra services. | Modest self-hosted Docker Compose footprint (API + Redis + `1..N` Workers + optional MinIO, easily runs on 1 developer laptop or 1 free/student-tier VM). | Higher ongoing service count & potential multi-service billing (managed DB, NAT/LB, queue, APM logs). |
| **Required Infrastructure** | Reverse proxy (Nginx/Caddy) + 1 Docker container. | Reverse proxy + FastAPI API container + Redis container + Worker container(s) + shared volume or local S3-compatible store. | Managed Kubernetes / serverless containers + managed object store + managed queue + managed DB + IAM. |
| **Impact on Existing Functionality** | Zero API contract changes (`POST /analyze` stays synchronous); frontend untouched. | Minimal analyzer impact (`analyze_project` logic runs unchanged inside worker); `POST /analyze` either adds async mode (`?async=true` or `POST /jobs` keeping `GET /flags|graph|risks|explanations` intact) and React hook adds lightweight status polling. | Requires rewriting project/metadata lookup to SQL + S3 SDK and adding user sign-in flows to frontend. |

---

## 4. Recommended Architecture (Smallest Credible Cloud Design)

**Recommendation: Option B — Decoupled API + Redis Queue + Isolated Ephemeral Worker(s) in Docker Compose** (with an internal shared workspace store or S3-compatible bucket, reverse-proxy edge limits, and TTL lifecycle cleanup).

Why Option B is the minimum credible cloud architecture:
1. **Preserves the Existing FlagLens Analyzer**: `discover_flags_with_diagnostics`, `collect_unsupported_constructs`, `build_graph`, `detect_risks`, and `generate_explanations` execute **unchanged** inside the worker process (`test_v1–v8` logic and risk scoring remain 100% intact).
2. **Demonstrates Authentic Cloud Engineering Concepts**:
   - **Async Request–Reply Pattern**: `POST /analyze` enqueues a job and immediately returns `{job_id, status: "queued"}` (`HTTP 202`), preventing `30s–90s` proxy timeouts while keeping the API responsive.
   - **Compute–Ingress Decoupling & Horizontal Scaling**: Lightweight FastAPI API replicas handle `/health`, `/projects`, and `/results` without GIL/CPU starvation; multiple stateless worker containers pull from Redis and can scale from `1` to `N` workers independently.
   - **Workload Isolation**: Analysis workers execute strictly static AST scans inside memory-bounded containers (`mem_limit`, `--cap-drop=ALL`, no outbound network access, hard per-job wall-clock timeout) completely isolated from the public HTTP API and trusted `sample_app` test runner.
   - **Storage Lifecycle & Ephemeral State**: Replaces bounded `128 MiB` `/tmp` `tmpfs` accumulation with a dedicated shared workspace volume (or local MinIO S3 bucket for multi-host scaling) plus automated **TTL expiration** (`24h`) and explicit `DELETE /projects/{project_id}` cleanup.
3. **Fits Student-Project Resources**: Runs reproducibly in `compose.yaml` (`api`, `worker`, `redis`, optional `caddy`/`nginx` reverse proxy) with zero paid cloud dependencies and zero vendor lock-in.

---

## 5. Minimum Implementation Milestones

1. **Milestone 1 — Workspace Lifecycle, Storage Separation & Hard Container Limits**:
   - Move `FLAGLENS_WORKSPACES_ROOT` env configuration out of `128 MiB` `/tmp` `tmpfs` onto a dedicated writable volume (`/var/lib/flaglens/workspaces`), preserving `/tmp` (`noexec`, `128m`) strictly for transient scratch files.
   - Add `DELETE /projects/{project_id}` + startup/periodic TTL cleanup for expired upload workspaces (e.g., `24h` retention + `MAX_TOTAL_WORKSPACES` cap).
   - Set explicit container memory/CPU bounds and structured JSON logging (`request_id`, `project_id`, `job_id`, `duration_ms`, `stage`).
2. **Milestone 2 — Asynchronous Job Queue & Ephemeral Worker**:
   - Add a `POST /jobs/analyze` (or async `POST /analyze` + `GET /jobs/{job_id}`) flow backed by Redis job state (`queued`, `running`, `completed`, `failed`, `timed_out`) and a standalone Python worker entrypoint calling `ProjectManager.analyze_project(...)`.
   - Enforce a hard per-job execution timeout inside the worker and allow `2+` worker containers cleanly in `compose.yaml`.
   - Update React `useAnalyzeMutation` / `ProjectUploadPanel` (`src/hooks/use-flaglens.ts`) to poll `GET /jobs/{job_id}` cleanly while preserving existing visual states.
3. **Milestone 3 — Multi-Stage Efficiency & Shared Storage Readiness**:
   - Implement Option A from [`AST_REUSE_DESIGN.md`](./AST_REUSE_DESIGN.md) inside the worker (`6x -> 1x` `ast.parse` per job) so each worker uses less CPU and drops peak transient AST allocations.
   - Optional multi-host upgrade path: abstract `ProjectManager` workspace I/O behind a minimal storage interface (`LocalVolumeStore` for single-host Compose, `S3WorkspaceStore` for MinIO/cloud object storage) so API and workers share zero local filesystem assumptions.
4. **Milestone 4 — Ingress Proxy, Rate Limiting & Access Scoping**:
   - Place Caddy/Nginx in front of the API container enforcing `client_max_body_size 6m`, strict CORS allowlist (`ALLOWED_ORIGINS` env var instead of `*` + `allow_credentials=True`), TLS termination, and per-IP rate limiting on `/projects/upload` and `/analyze`.
   - Issue per-upload capability tokens (or lightweight API-key/session header) so `GET /projects` lists only caller-authorized workspaces in multi-user environments.

---

## 6. Security Improvements Required Before Public Cloud Deployment

| Area | Current Gap | Required Cloud Control |
| :--- | :--- | :--- |
| **CORS Policy** | `allow_origins=["*"]` with `allow_credentials=True` (`main.py:83-89`) | Configure explicit `FLAGLENS_CORS_ORIGINS` list from environment; disable `allow_credentials` unless cookie/token auth requires specific origins. |
| **Edge Body-Size Limit** | `_read_bounded_upload` (`5 MiB`) runs inside Python after ASGI multipart parsing begins | Enforce `5–6 MiB` request body cap at reverse proxy (`Nginx`/`Caddy`) and Uvicorn `--limit-max-requests` / proxy timeouts before bytes enter FastAPI. |
| **Tenant / Upload Isolation** | Any caller can read `GET /projects`, `/flags`, `/risks` for all `proj_*` IDs | Scope uploaded `project_id` access via per-session ownership token or API authentication; never expose `GET /projects` globally across anonymous tenants. |
| **Worker Blast Radius** | API & untrusted AST parser share one container & process (`main.py`, `manager.py`) | Run analysis workers in separate containers with `cap_drop: ALL`, `read_only: true`, non-root UID, `no-new-privileges: true`, **no outbound network**, and cgroup memory/CPU limits. |
| **Abuse & Disk Exhaustion** | No upload/analysis rate limit; zero post-upload cleanup | Add IP-based rate limiting on `upload`/`analyze` + automatic workspace TTL (`24h`) and total workspace disk quota enforcement. |
| **Trusted Demo Boundary** | `sample_app` writes to shared `flaglens_data` and spawns `pytest` (`main.py:258-289`) | Keep `/generate-tests` and `/run-tests` disabled (or read-only precomputed results) in public multi-tenant mode; never share `sample_app` data volume with upload storage. |

---

## 7. Deployment Requirements

- **Containers (Compose / Single-Node VM)**:
  - `proxy`: Nginx or Caddy (TLS, `client_max_body_size 6m`, rate limiting, serves built React static assets + proxies `/api/*`).
  - `api`: Non-root `flaglens` FastAPI container (`2+` Uvicorn workers for non-blocking I/O, no heavy analysis execution).
  - `redis`: Lightweight Redis container (`appendonly yes` or ephemeral job queue) for job state & worker dispatch.
  - `worker`: Replicated FlagLens static-analyzer container(s) (`--replicas 2` or scaled independently) with memory caps (e.g., `1 GB` per worker for ~100k–200k LOC scale, `512 MB` for small uploads) and hard job timeout (`60s–120s`).
  - Shared `workspaces` volume (single host) or S3-compatible bucket (multi-node).
- **Environment Configuration**: `FLAGLENS_WORKSPACES_ROOT`, `FLAGLENS_REDIS_URL`, `FLAGLENS_CORS_ORIGINS`, `FLAGLENS_WORKSPACE_TTL_HOURS`, `FLAGLENS_JOB_TIMEOUT_SECONDS`, `VITE_API_BASE_URL`.
- **Health & Monitoring**: Distinguish `/health/live` (process alive) from `/health/ready` (Redis reachable + writable workspace volume has free space below threshold); emit structured JSON logs to `stdout`/`stderr`.

---

## 8. Verification & Evaluation Plan (When Implemented)

1. **Functional & Regression Parity**: Re-run all `19` backend suites (`test_v1–v8`, recognition suites) + add async job lifecycle tests (`queued -> running -> completed/failed/timed_out`, workspace TTL expiration, `DELETE /projects/{id}`).
2. **Load & Non-Blocking Concurrency Test**: Submit simultaneous `POST /analyze` requests (`2–4` concurrent medium Python ZIPs) while polling `GET /health` and `GET /projects`, verifying `/health` p95 latency stays `< 100 ms` and concurrent jobs scale across `2` workers without GIL stalls or HTTP timeouts.
3. **Failure & Isolation Fault Injection**:
   - Force a worker crash / timeout during analysis and confirm the job transitions cleanly to `failed`/`timed_out` without crashing the API container.
   - Verify container `worker` cannot write outside its designated workspace or make outbound TCP connections.
4. **Disk & Memory Bound Verification**: Repeatedly upload maximum-size (`5 MiB`) ZIPs, verify TTL eviction + `DELETE` reclaims disk cleanly, and verify memory limits prevent OOM cascade into the API service.
5. **Security Verification**: Confirm CORS allowlist, `HTTP 413` at both proxy and backend, `HTTP 429` rate limit enforcement, cross-tenant `403/404` isolation, and zero execution of uploaded Python code.

---

## 9. Estimated Implementation Complexity

| Milestone | Scope | Effort Estimate | Risk to Existing Analyzer |
| :--- | :--- | :---: | :---: |
| Workspace volume + TTL cleanup + structured logs + CORS/limit env vars | Small (`manager.py`, `main.py`, `compose.yaml`) | **Low** (`1–2` days) | **None** |
| Redis job queue + worker container + frontend polling hook | Moderate (`worker.py`, `POST /analyze` or `/jobs`, `use-flaglens.ts`) | **Moderate** (`3–5` days) | **Low** (analyzer runs unchanged) |
| Edge reverse proxy (`Nginx`/`Caddy`) + rate limit + capability tokens | Small–Moderate (`nginx.conf`, auth dependency) | **Low–Moderate** (`2–3` days) | **None** |
| Multi-host S3 workspace adapter *(optional)* | Moderate (storage abstraction around `manager.py`) | **Moderate** (`3–4` days) | **Low** |

**Total for Credible Cloud Architecture (Milestones 1, 2, 4)**: **~1–1.5 weeks** of focused engineering while keeping FlagLens's static analyzer, risk scoring, and historical benchmarks untouched.

---

## 10. Remaining Risks Even After Option B Adoption

- **Large Arbitrary Repositories Exceeding `5 MiB`/`10 MiB` Upload Caps**: Real open-source monoliths (`h`, `kitsune`, `readthedocs.org` at `110k–193k` LOC) take `38s–90s` and `285–613 MB` RSS; supporting larger uploads in public cloud would require implementing `AST_REUSE_DESIGN.md` (`6x -> 1x` parse) and subgraph-scoped `_analyze_functions` to bound RAM/CPU per worker.
- **No Inter-Service Tracing / APM Yet**: Without OpenTelemetry collectors wired to a backend, multi-container debugging relies on correlated `job_id` JSON logs across `api` and `worker` stdout.
- **Trusted Demo (`sample_app`) Shared State**: If `/generate-tests` and `/run-tests` remain enabled on multi-replica API instances, concurrent writes to `data/test_results.json` and `generated_tests/` must stay isolated per replica or be pre-baked as read-only demo artifacts in public deployments.
- **Linux CI & Docker Smoke Pending GitHub Execution**: Live `docker build` and `docker run` smoke checks remain unverified locally due to missing `docker` CLI on this Windows machine and must pass on GitHub-hosted `ubuntu-latest` CI after pushing.
