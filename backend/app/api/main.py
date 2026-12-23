import json
import os
from pathlib import Path
from typing import Any

from fastapi import Depends, FastAPI, File, Form, Header, HTTPException, Query, Request, UploadFile
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from pydantic import BaseModel

from app.explainability.explainer import generate_explanations, save_explanations
from app.projects.archive import MAX_UPLOAD_BYTES, ArchiveValidationError
from app.projects.auth import (
    AuthNotConfiguredError,
    AuthService,
    AuthenticatedSession,
    InvalidCredentialsError,
    InvalidPasswordError,
    InvalidTokenError,
    InvalidUsernameError,
    RegistrationDisabledError,
    UsernameExistsError,
)
from app.projects.jobs import (
    CorruptedJobMetadataError,
    InvalidJobIdError,
    JobAccessDeniedError,
    JobNotFoundError,
)
from app.projects.manager import (
    JobExpiredError,
    JobNotReadyError,
    ProjectAccessDeniedError,
    ProjectConflictError,
    ProjectExecutionForbiddenError,
    ProjectManager,
    ProjectNotFoundError,
    SAMPLE_PROJECT_ID,
)
from app.projects.queue import QueueUnavailableError
from app.risk.detector import detect_risks, save_risks
from app.testgen.generator import generate_tests, save_metadata
from app.verification.verifier import run_verification, save_results


class AnalyzeRequest(BaseModel):
    """Optional request payload to analyze an authorized project workspace."""

    source_dir: str | None = None
    project_id: str | None = None


class AnalyzeJobRequest(BaseModel):
    """Optional request payload to create a persistent queued analysis job."""

    source_dir: str | None = None
    project_id: str | None = None
    idempotency_key: str | None = None


class AuthCredentialsRequest(BaseModel):
    """Username and password credentials payload for registration or login."""

    username: str
    password: str


_LOCAL_JOB_CLIENT_HOSTS = frozenset({"127.0.0.1", "::1", "localhost", "testclient"})
_DEFAULT_DEV_CORS_ORIGINS = (
    "http://localhost:8080",
    "http://127.0.0.1:8080",
    "http://localhost:5173",
    "http://127.0.0.1:5173",
)


def _is_strict_deployment_mode(strict_config: bool | None) -> bool:
    if strict_config is not None:
        return bool(strict_config)
    env_name = os.environ.get("FLAGLENS_ENV", "development").strip().lower()
    strict_env = os.environ.get("FLAGLENS_STRICT_CONFIG", "").strip().lower()
    return env_name == "production" or strict_env in {"1", "true", "yes"}


def _resolve_cors_origins(
    cors_origins: list[str] | None,
    *,
    strict_mode: bool,
) -> list[str]:
    if cors_origins is not None:
        origins = [item.strip() for item in cors_origins if item and item.strip()]
    else:
        raw_env = os.environ.get("FLAGLENS_CORS_ORIGINS", "").strip()
        if raw_env:
            origins = [item.strip() for item in raw_env.split(",") if item.strip()]
        elif strict_mode:
            raise RuntimeError(
                "FLAGLENS_CORS_ORIGINS must be explicitly configured when strict/production mode is enabled."
            )
        else:
            origins = list(_DEFAULT_DEV_CORS_ORIGINS)

    if not origins:
        raise RuntimeError("At least one explicit trusted CORS origin must be configured.")
    if any(origin == "*" for origin in origins):
        raise RuntimeError("Wildcard CORS '*' cannot be combined with allow_credentials=True.")
    if strict_mode:
        for origin in origins:
            if not origin.startswith(("https://", "http://localhost", "http://127.0.0.1")):
                raise RuntimeError(
                    f"Deployment CORS origin must use HTTPS (unless localhost loopback): {origin!r}"
                )
    return origins


def _ensure_local_job_request(request: Request) -> None:
    """Restrict /jobs/* routes to local loopback clients until remote auth proxy controls are enabled."""
    forwarded = request.headers.get("x-forwarded-for") or request.headers.get("forwarded")
    if forwarded:
        raise HTTPException(
            status_code=403,
            detail="Job management endpoints are restricted to local requests without forwarded headers.",
        )
    client_host = request.client.host if request.client else None
    if client_host not in _LOCAL_JOB_CLIENT_HOSTS:
        raise HTTPException(
            status_code=403,
            detail="Job management endpoints are restricted to local requests until network policy allows remote access.",
        )


def _extract_bearer_token(authorization: str | None) -> str:
    if not authorization:
        raise HTTPException(
            status_code=401,
            detail="Authentication required.",
            headers={"WWW-Authenticate": "Bearer"},
        )
    parts = authorization.strip().split(None, 1)
    if len(parts) != 2 or parts[0].lower() != "bearer" or not parts[1].strip():
        raise HTTPException(
            status_code=401,
            detail="Invalid Authorization header format; expected Bearer token.",
            headers={"WWW-Authenticate": "Bearer"},
        )
    return parts[1].strip()


_UPLOAD_CHUNK_SIZE = 64 * 1024


async def _read_bounded_upload(
    upload_file: UploadFile,
    max_bytes: int = MAX_UPLOAD_BYTES,
    chunk_size: int = _UPLOAD_CHUNK_SIZE,
) -> bytes:
    """Read an uploaded file in bounded chunks using actual received bytes."""
    chunks: list[bytes] = []
    total_read = 0
    while True:
        remaining = max_bytes - total_read
        to_read = min(chunk_size, remaining + 1)
        chunk = await upload_file.read(to_read)
        if not chunk:
            break
        total_read += len(chunk)
        if total_read > max_bytes:
            limit_mb = max_bytes // (1024 * 1024)
            msg = f"Archive exceeds maximum upload size of {limit_mb} MB."
            raise HTTPException(
                status_code=413,
                detail={
                    "message": msg,
                    "validation_errors": [msg],
                },
            )
        chunks.append(chunk)
    return b"".join(chunks)


def create_app(
    project_root: str | Path | None = None,
    workspaces_root: str | Path | None = None,
    workspace_ttl_seconds: float | None = None,
    job_queue: Any = None,
    *,
    auth_secret: str | None = None,
    session_ttl_seconds: int | None = None,
    allow_registration: bool | None = None,
    cors_origins: list[str] | None = None,
    strict_config: bool | None = None,
) -> FastAPI:
    """Create and configure the FlagLens FastAPI application."""
    root = (
        Path(project_root).resolve()
        if project_root is not None
        else Path(__file__).resolve().parents[3]
    )
    data_dir = root / "data"
    default_source_dir = root / "sample_app"
    generated_tests_dir = root / "generated_tests"

    strict_mode = _is_strict_deployment_mode(strict_config)
    resolved_cors_origins = _resolve_cors_origins(cors_origins, strict_mode=strict_mode)

    manager = ProjectManager(
        project_root=root,
        workspaces_root=workspaces_root,
        workspace_ttl_seconds=workspace_ttl_seconds,
        job_queue=job_queue,
    )
    auth_service = AuthService(
        manager.workspaces_root / "auth",
        auth_secret=auth_secret,
        session_ttl_seconds=session_ttl_seconds,
        allow_registration=allow_registration,
    )
    if strict_mode and not auth_service.is_configured:
        raise RuntimeError(
            "FLAGLENS_AUTH_SECRET (>= 32 characters) must be configured in strict/production mode."
        )

    app = FastAPI(
        title="FlagLens API",
        description="Feature flag discovery, dependency mapping, risk detection, targeted test generation, verification, explainability, and authenticated project upload analysis.",
        version="2.0.0",
    )
    app.add_middleware(
        CORSMiddleware,
        allow_origins=resolved_cors_origins,
        allow_credentials=True,
        allow_methods=["GET", "POST", "DELETE", "OPTIONS"],
        allow_headers=["Authorization", "Content-Type", "Idempotency-Key"],
    )

    def _require_current_user(
        authorization: str | None = Header(default=None, alias="Authorization"),
    ) -> AuthenticatedSession:
        if not auth_service.is_configured:
            raise HTTPException(
                status_code=503,
                detail="Authentication is not configured on this FlagLens server.",
            )
        token = _extract_bearer_token(authorization)
        try:
            return auth_service.authenticate_token(token)
        except AuthNotConfiguredError as exc:
            raise HTTPException(status_code=503, detail=str(exc)) from exc
        except InvalidTokenError as exc:
            raise HTTPException(
                status_code=401,
                detail=str(exc),
                headers={"WWW-Authenticate": "Bearer"},
            ) from exc

    def _resolve_approved_sample_dir(override: str | None = None) -> Path:
        approved = default_source_dir.resolve()
        if not override or not override.strip():
            return approved
        raw = override.strip()
        if raw.startswith(("/", "\\")) or "\x00" in raw:
            if raw.startswith("\\\\") or raw.startswith("//"):
                raise HTTPException(
                    status_code=400,
                    detail="UNC paths and arbitrary source_dir values are not allowed.",
                )
        candidate = Path(raw)
        resolved = (candidate if candidate.is_absolute() else (root / candidate)).resolve()
        if resolved != approved:
            raise HTTPException(
                status_code=400,
                detail=(
                    "Arbitrary source_dir overrides are not permitted; analyze 'sample_app' "
                    "or upload a project archive via POST /projects/upload."
                ),
            )
        return approved

    def _read_json_or_404(file_path: Path, hint: str) -> dict[str, Any]:
        if not file_path.is_file():
            raise HTTPException(status_code=404, detail=f"{file_path.name} not found. {hint}")
        return json.loads(file_path.read_text(encoding="utf-8"))

    @app.get("/health")
    def health() -> dict[str, str]:
        return {"status": "ok"}

    @app.get("/auth/config")
    def auth_config() -> dict[str, Any]:
        return {
            "auth_required": True,
            "auth_ready": auth_service.is_configured,
            "registration_enabled": auth_service.allow_registration,
            "session_ttl_seconds": auth_service.session_ttl_seconds,
        }

    @app.post("/auth/register", status_code=201)
    def auth_register(payload: AuthCredentialsRequest) -> dict[str, Any]:
        try:
            return auth_service.register_user(payload.username, payload.password)
        except AuthNotConfiguredError as exc:
            raise HTTPException(status_code=503, detail=str(exc)) from exc
        except RegistrationDisabledError as exc:
            raise HTTPException(status_code=403, detail=str(exc)) from exc
        except UsernameExistsError as exc:
            raise HTTPException(status_code=409, detail=str(exc)) from exc
        except (InvalidUsernameError, InvalidPasswordError) as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.post("/auth/login")
    def auth_login(payload: AuthCredentialsRequest) -> dict[str, Any]:
        try:
            return auth_service.login(payload.username, payload.password)
        except AuthNotConfiguredError as exc:
            raise HTTPException(status_code=503, detail=str(exc)) from exc
        except InvalidCredentialsError as exc:
            raise HTTPException(
                status_code=401,
                detail=str(exc),
                headers={"WWW-Authenticate": "Bearer"},
            ) from exc

    @app.post("/auth/logout")
    def auth_logout(
        authorization: str | None = Header(default=None, alias="Authorization"),
    ) -> dict[str, str]:
        if not auth_service.is_configured:
            raise HTTPException(
                status_code=503,
                detail="Authentication is not configured on this FlagLens server.",
            )
        token = _extract_bearer_token(authorization)
        try:
            session = auth_service.logout(token)
        except AuthNotConfiguredError as exc:
            raise HTTPException(status_code=503, detail=str(exc)) from exc
        except InvalidTokenError as exc:
            raise HTTPException(
                status_code=401,
                detail=str(exc),
                headers={"WWW-Authenticate": "Bearer"},
            ) from exc
        return {"status": "logged_out", "user_id": session.user_id}

    @app.get("/auth/me")
    def auth_me(
        user: AuthenticatedSession = Depends(_require_current_user),
    ) -> dict[str, Any]:
        return {
            "user": {
                "user_id": user.user_id,
                "username": user.username,
            },
            "session": {
                "sid": user.sid,
                "expires_at": user.expires_at,
            },
        }

    @app.post("/projects/upload")
    async def upload_project(
        file: UploadFile = File(...),
        project_name: str | None = Form(default=None),
        user: AuthenticatedSession = Depends(_require_current_user),
    ) -> dict[str, Any]:
        try:
            archive_bytes = await _read_bounded_upload(file, max_bytes=MAX_UPLOAD_BYTES)
            metadata = manager.create_uploaded_project(
                archive_bytes=archive_bytes,
                filename=file.filename,
                project_name=project_name,
                owner_id=user.user_id,
            )
        except ArchiveValidationError as exc:
            raise HTTPException(
                status_code=400,
                detail={
                    "message": str(exc),
                    "validation_errors": exc.errors,
                },
            ) from exc
        finally:
            await file.close()

        return {
            "project_id": metadata["project_id"],
            "project_name": metadata["project_name"],
            "owner_id": metadata["owner_id"],
            "archive_filename": metadata["archive_filename"],
            "source_type": metadata["source_type"],
            "upload_status": metadata["upload_status"],
            "accepted_python_files": metadata["accepted_python_files"],
            "accepted_files": metadata["accepted_files"],
            "skipped_files": metadata["skipped_files"],
            "warnings": metadata["warnings"],
            "validation_errors": metadata["validation_errors"],
            "analysis_status": metadata["analysis_status"],
        }

    @app.get("/projects")
    def list_projects(
        user: AuthenticatedSession = Depends(_require_current_user),
    ) -> dict[str, Any]:
        projects = manager.list_projects(
            owner_id=user.user_id,
            require_owner_match=True,
        )
        return {
            "total": len(projects),
            "projects": projects,
        }

    @app.get("/projects/{project_id}")
    def get_project(
        project_id: str,
        user: AuthenticatedSession = Depends(_require_current_user),
    ) -> dict[str, Any]:
        try:
            return manager.get_project(
                project_id,
                owner_id=user.user_id,
                require_owner_match=True,
            )
        except ProjectAccessDeniedError as exc:
            raise HTTPException(status_code=403, detail=str(exc)) from exc
        except ProjectNotFoundError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc

    @app.delete("/projects/{project_id}")
    def delete_project(
        project_id: str,
        user: AuthenticatedSession = Depends(_require_current_user),
    ) -> dict[str, Any]:
        try:
            return manager.delete_uploaded_project(project_id, owner_id=user.user_id)
        except ProjectAccessDeniedError as exc:
            raise HTTPException(status_code=403, detail=str(exc)) from exc
        except ProjectNotFoundError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        except ProjectConflictError as exc:
            raise HTTPException(status_code=409, detail=str(exc)) from exc

    @app.post("/analyze")
    def analyze(
        request: AnalyzeRequest | None = None,
        project_id: str | None = Query(default=None),
        user: AuthenticatedSession = Depends(_require_current_user),
    ) -> dict[str, Any]:
        target_project = project_id or (request.project_id if request else None)
        if request and request.source_dir:
            if target_project and target_project != SAMPLE_PROJECT_ID:
                raise HTTPException(
                    status_code=400,
                    detail="Arbitrary source_dir overrides are not permitted for uploaded projects.",
                )
            override_dir = _resolve_approved_sample_dir(request.source_dir)
        else:
            override_dir = None
        if override_dir is not None and not override_dir.is_dir():
            raise HTTPException(status_code=400, detail="Approved source directory not found.")
        try:
            return manager.analyze_project(
                project_id=target_project,
                source_dir_override=override_dir,
                owner_id=user.user_id,
                require_owner_match=True,
            )
        except ProjectAccessDeniedError as exc:
            raise HTTPException(status_code=403, detail=str(exc)) from exc
        except ProjectNotFoundError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.post("/jobs/analyze", status_code=202, dependencies=[Depends(_ensure_local_job_request)])
    def create_analyze_job(
        request: AnalyzeJobRequest | None = None,
        project_id: str | None = Query(default=None),
        idempotency_key_header: str | None = Header(default=None, alias="Idempotency-Key"),
        user: AuthenticatedSession = Depends(_require_current_user),
    ) -> JSONResponse:
        target_project = project_id or (request.project_id if request else None)
        if request and request.source_dir:
            if target_project and target_project != SAMPLE_PROJECT_ID:
                raise HTTPException(
                    status_code=400,
                    detail="Arbitrary source_dir overrides are not permitted for uploaded projects.",
                )
            override_dir = _resolve_approved_sample_dir(request.source_dir)
        else:
            override_dir = None
        if override_dir is not None and not override_dir.is_dir():
            raise HTTPException(status_code=400, detail="Approved source directory not found.")

        effective_key = idempotency_key_header or (request.idempotency_key if request else None)
        try:
            payload, created = manager.create_analysis_job(
                project_id=target_project,
                source_dir_override=override_dir,
                idempotency_key=effective_key,
                owner_id=user.user_id,
                require_owner_match=True,
            )
        except QueueUnavailableError as exc:
            raise HTTPException(
                status_code=503,
                detail="Analysis queue is currently unavailable.",
            ) from exc
        except ProjectAccessDeniedError as exc:
            raise HTTPException(status_code=403, detail=str(exc)) from exc
        except ProjectNotFoundError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        except (InvalidJobIdError, ValueError) as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

        return JSONResponse(status_code=202 if created else 200, content=payload)

    @app.get("/jobs/{job_id}", dependencies=[Depends(_ensure_local_job_request)])
    def get_analyze_job(
        job_id: str,
        project_id: str | None = Query(default=None),
        user: AuthenticatedSession = Depends(_require_current_user),
    ) -> dict[str, Any]:
        try:
            return manager.get_analysis_job(
                job_id,
                expected_project_id=project_id,
                expected_owner_id=user.user_id,
                require_owner_match=True,
            )
        except JobAccessDeniedError as exc:
            raise HTTPException(status_code=403, detail=str(exc)) from exc
        except JobNotFoundError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        except CorruptedJobMetadataError as exc:
            raise HTTPException(
                status_code=500,
                detail="Job metadata is corrupted or unreadable.",
            ) from exc
        except (InvalidJobIdError, ValueError) as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.get("/jobs/{job_id}/results", dependencies=[Depends(_ensure_local_job_request)])
    def get_analyze_job_results(
        job_id: str,
        project_id: str | None = Query(default=None),
        user: AuthenticatedSession = Depends(_require_current_user),
    ) -> dict[str, Any]:
        try:
            return manager.get_job_results(
                job_id,
                expected_project_id=project_id,
                expected_owner_id=user.user_id,
                require_owner_match=True,
            )
        except (JobAccessDeniedError, ProjectAccessDeniedError) as exc:
            raise HTTPException(status_code=403, detail=str(exc)) from exc
        except JobNotFoundError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        except JobExpiredError as exc:
            raise HTTPException(status_code=410, detail=str(exc)) from exc
        except JobNotReadyError as exc:
            raise HTTPException(
                status_code=409,
                detail={
                    "message": str(exc),
                    "status": exc.status,
                    "error": exc.error,
                },
            ) from exc
        except CorruptedJobMetadataError as exc:
            raise HTTPException(
                status_code=500,
                detail="Job metadata is corrupted or unreadable.",
            ) from exc
        except (InvalidJobIdError, ValueError) as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.get("/flags")
    def get_flags(
        project_id: str | None = Query(default=None),
        user: AuthenticatedSession = Depends(_require_current_user),
    ) -> dict[str, Any]:
        try:
            return manager.get_flags_payload(
                project_id,
                owner_id=user.user_id,
                require_owner_match=True,
            )
        except ProjectAccessDeniedError as exc:
            raise HTTPException(status_code=403, detail=str(exc)) from exc
        except (ProjectNotFoundError, FileNotFoundError) as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc

    @app.get("/graph")
    def get_graph(
        project_id: str | None = Query(default=None),
        user: AuthenticatedSession = Depends(_require_current_user),
    ) -> dict[str, Any]:
        try:
            return manager.get_graph_payload(
                project_id,
                owner_id=user.user_id,
                require_owner_match=True,
            )
        except ProjectAccessDeniedError as exc:
            raise HTTPException(status_code=403, detail=str(exc)) from exc
        except (ProjectNotFoundError, FileNotFoundError) as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc

    @app.get("/risks")
    def get_risks(
        project_id: str | None = Query(default=None),
        user: AuthenticatedSession = Depends(_require_current_user),
    ) -> dict[str, Any]:
        try:
            return manager.get_risks_payload(
                project_id,
                owner_id=user.user_id,
                require_owner_match=True,
            )
        except ProjectAccessDeniedError as exc:
            raise HTTPException(status_code=403, detail=str(exc)) from exc
        except (ProjectNotFoundError, FileNotFoundError) as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc

    @app.post("/generate-tests")
    def api_generate_tests(
        project_id: str | None = Query(default=None),
        user: AuthenticatedSession = Depends(_require_current_user),
    ) -> dict[str, Any]:
        try:
            manager.ensure_execution_allowed(
                project_id,
                owner_id=user.user_id,
                require_owner_match=True,
            )
        except ProjectAccessDeniedError as exc:
            raise HTTPException(status_code=403, detail=str(exc)) from exc
        except ProjectNotFoundError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        except ProjectExecutionForbiddenError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

        risks_path = data_dir / "risks.json"
        if not risks_path.is_file():
            graph_path = data_dir / "graph.json"
            risk_report = detect_risks(
                default_source_dir,
                graph_path=graph_path if graph_path.is_file() else None,
            )
            save_risks(risk_report, risks_path)

        result = generate_tests(
            risks_path=risks_path,
            source_dir=default_source_dir,
            output_dir=generated_tests_dir,
            project_root=root,
        )
        save_metadata(result, data_dir / "generated_tests.json")
        return result.to_metadata_dict()

    @app.post("/run-tests")
    def api_run_tests(
        project_id: str | None = Query(default=None),
        user: AuthenticatedSession = Depends(_require_current_user),
    ) -> dict[str, Any]:
        try:
            manager.ensure_execution_allowed(
                project_id,
                owner_id=user.user_id,
                require_owner_match=True,
            )
        except ProjectAccessDeniedError as exc:
            raise HTTPException(status_code=403, detail=str(exc)) from exc
        except ProjectNotFoundError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        except ProjectExecutionForbiddenError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

        metadata_path = data_dir / "generated_tests.json"
        if not metadata_path.is_file():
            raise HTTPException(
                status_code=400,
                detail="generated_tests.json not found. Run POST /generate-tests first.",
            )

        verification_report = run_verification(
            metadata_path=metadata_path,
            project_root=root,
            source_dir=default_source_dir,
        )
        results_path = save_results(verification_report, data_dir / "test_results.json")

        risks_path = data_dir / "risks.json"
        if risks_path.is_file():
            explanations_report = generate_explanations(
                risks_path=risks_path,
                results_path=results_path,
                project_root=root,
            )
            save_explanations(explanations_report, data_dir / "explanations.json")

        return verification_report.to_dict()

    @app.get("/results")
    def get_results(
        project_id: str | None = Query(default=None),
        user: AuthenticatedSession = Depends(_require_current_user),
    ) -> dict[str, Any]:
        pid = project_id or SAMPLE_PROJECT_ID
        if pid != SAMPLE_PROJECT_ID:
            try:
                meta = manager.get_project(
                    pid,
                    owner_id=user.user_id,
                    require_owner_match=True,
                )
            except ProjectAccessDeniedError as exc:
                raise HTTPException(status_code=403, detail=str(exc)) from exc
            except ProjectNotFoundError as exc:
                raise HTTPException(status_code=404, detail=str(exc)) from exc
            return {
                "project_id": meta["project_id"],
                "project_name": meta["project_name"],
                "source_type": "uploaded",
                "static_analysis_status": meta.get("static_analysis_status", "Pending"),
                "runtime_verification_status": "Not Executed",
                "execution_allowed": False,
                "reason": (
                    "Runtime verification is disabled for uploaded projects. Uploaded Python code "
                    "is never executed; only static AST and dependency analysis are performed."
                ),
                "summary": None,
                "results": [],
            }

        return _read_json_or_404(
            data_dir / "test_results.json",
            "Run POST /run-tests first.",
        )

    @app.get("/explanations")
    def get_explanations(
        project_id: str | None = Query(default=None),
        user: AuthenticatedSession = Depends(_require_current_user),
    ) -> dict[str, Any]:
        try:
            return manager.get_explanations_payload(
                project_id,
                owner_id=user.user_id,
                require_owner_match=True,
            )
        except ProjectAccessDeniedError as exc:
            raise HTTPException(status_code=403, detail=str(exc)) from exc
        except (ProjectNotFoundError, FileNotFoundError) as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc

    return app


app = create_app()
