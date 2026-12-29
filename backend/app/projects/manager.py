"""Isolated workspace management and static-analysis orchestration for FlagLens."""

from datetime import datetime, timedelta, timezone
import hmac
import json
import logging
import math
import os
from pathlib import Path
import re
import shutil
import tempfile
import threading
import time
from typing import Any
from uuid import uuid4

from app.dependencies.analyzer import (
    build_dependency_context,
    build_graph,
    collect_unsupported_constructs,
    graph_to_dict,
    save_graph,
)
from app.discovery.scanner import (
    discover_flags_with_diagnostics,
    get_discovery_bundle,
    parse_project,
)
from app.explainability.explainer import generate_explanations, save_explanations
from app.projects.archive import ArchiveValidationError, extract_python_archive
from app.projects.jobs import (
    ACTIVE_JOB_STATES,
    JobAccessDeniedError,
    JobStore,
    _SAFE_OWNER_ID_RE,
    _SAFE_PROJECT_ID_RE as _JOB_SAFE_PID_RE,
    validate_job_id,
)
from app.projects.leases import WorkspaceLeaseManager
from app.projects.locks import CrossProcessFileLock
from app.projects.queue import QueueUnavailableError, RedisAnalysisQueue
from app.risk.detector import DEFAULT_RISK_LIMITATIONS, detect_risks, save_risks

logger = logging.getLogger(__name__)

SAMPLE_PROJECT_ID = "sample_app"
_RESERVED_WORKSPACE_DIRS = frozenset({"jobs", ".locks", "auth"})
_SAFE_PROJECT_ID_RE = re.compile(r"^[A-Za-z0-9_-]{1,80}$")
DEFAULT_WORKSPACE_TTL_HOURS = 24.0
DEFAULT_WORKSPACE_TTL_SECONDS = int(DEFAULT_WORKSPACE_TTL_HOURS * 3600)


class ProjectNotFoundError(FileNotFoundError):
    """Raised when a requested project_id does not exist."""


class ProjectExecutionForbiddenError(ValueError):
    """Raised when runtime execution is requested for an untrusted uploaded project."""


class ProjectAccessDeniedError(PermissionError):
    """Raised when an authenticated user lacks ownership permissions for a project."""


class ProjectConflictError(ValueError):
    """Raised when a workspace mutation conflicts with an active job or lease."""


class JobNotReadyError(ValueError):
    """Raised when results are requested for a job that has not succeeded."""

    def __init__(self, message: str, *, status: str, error: dict[str, Any] | None = None) -> None:
        super().__init__(message)
        self.status = status
        self.error = error


class JobExpiredError(ValueError):
    """Raised when a job or its associated workspace has expired."""


def default_workspaces_root() -> Path:
    """Store uploaded project workspaces outside application source directories."""
    configured = os.environ.get("FLAGLENS_WORKSPACES_ROOT", "").strip()
    if configured:
        return Path(configured)
    return Path(tempfile.gettempdir()) / "flaglens_workspaces"


def default_workspace_ttl_seconds() -> float:
    """Return configured upload workspace TTL in seconds (default: 24 hours)."""
    sec_raw = os.environ.get("FLAGLENS_WORKSPACE_TTL_SECONDS", "").strip()
    if sec_raw:
        try:
            seconds = float(sec_raw)
        except ValueError:
            logger.warning(
                "Invalid FLAGLENS_WORKSPACE_TTL_SECONDS=%r; falling back to %ds.",
                sec_raw,
                DEFAULT_WORKSPACE_TTL_SECONDS,
            )
            return float(DEFAULT_WORKSPACE_TTL_SECONDS)
        if not math.isfinite(seconds) or seconds < 0:
            logger.warning(
                "Out-of-range FLAGLENS_WORKSPACE_TTL_SECONDS=%r; falling back to %ds.",
                sec_raw,
                DEFAULT_WORKSPACE_TTL_SECONDS,
            )
            return float(DEFAULT_WORKSPACE_TTL_SECONDS)
        return seconds

    hours_raw = os.environ.get("FLAGLENS_WORKSPACE_TTL_HOURS", "").strip()
    if hours_raw:
        try:
            hours = float(hours_raw)
        except ValueError:
            logger.warning(
                "Invalid FLAGLENS_WORKSPACE_TTL_HOURS=%r; falling back to %.1fh.",
                hours_raw,
                DEFAULT_WORKSPACE_TTL_HOURS,
            )
            return float(DEFAULT_WORKSPACE_TTL_SECONDS)
        if not math.isfinite(hours) or hours < 0:
            logger.warning(
                "Out-of-range FLAGLENS_WORKSPACE_TTL_HOURS=%r; falling back to %.1fh.",
                hours_raw,
                DEFAULT_WORKSPACE_TTL_HOURS,
            )
            return float(DEFAULT_WORKSPACE_TTL_SECONDS)
        return hours * 3600.0

    return float(DEFAULT_WORKSPACE_TTL_SECONDS)


class ProjectManager:
    """Manage bundled sample_app and isolated per-upload project workspaces."""

    def __init__(
        self,
        project_root: Path,
        workspaces_root: Path | None = None,
        workspace_ttl_seconds: float | None = None,
        job_queue: Any = None,
    ) -> None:
        self.project_root = project_root.resolve()
        self.workspaces_root = (
            Path(workspaces_root).resolve()
            if workspaces_root is not None
            else default_workspaces_root().resolve()
        )
        if workspace_ttl_seconds is not None:
            ttl_val = float(workspace_ttl_seconds)
            if not math.isfinite(ttl_val) or ttl_val < 0:
                raise ValueError("workspace_ttl_seconds must be a finite non-negative number.")
            self.workspace_ttl_seconds = ttl_val
        else:
            self.workspace_ttl_seconds = default_workspace_ttl_seconds()
        self.sample_source_dir = self.project_root / "sample_app"
        self.sample_data_dir = self.project_root / "data"
        self.job_queue = job_queue if job_queue is not None else RedisAnalysisQueue()
        redis_lease_client = (
            getattr(job_queue, "client", None)
            if job_queue is not None
            else (self.job_queue.client if os.environ.get("FLAGLENS_REDIS_URL") else None)
        )
        self.lease_manager = WorkspaceLeaseManager(
            self.workspaces_root,
            redis_client=redis_lease_client,
        )
        self.job_store = JobStore(self.workspaces_root / "jobs")
        self._state_lock = threading.Lock()
        self._cleanup_lock = threading.Lock()
        self._active_projects: dict[str, int] = {}
        self._deleting_projects: set[str] = set()

    def create_uploaded_project(
        self,
        archive_bytes: bytes,
        filename: str | None,
        project_name: str | None = None,
        *,
        owner_id: str | None = None,
    ) -> dict[str, Any]:
        """Validate a ZIP upload and create an isolated analysis workspace."""
        if owner_id is not None and (not isinstance(owner_id, str) or not _SAFE_OWNER_ID_RE.match(owner_id)):
            raise ValueError("Invalid owner identifier.")
        self._run_opportunistic_cleanup()
        stamp = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
        project_id = f"proj_{stamp}_{uuid4().hex[:8]}"
        workspace_dir = self.workspaces_root / project_id
        source_dir = workspace_dir / "source"
        data_dir = workspace_dir / "data"

        derived_name = _derive_project_name(project_name, filename, project_id)
        try:
            extracted = extract_python_archive(
                archive_bytes=archive_bytes,
                filename=filename,
                dest_source_dir=source_dir,
            )
        except ArchiveValidationError:
            shutil.rmtree(workspace_dir, ignore_errors=True)
            raise
        except Exception:
            shutil.rmtree(workspace_dir, ignore_errors=True)
            raise

        data_dir.mkdir(parents=True, exist_ok=True)
        metadata: dict[str, Any] = {
            "project_id": project_id,
            "project_name": derived_name,
            "owner_id": owner_id,
            "archive_filename": filename or f"{derived_name}.zip",
            "source_type": "uploaded",
            "execution_allowed": False,
            "upload_status": "accepted",
            "uploaded_at": _now_iso(),
            "accepted_python_files": len(extracted.accepted_files),
            "accepted_files": extracted.accepted_files,
            "skipped_files": extracted.skipped_files,
            "warnings": extracted.warnings,
            "validation_errors": [],
            "total_bytes": extracted.total_extracted_bytes,
            "total_lines": extracted.total_lines,
            "analysis_status": "pending",
            "static_analysis_status": "Pending",
            "runtime_verification_status": "Not Executed",
            "analyzed_at": None,
            "analysis_error": None,
            "evaluation": None,
        }
        self._save_metadata(workspace_dir, metadata)
        return metadata

    def ensure_project_access(
        self,
        project_id: str | None,
        *,
        owner_id: str | None = None,
        require_owner_match: bool = False,
    ) -> str:
        """Verify project existence and enforce owner authorization on uploaded workspaces."""
        pid = project_id or SAMPLE_PROJECT_ID
        if pid == SAMPLE_PROJECT_ID:
            return SAMPLE_PROJECT_ID

        workspace_dir = self._resolve_uploaded_workspace(pid)
        meta = self._read_verified_upload_metadata(workspace_dir, pid)
        if meta is None:
            raise ProjectNotFoundError(f"Project not found: {pid}")
        if require_owner_match or owner_id is not None:
            meta_owner = meta.get("owner_id")
            if (
                not isinstance(meta_owner, str)
                or not meta_owner
                or not isinstance(owner_id, str)
                or not owner_id
                or not hmac.compare_digest(meta_owner, owner_id)
            ):
                raise ProjectAccessDeniedError(
                    "You do not have permission to access this project workspace."
                )
        return pid

    def list_projects(
        self,
        *,
        owner_id: str | None = None,
        require_owner_match: bool = False,
    ) -> list[dict[str, Any]]:
        """List the bundled sample_app and isolated uploaded projects owned by the user."""
        self._run_opportunistic_cleanup()
        items: list[dict[str, Any]] = [self.get_project(SAMPLE_PROJECT_ID)]
        if self.workspaces_root.is_dir() and not self.workspaces_root.is_symlink():
            uploaded: list[dict[str, Any]] = []
            for entry in self.workspaces_root.iterdir():
                if entry.name in _RESERVED_WORKSPACE_DIRS or entry.is_symlink() or not entry.is_dir():
                    continue
                meta_path = entry / "metadata.json"
                if meta_path.is_symlink() or not meta_path.is_file():
                    continue
                try:
                    meta = json.loads(meta_path.read_text(encoding="utf-8"))
                except (OSError, UnicodeDecodeError, json.JSONDecodeError):
                    continue
                if require_owner_match or owner_id is not None:
                    meta_owner = meta.get("owner_id")
                    if (
                        not isinstance(meta_owner, str)
                        or not meta_owner
                        or not isinstance(owner_id, str)
                        or not owner_id
                        or not hmac.compare_digest(meta_owner, owner_id)
                    ):
                        continue
                uploaded.append(meta)
            uploaded.sort(key=lambda item: item.get("uploaded_at", ""), reverse=True)
            items.extend(uploaded)
        return items

    def get_project(
        self,
        project_id: str | None,
        *,
        owner_id: str | None = None,
        require_owner_match: bool = False,
    ) -> dict[str, Any]:
        """Return metadata for sample_app or an owned uploaded project."""
        pid = self.ensure_project_access(
            project_id,
            owner_id=owner_id,
            require_owner_match=require_owner_match,
        )
        if pid == SAMPLE_PROJECT_ID:
            py_files = (
                sorted(
                    p.relative_to(self.sample_source_dir).as_posix()
                    for p in self.sample_source_dir.rglob("*.py")
                    if "__pycache__" not in p.parts
                )
                if self.sample_source_dir.is_dir()
                else []
            )
            has_analysis = (self.sample_data_dir / "risks.json").is_file()
            has_results = (self.sample_data_dir / "test_results.json").is_file()
            return {
                "project_id": SAMPLE_PROJECT_ID,
                "project_name": "Sample E-Commerce App (Trusted Demo)",
                "archive_filename": None,
                "source_type": "sample",
                "execution_allowed": True,
                "upload_status": "bundled",
                "uploaded_at": None,
                "accepted_python_files": len(py_files),
                "accepted_files": py_files,
                "skipped_files": [],
                "warnings": [],
                "validation_errors": [],
                "total_bytes": sum(
                    (self.sample_source_dir / rel).stat().st_size for rel in py_files
                )
                if py_files
                else 0,
                "total_lines": None,
                "analysis_status": "completed" if has_analysis else "pending",
                "static_analysis_status": "Completed" if has_analysis else "Pending",
                "runtime_verification_status": "Executed" if has_results else "Not Executed",
                "analyzed_at": None,
                "analysis_error": None,
                "evaluation": self._read_json_optional(self.sample_data_dir / "evaluation.json"),
            }

        self._acquire_project(pid)
        try:
            workspace_dir = self._resolve_uploaded_workspace(pid)
            return self._load_metadata(workspace_dir)
        finally:
            self._release_project(pid)

    def resolve_dirs(self, project_id: str | None) -> tuple[str, Path, Path, bool]:
        """Return (project_id, source_dir, data_dir, is_uploaded)."""
        pid = project_id or SAMPLE_PROJECT_ID
        if pid == SAMPLE_PROJECT_ID:
            return SAMPLE_PROJECT_ID, self.sample_source_dir, self.sample_data_dir, False

        workspace_dir = self._resolve_uploaded_workspace(pid)
        return pid, workspace_dir / "source", workspace_dir / "data", True

    def sample_job_data_dir(self, job_id: str) -> Path:
        """Return isolated shared results directory for sample_app worker jobs."""
        validated = validate_job_id(job_id)
        jobs_root = self.job_store.jobs_dir
        target = (jobs_root / f"{validated}_data").resolve()
        if target.parent != jobs_root or not target.is_relative_to(jobs_root):
            raise ValueError("Invalid job data directory.")
        return target

    def delete_uploaded_project(
        self,
        project_id: str,
        *,
        owner_id: str,
    ) -> dict[str, Any]:
        """Delete an owned uploaded project workspace when no analysis job is active."""
        if not project_id or project_id == SAMPLE_PROJECT_ID:
            raise ProjectAccessDeniedError("The bundled sample_app demonstration cannot be deleted.")
        pid = self.ensure_project_access(
            project_id,
            owner_id=owner_id,
            require_owner_match=True,
        )
        with self._cleanup_lock:
            workspace_dir = self._resolve_uploaded_workspace(pid)
            with self.lease_manager.lock_for_workspace(pid):
                if self.lease_manager.is_lease_active(pid):
                    raise ProjectConflictError("Cannot delete project while an active analysis lease exists.")
                active_jobs = [
                    job
                    for job in self.job_store.list_jobs(project_id=pid)
                    if job.get("status") in ACTIVE_JOB_STATES
                ]
                if active_jobs:
                    raise ProjectConflictError("Cannot delete project while an analysis job is queued or running.")
                with self._state_lock:
                    if self._active_projects.get(pid, 0) > 0:
                        raise ProjectConflictError("Cannot delete project while analysis or reads are active.")
                    self._deleting_projects.add(pid)
                try:
                    self.job_store.expire_jobs_for_project(pid)
                    _safe_delete_workspace_dir(workspace_dir, self.workspaces_root)
                finally:
                    with self._state_lock:
                        self._deleting_projects.discard(pid)
        return {"status": "deleted", "project_id": pid}

    def migrate_legacy_workspaces(
        self,
        *,
        target_owner_id: str,
        dry_run: bool = True,
    ) -> dict[str, Any]:
        """Explicit admin helper attributing legacy unowned workspaces when requested."""
        if not isinstance(target_owner_id, str) or not _SAFE_OWNER_ID_RE.match(target_owner_id):
            raise ValueError("Invalid target_owner_id.")
        migrated: list[str] = []
        skipped_owned: list[str] = []
        if not self.workspaces_root.is_dir() or self.workspaces_root.is_symlink():
            return {"migrated": migrated, "skipped_owned": skipped_owned, "dry_run": dry_run}
        for entry in sorted(self.workspaces_root.iterdir(), key=lambda p: p.name):
            if entry.name in _RESERVED_WORKSPACE_DIRS or entry.is_symlink() or not entry.is_dir():
                continue
            meta = self._read_verified_upload_metadata(entry, entry.name)
            if meta is None:
                continue
            if meta.get("owner_id"):
                skipped_owned.append(entry.name)
                continue
            if not dry_run:
                updated = dict(meta)
                updated["owner_id"] = target_owner_id
                self._save_metadata(entry, updated)
            migrated.append(entry.name)
        return {"migrated": migrated, "skipped_owned": skipped_owned, "dry_run": dry_run}

    def analyze_project(
        self,
        project_id: str | None = None,
        source_dir_override: Path | None = None,
        data_dir_override: Path | None = None,
        *,
        owner_id: str | None = None,
        require_owner_match: bool = False,
    ) -> dict[str, Any]:
        """Run static Discovery -> Graph -> Risk -> Explanations in project isolation."""
        self.ensure_project_access(
            project_id,
            owner_id=owner_id,
            require_owner_match=require_owner_match,
        )
        pid, default_source_dir, data_dir, is_uploaded = self.resolve_dirs(project_id)
        if data_dir_override is not None:
            resolved_data = Path(data_dir_override).resolve()
            jobs_root = self.job_store.jobs_dir
            if (
                is_uploaded
                or resolved_data.parent != jobs_root
                or not resolved_data.is_relative_to(jobs_root)
            ):
                raise ValueError("Invalid data_dir_override for analysis.")
            resolved_data.mkdir(parents=True, exist_ok=True)
            data_dir = resolved_data
        if source_dir_override is not None:
            resolved_override = Path(source_dir_override).resolve()
            if is_uploaded or resolved_override != self.sample_source_dir.resolve():
                raise ValueError(
                    "Arbitrary source_dir overrides are not permitted; only approved project workspaces may be analyzed."
                )
            source_dir = resolved_override
        else:
            source_dir = default_source_dir
        if not source_dir.is_dir():
            raise ProjectNotFoundError(f"Source directory not found: {source_dir}")

        self._acquire_project(pid)
        started = time.perf_counter()
        previous_status: str | None = None
        previous_started: str | None = None
        try:
            if is_uploaded:
                workspace_dir = self._resolve_uploaded_workspace(pid)
                running_meta = self._load_metadata(workspace_dir)
                previous_status = running_meta.get("analysis_status")
                previous_started = running_meta.get("analysis_started_at")
                running_meta["analysis_status"] = "running"
                running_meta["static_analysis_status"] = "Running"
                running_meta["analysis_started_at"] = _now_iso()
                self._save_metadata(workspace_dir, running_meta)

            usages, diagnostics = discover_flags_with_diagnostics(source_dir)
            bundle = get_discovery_bundle(diagnostics)
            parsed_project = (
                bundle.parsed_project if bundle is not None else parse_project(source_dir)
            )
            dep_ctx = build_dependency_context(
                source_dir,
                parsed_project=parsed_project,
                skip_syntax_errors=is_uploaded,
            )
            unsupported_constructs = collect_unsupported_constructs(
                source_dir,
                parsed_project=parsed_project,
                dependency_context=dep_ctx,
            )

            graph = build_graph(
                source_dir,
                skip_syntax_errors=is_uploaded,
                parsed_project=parsed_project,
                discovery_bundle=bundle,
                dependency_context=dep_ctx,
            )
            graph_path = save_graph(graph, data_dir / "graph.json")

            combined_warnings = list(diagnostics.warnings)
            if is_uploaded:
                meta = self._load_metadata(self._resolve_uploaded_workspace(pid))
                for warning in meta.get("warnings", []):
                    if warning not in combined_warnings:
                        combined_warnings.insert(0, warning)

            limitations = list(DEFAULT_RISK_LIMITATIONS)
            if is_uploaded:
                limitations.append(
                    "Uploaded projects run in static-analysis-only mode; runtime execution is disabled."
                )
            limitations.extend(unsupported_constructs)

            risk_report = detect_risks(
                source_dir,
                graph_path=graph_path,
                skip_syntax_errors=is_uploaded,
                warnings=combined_warnings,
                limitations=limitations,
                parsed_project=parsed_project,
                discovery_bundle=bundle,
                precomputed_graph=graph,
                dependency_context=dep_ctx,
            )
            risks_path = save_risks(risk_report, data_dir / "risks.json")

            results_path = None if is_uploaded else (data_dir / "test_results.json")
            explanations_report = generate_explanations(
                risks_path=risks_path,
                results_path=results_path if (results_path and results_path.is_file()) else None,
                project_root=self.project_root if not is_uploaded else source_dir.parent,
            )
            save_explanations(explanations_report, data_dir / "explanations.json")

            flag_names = list(dict.fromkeys(usage.flag_name for usage in usages))
            flags_payload = {
                "project_id": pid,
                "total": len(flag_names),
                "flags": flag_names,
                "usages": [
                    {
                        "flag_name": usage.flag_name,
                        "file_name": usage.file_name,
                        "function_name": usage.function_name,
                        "line_number": usage.line_number,
                    }
                    for usage in usages
                ],
                "warnings": combined_warnings,
                "syntax_errors": diagnostics.syntax_errors,
                "unsupported_patterns": diagnostics.unsupported_patterns,
            }
            (data_dir / "flags.json").write_text(
                json.dumps(flags_payload, indent=2) + "\n", encoding="utf-8"
            )

            elapsed_ms = round((time.perf_counter() - started) * 1000.0, 2)
            py_bytes = parsed_project.total_py_bytes
            evaluation = {
                "project_id": pid,
                "source_type": "uploaded" if is_uploaded else "sample",
                "analysis_time_ms": elapsed_ms,
                "python_files": diagnostics.files_scanned,
                "total_lines": diagnostics.total_lines,
                "project_size_bytes": py_bytes,
                "flags_detected": len(flag_names),
                "flag_usages": len(usages),
                "pairs_analyzed": risk_report.total_pairs_analyzed,
                "graph_nodes": graph.number_of_nodes(),
                "graph_edges": graph.number_of_edges(),
                "shared_variables": len(graph.graph.get("shared_variables", [])),
                "risk_summary": dict(risk_report.summary),
                "syntax_errors": diagnostics.syntax_errors,
                "unsupported_patterns": diagnostics.unsupported_patterns,
                "unsupported_constructs": unsupported_constructs,
                "warnings": combined_warnings,
                "limitations": limitations,
            }
            (data_dir / "evaluation.json").write_text(
                json.dumps(evaluation, indent=2) + "\n", encoding="utf-8"
            )

            if is_uploaded:
                workspace_dir = self._resolve_uploaded_workspace(pid)
                meta = self._load_metadata(workspace_dir)
                meta["analysis_status"] = "completed"
                meta["static_analysis_status"] = "Completed"
                meta["runtime_verification_status"] = "Not Executed"
                meta["analyzed_at"] = _now_iso()
                meta["analysis_error"] = None
                meta["evaluation"] = evaluation
                self._save_metadata(workspace_dir, meta)

            return {
                "status": "analyzed",
                "project_id": pid,
                "project_name": self.get_project(pid)["project_name"],
                "source_type": "uploaded" if is_uploaded else "sample",
                "source_dir": str(source_dir) if not is_uploaded else f"workspace://{pid}/source",
                "static_analysis_status": "Completed",
                "runtime_verification_status": (
                    "Not Executed"
                    if is_uploaded
                    else ("Executed" if (data_dir / "test_results.json").is_file() else "Not Executed")
                ),
                "flags_discovered": len(flag_names),
                "flags": flag_names,
                "graph": {
                    "nodes": graph.number_of_nodes(),
                    "edges": graph.number_of_edges(),
                    "shared_variables": len(graph.graph.get("shared_variables", [])),
                },
                "risks": risk_report.summary,
                "warnings": combined_warnings,
                "evaluation": evaluation,
            }
        except Exception as exc:
            if is_uploaded:
                workspace_dir = self._resolve_uploaded_workspace(pid)
                meta = self._load_metadata(workspace_dir)
                meta["analysis_status"] = "failed"
                meta["static_analysis_status"] = "Failed"
                meta["analysis_error"] = str(exc)
                self._save_metadata(workspace_dir, meta)
            raise
        finally:
            self._release_project(pid)

    def get_flags_payload(
        self,
        project_id: str | None,
        *,
        owner_id: str | None = None,
        require_owner_match: bool = False,
    ) -> dict[str, Any]:
        self.ensure_project_access(
            project_id,
            owner_id=owner_id,
            require_owner_match=require_owner_match,
        )
        pid, source_dir, data_dir, is_uploaded = self.resolve_dirs(project_id)
        if is_uploaded:
            self._acquire_project(pid)
            try:
                self._resolve_uploaded_workspace(pid)
                flags_path = data_dir / "flags.json"
                if not flags_path.is_file():
                    raise FileNotFoundError(
                        f"flags.json not found for project '{pid}'. Run POST /analyze?project_id={pid} first."
                    )
                return json.loads(flags_path.read_text(encoding="utf-8"))
            finally:
                self._release_project(pid)

        if not source_dir.is_dir():
            raise ProjectNotFoundError("sample_app directory not found.")
        usages, diagnostics = discover_flags_with_diagnostics(source_dir)
        flag_names = list(dict.fromkeys(usage.flag_name for usage in usages))
        return {
            "project_id": pid,
            "total": len(flag_names),
            "flags": flag_names,
            "usages": [
                {
                    "flag_name": usage.flag_name,
                    "file_name": usage.file_name,
                    "function_name": usage.function_name,
                    "line_number": usage.line_number,
                }
                for usage in usages
            ],
            "warnings": diagnostics.warnings,
            "syntax_errors": diagnostics.syntax_errors,
            "unsupported_patterns": diagnostics.unsupported_patterns,
        }

    def get_graph_payload(
        self,
        project_id: str | None,
        *,
        owner_id: str | None = None,
        require_owner_match: bool = False,
    ) -> dict[str, Any]:
        self.ensure_project_access(
            project_id,
            owner_id=owner_id,
            require_owner_match=require_owner_match,
        )
        pid, source_dir, data_dir, is_uploaded = self.resolve_dirs(project_id)
        if is_uploaded:
            self._acquire_project(pid)
            try:
                self._resolve_uploaded_workspace(pid)
                graph_path = data_dir / "graph.json"
                if graph_path.is_file():
                    return json.loads(graph_path.read_text(encoding="utf-8"))
                raise FileNotFoundError(
                    f"graph.json not found for project '{pid}'. Run POST /analyze?project_id={pid} first."
                )
            finally:
                self._release_project(pid)
        graph_path = data_dir / "graph.json"
        if graph_path.is_file():
            return json.loads(graph_path.read_text(encoding="utf-8"))
        graph = build_graph(source_dir)
        save_graph(graph, graph_path)
        return graph_to_dict(graph)

    def get_risks_payload(
        self,
        project_id: str | None,
        *,
        owner_id: str | None = None,
        require_owner_match: bool = False,
    ) -> dict[str, Any]:
        self.ensure_project_access(
            project_id,
            owner_id=owner_id,
            require_owner_match=require_owner_match,
        )
        pid, source_dir, data_dir, is_uploaded = self.resolve_dirs(project_id)
        if is_uploaded:
            self._acquire_project(pid)
            try:
                self._resolve_uploaded_workspace(pid)
                risks_path = data_dir / "risks.json"
                if risks_path.is_file():
                    return json.loads(risks_path.read_text(encoding="utf-8"))
                raise FileNotFoundError(
                    f"risks.json not found for project '{pid}'. Run POST /analyze?project_id={pid} first."
                )
            finally:
                self._release_project(pid)
        risks_path = data_dir / "risks.json"
        if risks_path.is_file():
            return json.loads(risks_path.read_text(encoding="utf-8"))
        graph_path = data_dir / "graph.json"
        report = detect_risks(
            source_dir,
            graph_path=graph_path if graph_path.is_file() else None,
        )
        save_risks(report, risks_path)
        return report.to_dict()

    def get_explanations_payload(
        self,
        project_id: str | None,
        *,
        owner_id: str | None = None,
        require_owner_match: bool = False,
    ) -> dict[str, Any]:
        self.ensure_project_access(
            project_id,
            owner_id=owner_id,
            require_owner_match=require_owner_match,
        )
        pid, _source_dir, data_dir, is_uploaded = self.resolve_dirs(project_id)
        if is_uploaded:
            self._acquire_project(pid)
            try:
                self._resolve_uploaded_workspace(pid)
                explanations_path = data_dir / "explanations.json"
                if explanations_path.is_file():
                    return json.loads(explanations_path.read_text(encoding="utf-8"))
                risks_path = data_dir / "risks.json"
                if not risks_path.is_file():
                    raise FileNotFoundError(
                        f"explanations.json and risks.json not found for project '{pid}'. Run POST /analyze first."
                    )
                report = generate_explanations(
                    risks_path=risks_path,
                    results_path=None,
                    project_root=self.project_root,
                )
                save_explanations(report, explanations_path)
                return report.to_dict()
            finally:
                self._release_project(pid)
        explanations_path = data_dir / "explanations.json"
        if explanations_path.is_file():
            return json.loads(explanations_path.read_text(encoding="utf-8"))

        risks_path = data_dir / "risks.json"
        if not risks_path.is_file():
            raise FileNotFoundError(
                f"explanations.json and risks.json not found for project '{pid}'. Run POST /analyze first."
            )
        results_path = data_dir / "test_results.json"
        report = generate_explanations(
            risks_path=risks_path,
            results_path=results_path if results_path.is_file() else None,
            project_root=self.project_root,
        )
        save_explanations(report, explanations_path)
        return report.to_dict()

    def create_analysis_job(
        self,
        project_id: str | None = None,
        source_dir_override: Path | None = None,
        idempotency_key: str | None = None,
        *,
        owner_id: str | None = None,
        require_owner_match: bool = False,
    ) -> tuple[dict[str, Any], bool]:
        """Persist and reliably enqueue a new queued static-analysis job."""
        self.job_queue.ping()
        self._run_opportunistic_cleanup()
        pid = self.ensure_project_access(
            project_id,
            owner_id=owner_id,
            require_owner_match=require_owner_match,
        )
        pid, default_source_dir, _data_dir, is_uploaded = self.resolve_dirs(pid)
        if source_dir_override is not None:
            resolved_override = Path(source_dir_override).resolve()
            if is_uploaded or resolved_override != self.sample_source_dir.resolve():
                raise ValueError(
                    "Arbitrary source_dir overrides are not permitted; only approved project workspaces may be analyzed."
                )

        if is_uploaded:
            with self._state_lock:
                if pid in self._deleting_projects:
                    raise ProjectNotFoundError(f"Project not found: {pid}")
            workspace_dir = self._resolve_uploaded_workspace(pid)
            meta = self._read_verified_upload_metadata(workspace_dir, pid)
            if meta is None:
                raise ProjectNotFoundError(f"Project metadata is invalid or missing: {pid}")
        elif not default_source_dir.is_dir():
            raise ProjectNotFoundError("sample_app directory not found.")

        job, created = self.job_store.create_job(
            pid,
            owner_id=owner_id,
            idempotency_key=idempotency_key,
        )
        if created:
            try:
                self.job_queue.enqueue(job["job_id"])
            except Exception as exc:
                self.job_store.delete_unsubmitted_job(job["job_id"])
                if isinstance(exc, QueueUnavailableError):
                    raise
                raise QueueUnavailableError("Failed to enqueue job in Redis.") from exc
        return self._format_job_response(job, deduplicated=not created), created

    def get_analysis_job(
        self,
        job_id: str,
        *,
        expected_project_id: str | None = None,
        expected_owner_id: str | None = None,
        require_owner_match: bool = False,
    ) -> dict[str, Any]:
        """Retrieve persisted status for an analysis job without exposing host paths."""
        self._run_opportunistic_cleanup()
        if expected_project_id is not None and not _JOB_SAFE_PID_RE.match(expected_project_id):
            raise ValueError("Invalid project identifier.")
        job = self.job_store.get_job(
            job_id,
            expected_project_id=expected_project_id,
            expected_owner_id=expected_owner_id,
            require_owner_match=require_owner_match,
        )
        return self._format_job_response(job)

    def get_job_results(
        self,
        job_id: str,
        *,
        expected_project_id: str | None = None,
        expected_owner_id: str | None = None,
        require_owner_match: bool = False,
    ) -> dict[str, Any]:
        """Return completed static analysis summary for a succeeded job."""
        if expected_project_id is not None and not _JOB_SAFE_PID_RE.match(expected_project_id):
            raise ValueError("Invalid project identifier.")
        job = self.job_store.get_job(
            job_id,
            expected_project_id=expected_project_id,
            expected_owner_id=expected_owner_id,
            require_owner_match=require_owner_match,
        )
        status = job["status"]
        if status == "expired":
            raise JobExpiredError(f"Analysis job '{job_id}' has expired.")
        if status != "succeeded":
            raise JobNotReadyError(
                f"Job '{job_id}' is currently '{status}'; results are not available.",
                status=status,
                error=job.get("error"),
            )

        pid = job["project_id"]
        _pid, _source_dir, data_dir, is_uploaded = self.resolve_dirs(pid)
        if is_uploaded:
            try:
                self.ensure_project_access(
                    pid,
                    owner_id=expected_owner_id,
                    require_owner_match=require_owner_match,
                )
            except ProjectNotFoundError as exc:
                raise JobExpiredError(f"Workspace for job '{job_id}' is no longer available.") from exc
        else:
            job_sample_dir = self.sample_job_data_dir(job_id)
            if job_sample_dir.is_dir():
                data_dir = job_sample_dir

        flags_data = self._read_json_optional(data_dir / "flags.json")
        graph_data = self._read_json_optional(data_dir / "graph.json")
        risks_data = self._read_json_optional(data_dir / "risks.json")
        eval_data = self._read_json_optional(data_dir / "evaluation.json")
        if not flags_data or not graph_data or not risks_data:
            raise JobNotReadyError(
                f"Persisted result artifacts for job '{job_id}' are incomplete.",
                status=status,
                error=job.get("error"),
            )

        project_meta = self.get_project(pid)
        return {
            "status": "analyzed",
            "job_id": job["job_id"],
            "project_id": pid,
            "project_name": project_meta["project_name"],
            "source_type": "uploaded" if is_uploaded else "sample",
            "source_dir": f"workspace://{pid}/source" if is_uploaded else "sample_app",
            "static_analysis_status": "Completed",
            "runtime_verification_status": (
                "Not Executed"
                if is_uploaded
                else ("Executed" if (data_dir / "test_results.json").is_file() else "Not Executed")
            ),
            "flags_discovered": int(flags_data.get("total", len(flags_data.get("flags", [])))),
            "flags": list(flags_data.get("flags", [])),
            "graph": {
                "nodes": len(graph_data.get("nodes", [])),
                "edges": len(graph_data.get("edges", [])),
                "shared_variables": len(graph_data.get("shared_variables", [])),
            },
            "risks": dict(risks_data.get("summary", {})),
            "warnings": list(flags_data.get("warnings", [])),
            "evaluation": eval_data,
        }

    @staticmethod
    def _format_job_response(
        job: dict[str, Any],
        *,
        deduplicated: bool = False,
    ) -> dict[str, Any]:
        return {
            "job_id": job["job_id"],
            "project_id": job["project_id"],
            "owner_id": job.get("owner_id"),
            "status": job["status"],
            "stage": job.get("stage"),
            "attempt": job["attempt"],
            "created_at": job["created_at"],
            "updated_at": job["updated_at"],
            "started_at": job.get("started_at"),
            "completed_at": job.get("completed_at"),
            "error": job.get("error"),
            "deduplicated": deduplicated,
            "status_url": f"/jobs/{job['job_id']}",
        }

    def ensure_execution_allowed(
        self,
        project_id: str | None,
        *,
        owner_id: str | None = None,
        require_owner_match: bool = False,
    ) -> None:
        pid = self.ensure_project_access(
            project_id,
            owner_id=owner_id,
            require_owner_match=require_owner_match,
        )
        if pid != SAMPLE_PROJECT_ID:
            self._resolve_uploaded_workspace(pid)
            raise ProjectExecutionForbiddenError(
                "Runtime test generation and execution are disabled for uploaded projects. "
                "FlagLens analyzes uploaded Python code strictly in static-analysis-only mode."
            )

    def cleanup_expired_workspaces(
        self,
        *,
        now: datetime | None = None,
        ttl_seconds: float | None = None,
    ) -> dict[str, Any]:
        """Safely expire stale uploaded workspaces without risking sample_app or active jobs."""
        with self._cleanup_lock:
            return self._cleanup_expired_workspaces_locked(now=now, ttl_seconds=ttl_seconds)

    def _cleanup_expired_workspaces_locked(
        self,
        *,
        now: datetime | None = None,
        ttl_seconds: float | None = None,
    ) -> dict[str, Any]:
        effective_ttl = (
            self.workspace_ttl_seconds if ttl_seconds is None else float(ttl_seconds)
        )
        if not math.isfinite(effective_ttl) or effective_ttl < 0:
            raise ValueError("ttl_seconds must be a finite non-negative number.")

        current_time = now if now is not None else datetime.now(timezone.utc)
        if current_time.tzinfo is None:
            current_time = current_time.replace(tzinfo=timezone.utc)

        summary: dict[str, Any] = {
            "checked": 0,
            "deleted": [],
            "skipped_active": [],
            "skipped_unexpired": [],
            "skipped_unsafe": [],
            "skipped_invalid_metadata": [],
            "errors": [],
            "ttl_seconds": effective_ttl,
        }

        if self.workspaces_root.is_symlink():
            logger.warning(
                "Skipping workspace cleanup because workspaces_root is a symlink: %s",
                self.workspaces_root,
            )
            summary["skipped_unsafe"].append("<workspaces_root>")
            return summary

        if not self.workspaces_root.exists() or not self.workspaces_root.is_dir():
            return summary

        with CrossProcessFileLock(self.workspaces_root / ".locks" / ".cleanup.lock"):
            return self._cleanup_scan_locked(
                current_time=current_time,
                effective_ttl=effective_ttl,
                summary=summary,
            )

    def _cleanup_scan_locked(
        self,
        *,
        current_time: datetime,
        effective_ttl: float,
        summary: dict[str, Any],
    ) -> dict[str, Any]:
        resolved_root = self.workspaces_root.resolve()
        protected_paths = {
            resolved_root,
            self.project_root.resolve(),
            self.sample_source_dir.resolve(),
            self.sample_data_dir.resolve(),
        }

        try:
            entries = sorted(os.scandir(self.workspaces_root), key=lambda e: e.name)
        except OSError as exc:
            logger.warning("Failed to list workspaces directory %s: %s", self.workspaces_root, exc)
            summary["errors"].append({"project_id": "<workspaces_root>", "error": str(exc)})
            return summary

        for entry in entries:
            name = entry.name
            if name in _RESERVED_WORKSPACE_DIRS:
                continue
            if entry.is_symlink():
                logger.warning("Skipping symlink workspace entry during cleanup: %s", name)
                summary["skipped_unsafe"].append(name)
                continue
            try:
                is_dir = entry.is_dir(follow_symlinks=False)
            except OSError as exc:
                logger.warning("Failed to inspect workspace entry %s: %s", name, exc)
                summary["errors"].append({"project_id": name, "error": str(exc)})
                continue
            if not is_dir:
                continue

            summary["checked"] += 1
            if name == SAMPLE_PROJECT_ID or not _SAFE_PROJECT_ID_RE.match(name):
                logger.warning("Skipping unsafe or non-upload directory in workspaces_root: %s", name)
                summary["skipped_unsafe"].append(name)
                continue

            entry_path = Path(entry.path)
            try:
                resolved_entry = entry_path.resolve()
            except OSError as exc:
                logger.warning("Could not resolve workspace path %s: %s", name, exc)
                summary["errors"].append({"project_id": name, "error": str(exc)})
                continue

            if (
                resolved_entry.parent != resolved_root
                or not resolved_entry.is_relative_to(resolved_root)
                or resolved_entry in protected_paths
            ):
                logger.warning("Skipping directory outside workspaces_root boundary: %s", name)
                summary["skipped_unsafe"].append(name)
                continue

            meta = self._read_verified_upload_metadata(entry_path, name)
            if meta is None:
                summary["skipped_invalid_metadata"].append(name)
                continue

            if meta.get("analysis_status") == "running":
                summary["skipped_active"].append(name)
                continue

            last_activity = _latest_activity_timestamp(meta)
            if last_activity is None:
                logger.warning(
                    "Skipping workspace %s cleanup because activity timestamps are missing or malformed.",
                    name,
                )
                summary["skipped_invalid_metadata"].append(name)
                continue

            age_seconds = (current_time - last_activity).total_seconds()
            is_expired = age_seconds >= effective_ttl if effective_ttl == 0 else age_seconds > effective_ttl
            if not is_expired:
                summary["skipped_unexpired"].append(name)
                continue

            with self._state_lock:
                if self._active_projects.get(name, 0) > 0 or name in self._deleting_projects:
                    summary["skipped_active"].append(name)
                    continue
                self._deleting_projects.add(name)

            ws_lock = self.lease_manager.lock_for_workspace(name, timeout_seconds=0.1)
            locked_ws = False
            try:
                locked_ws = ws_lock.acquire(blocking=False)
                if not locked_ws:
                    summary["skipped_active"].append(name)
                    continue
                if self.lease_manager.is_lease_active(name, now=current_time):
                    summary["skipped_active"].append(name)
                    continue
                if any(
                    job.get("status") in ACTIVE_JOB_STATES
                    for job in self.job_store.list_jobs(project_id=name)
                ):
                    summary["skipped_active"].append(name)
                    continue

                # Re-verify metadata right before deletion in case another worker started analysis.
                latest_meta = self._read_verified_upload_metadata(entry_path, name)
                if latest_meta is None:
                    summary["skipped_invalid_metadata"].append(name)
                    continue
                if latest_meta.get("analysis_status") == "running":
                    summary["skipped_active"].append(name)
                    continue

                _safe_delete_workspace_dir(entry_path, resolved_root)
                self.job_store.expire_jobs_for_project(name)
                logger.info(
                    "Expired and deleted uploaded workspace %s (age=%.1fs, ttl=%.1fs).",
                    name,
                    age_seconds,
                    effective_ttl,
                )
                summary["deleted"].append(name)
            except FileNotFoundError:
                # Another concurrent cleanup already removed this workspace.
                continue
            except (OSError, RuntimeError) as exc:
                logger.warning("Failed to delete expired workspace %s: %s", name, exc)
                summary["errors"].append({"project_id": name, "error": str(exc)})
            finally:
                if locked_ws:
                    ws_lock.release()
                with self._state_lock:
                    self._deleting_projects.discard(name)

        return summary

    def _run_opportunistic_cleanup(self) -> None:
        if not self._cleanup_lock.acquire(blocking=False):
            return
        try:
            self._cleanup_expired_workspaces_locked()
        except Exception as exc:  # pragma: no cover - defensive guard
            logger.exception("Unexpected error during opportunistic workspace cleanup: %s", exc)
        finally:
            self._cleanup_lock.release()

    def _acquire_project(self, project_id: str) -> None:
        if project_id == SAMPLE_PROJECT_ID:
            return
        with self._state_lock:
            if project_id in self._deleting_projects:
                raise ProjectNotFoundError(f"Project not found: {project_id}")
            self._active_projects[project_id] = self._active_projects.get(project_id, 0) + 1

    def _release_project(self, project_id: str) -> None:
        if project_id == SAMPLE_PROJECT_ID:
            return
        with self._state_lock:
            remaining = self._active_projects.get(project_id, 0) - 1
            if remaining <= 0:
                self._active_projects.pop(project_id, None)
            else:
                self._active_projects[project_id] = remaining

    def _read_verified_upload_metadata(
        self, workspace_dir: Path, expected_project_id: str
    ) -> dict[str, Any] | None:
        meta_path = workspace_dir / "metadata.json"
        if meta_path.is_symlink() or not meta_path.is_file():
            logger.warning(
                "Skipping workspace %s cleanup because metadata.json is missing or a symlink.",
                expected_project_id,
            )
            return None
        try:
            meta = json.loads(meta_path.read_text(encoding="utf-8"))
        except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
            logger.warning(
                "Skipping workspace %s cleanup due to unreadable/corrupted metadata.json: %s",
                expected_project_id,
                exc,
            )
            return None
        if (
            not isinstance(meta, dict)
            or meta.get("source_type") != "uploaded"
            or meta.get("project_id") != expected_project_id
        ):
            logger.warning(
                "Skipping directory %s cleanup because upload ownership metadata could not be verified.",
                expected_project_id,
            )
            return None
        return meta

    def _resolve_uploaded_workspace(self, project_id: str) -> Path:
        if not _SAFE_PROJECT_ID_RE.match(project_id) or project_id == SAMPLE_PROJECT_ID:
            raise ProjectNotFoundError(f"Invalid project ID: {project_id}")
        raw_dir = self.workspaces_root / project_id
        if raw_dir.is_symlink():
            raise ProjectNotFoundError(f"Invalid project workspace: {project_id}")
        workspace_dir = raw_dir.resolve()
        if (
            workspace_dir.parent != self.workspaces_root
            or not workspace_dir.is_relative_to(self.workspaces_root)
            or workspace_dir == self.workspaces_root
        ):
            raise ProjectNotFoundError(f"Invalid project ID: {project_id}")
        meta_path = workspace_dir / "metadata.json"
        if meta_path.is_symlink() or not meta_path.is_file():
            raise ProjectNotFoundError(f"Project not found: {project_id}")
        return workspace_dir

    def _load_metadata(self, workspace_dir: Path) -> dict[str, Any]:
        return json.loads((workspace_dir / "metadata.json").read_text(encoding="utf-8"))

    def _save_metadata(self, workspace_dir: Path, metadata: dict[str, Any]) -> None:
        (workspace_dir / "metadata.json").write_text(
            json.dumps(metadata, indent=2) + "\n", encoding="utf-8"
        )

    @staticmethod
    def _read_json_optional(path: Path) -> dict[str, Any] | None:
        if not path.is_file():
            return None
        try:
            return json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            return None


def _derive_project_name(
    requested: str | None, filename: str | None, fallback: str
) -> str:
    raw = (requested or "").strip()
    if not raw and filename:
        raw = Path(filename).stem.strip()
    cleaned = re.sub(r"[^A-Za-z0-9._ -]+", "_", raw).strip()
    return cleaned[:80] if cleaned else fallback


def _parse_iso_timestamp(value: Any) -> datetime | None:
    if not isinstance(value, str) or not value.strip():
        return None
    try:
        parsed = datetime.fromisoformat(value.strip())
    except ValueError:
        return None
    if parsed.tzinfo is None:
        return parsed.replace(tzinfo=timezone.utc)
    return parsed


def _latest_activity_timestamp(meta: dict[str, Any]) -> datetime | None:
    candidates = [
        ts
        for ts in (
            _parse_iso_timestamp(meta.get("analyzed_at")),
            _parse_iso_timestamp(meta.get("analysis_started_at")),
            _parse_iso_timestamp(meta.get("uploaded_at")),
        )
        if ts is not None
    ]
    return max(candidates) if candidates else None


def _safe_delete_workspace_dir(workspace_dir: Path, resolved_root: Path) -> None:
    """Validate absence of symlinks and delete workspace directory bottom-up."""
    if workspace_dir.is_symlink():
        raise RuntimeError(f"Refused symlinked workspace root entry: {workspace_dir}")
    resolved = workspace_dir.resolve()
    if resolved.parent != resolved_root or not resolved.is_relative_to(resolved_root):
        raise RuntimeError(f"Refused workspace outside workspaces_root: {workspace_dir}")

    dirs_to_remove: list[Path] = []
    files_to_remove: list[Path] = []
    stack: list[Path] = [resolved]
    while stack:
        current = stack.pop()
        if current.is_symlink():
            raise RuntimeError(f"Refused symlink inside workspace: {current}")
        dirs_to_remove.append(current)
        with os.scandir(current) as it:
            for item in it:
                if item.is_symlink():
                    raise RuntimeError(f"Refused symlink inside workspace: {item.path}")
                item_path = Path(item.path)
                if item.is_dir(follow_symlinks=False):
                    stack.append(item_path)
                else:
                    files_to_remove.append(item_path)

    for file_path in files_to_remove:
        try:
            file_path.unlink()
        except FileNotFoundError:
            continue

    for dir_path in sorted(dirs_to_remove, key=lambda p: len(p.parts), reverse=True):
        try:
            dir_path.rmdir()
        except FileNotFoundError:
            continue


def _now_iso() -> str:
    return datetime.now(timezone.utc).astimezone().isoformat(timespec="seconds")
