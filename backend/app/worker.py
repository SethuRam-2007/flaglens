"""Isolated single-worker Redis consumer executing FlagLens static analysis jobs."""

from __future__ import annotations

import argparse
import hmac
import json
import logging
import os
from pathlib import Path
import signal
import subprocess
import sys
import threading
import time
from typing import Any

BACKEND_DIR = Path(__file__).resolve().parents[1]
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from app.projects.jobs import (  # noqa: E402
    CorruptedJobMetadataError,
    InvalidJobIdError,
    InvalidJobTransitionError,
    JobNotFoundError,
    sanitize_job_error,
    validate_job_id,
)
from app.projects.leases import WorkspaceLeaseError, WorkspaceLeaseManager  # noqa: E402
from app.projects.manager import (  # noqa: E402
    ProjectManager,
    ProjectNotFoundError,
    SAMPLE_PROJECT_ID,
    default_workspaces_root,
)
from app.projects.queue import QueueUnavailableError, RedisAnalysisQueue  # noqa: E402

logger = logging.getLogger(__name__)

DEFAULT_JOB_TIMEOUT_SECONDS = 120.0


def default_job_timeout_seconds() -> float:
    raw = os.environ.get("FLAGLENS_JOB_TIMEOUT_SECONDS", "").strip()
    if raw:
        try:
            val = float(raw)
            if val > 0:
                return val
        except ValueError:
            logger.warning("Invalid FLAGLENS_JOB_TIMEOUT_SECONDS=%r; using %.0fs.", raw, DEFAULT_JOB_TIMEOUT_SECONDS)
    return DEFAULT_JOB_TIMEOUT_SECONDS


class AnalysisWorker:
    """Single-worker Redis consumer running static analysis in bounded child subprocesses."""

    def __init__(
        self,
        project_root: Path | None = None,
        workspaces_root: Path | None = None,
        *,
        job_queue: Any = None,
        job_timeout_seconds: float | None = None,
        lease_ttl_seconds: float = 60.0,
    ) -> None:
        self.project_root = (
            Path(project_root).resolve()
            if project_root is not None
            else Path(__file__).resolve().parents[2]
        )
        ws_root = (
            Path(workspaces_root).resolve()
            if workspaces_root is not None
            else default_workspaces_root().resolve()
        )
        self.job_queue = job_queue if job_queue is not None else RedisAnalysisQueue()
        self.job_timeout_seconds = (
            float(job_timeout_seconds)
            if job_timeout_seconds is not None
            else default_job_timeout_seconds()
        )
        self.manager = ProjectManager(
            project_root=self.project_root,
            workspaces_root=ws_root,
            job_queue=self.job_queue,
        )
        redis_client = getattr(self.job_queue, "client", None)
        self.lease_manager = WorkspaceLeaseManager(
            self.manager.workspaces_root,
            lease_ttl_seconds=lease_ttl_seconds,
            redis_client=redis_client,
        )
        self._stop_event = threading.Event()

    def stop(self) -> None:
        self._stop_event.set()

    def reclaim_orphaned_jobs(self) -> list[str]:
        """Handle jobs left in Redis processing list after an unexpected single-worker exit."""
        reclaimed: list[str] = []
        try:
            in_flight = self.job_queue.list_processing()
        except QueueUnavailableError:
            return reclaimed

        for job_id in in_flight:
            try:
                validate_job_id(job_id)
                job = self.manager.job_store.get_job(job_id)
            except (InvalidJobIdError, JobNotFoundError, CorruptedJobMetadataError):
                try:
                    self.job_queue.ack(job_id)
                except QueueUnavailableError:
                    pass
                continue

            if job["status"] == "running":
                pid = job["project_id"]
                if pid != SAMPLE_PROJECT_ID and self.lease_manager.is_lease_active(pid):
                    continue
                try:
                    self.manager.job_store.transition_job(
                        job_id,
                        "failed",
                        stage="failed",
                        error={
                            "code": "WORKER_INTERRUPTED",
                            "message": "Analysis worker exited unexpectedly before completion.",
                            "retryable": False,
                        },
                    )
                    self._mark_workspace_failed(pid, "Analysis worker exited unexpectedly.")
                    reclaimed.append(job_id)
                except InvalidJobTransitionError:
                    pass
            try:
                self.job_queue.ack(job_id)
            except QueueUnavailableError:
                pass
        return reclaimed

    def run_once(self, *, timeout_seconds: float = 1.0) -> str | None:
        """Pop and process at most one queued job from Redis."""
        job_id = self.job_queue.dequeue(timeout_seconds=timeout_seconds)
        if not job_id:
            return None
        self.process_job(job_id)
        return job_id

    def run_forever(self, *, poll_timeout_seconds: float = 1.0) -> None:
        logger.info("FlagLens analysis worker started (workspaces=%s).", self.manager.workspaces_root)
        self.reclaim_orphaned_jobs()
        while not self._stop_event.is_set():
            try:
                self.run_once(timeout_seconds=poll_timeout_seconds)
            except QueueUnavailableError as exc:
                logger.warning("Redis unavailable in worker loop: %s", exc)
                self._stop_event.wait(2.0)
            except Exception as exc:  # pragma: no cover - defensive loop protection
                logger.exception("Unexpected worker loop error: %s", exc)
                self._stop_event.wait(1.0)

    def process_job(self, job_id: str) -> dict[str, Any] | None:
        """Execute one queued analysis job safely inside a bounded child subprocess."""
        try:
            validated_id = validate_job_id(job_id)
        except InvalidJobIdError:
            logger.warning("Discarding invalid job ID from queue: %r", job_id)
            self._safe_ack(job_id)
            return None

        try:
            job = self.manager.job_store.get_job(validated_id)
        except (JobNotFoundError, CorruptedJobMetadataError) as exc:
            logger.warning("Cannot process job %s: %s", validated_id, exc)
            self._safe_ack(validated_id)
            return None

        if job["status"] != "queued":
            logger.info("Skipping duplicate/non-queued job %s (status=%s).", validated_id, job["status"])
            self._safe_ack(validated_id)
            return job

        pid = job["project_id"]
        if not self._workspace_ready(pid):
            logger.warning("Workspace unavailable for queued job %s (project=%s).", validated_id, pid)
            try:
                updated = self.manager.job_store.transition_job(
                    validated_id,
                    "expired",
                    stage="expired",
                    error={
                        "code": "WORKSPACE_EXPIRED",
                        "message": "Project workspace no longer exists or expired before analysis.",
                        "retryable": False,
                    },
                )
            except InvalidJobTransitionError:
                updated = self.manager.job_store.get_job(validated_id)
            self._safe_ack(validated_id)
            return updated

        if pid != SAMPLE_PROJECT_ID and not self._verify_ownership_match(pid, job.get("owner_id")):
            logger.warning(
                "Ownership mismatch for queued job %s (project=%s).",
                validated_id,
                pid,
            )
            try:
                updated = self.manager.job_store.transition_job(
                    validated_id,
                    "failed",
                    stage="failed",
                    error={
                        "code": "OWNERSHIP_MISMATCH",
                        "message": "Workspace ownership does not match job owner.",
                        "retryable": False,
                    },
                )
            except InvalidJobTransitionError:
                updated = self.manager.job_store.get_job(validated_id)
            self._safe_ack(validated_id)
            return updated

        lease_info: dict[str, Any] | None = None
        if pid != SAMPLE_PROJECT_ID:
            try:
                lease_info = self.lease_manager.acquire_lease(pid, validated_id)
            except WorkspaceLeaseError as exc:
                logger.warning("Could not acquire workspace lease for %s (%s): %s", validated_id, pid, exc)
                self._safe_ack(validated_id)
                return None

        try:
            try:
                running_job = self.manager.job_store.transition_job(
                    validated_id,
                    "running",
                    stage="analyzing",
                )
            except InvalidJobTransitionError:
                logger.info("Concurrent transition prevented duplicate execution for job %s.", validated_id)
                self._safe_ack(validated_id)
                return self.manager.job_store.get_job(validated_id)

            ok, err_code, err_msg = self._run_with_heartbeat(
                pid=pid,
                job_id=validated_id,
                lease_info=lease_info,
            )
            if ok and self._verify_outputs_exist(pid, job_id=validated_id):
                final_job = self.manager.job_store.transition_job(
                    validated_id,
                    "succeeded",
                    stage="completed",
                )
            else:
                code = err_code or "ANALYSIS_INCOMPLETE"
                msg = err_msg or "Static analysis did not produce complete result artifacts."
                self._mark_workspace_failed(pid, msg)
                final_job = self.manager.job_store.transition_job(
                    validated_id,
                    "failed",
                    stage="failed",
                    error={"code": code, "message": msg, "retryable": False},
                )
            self._safe_ack(validated_id)
            return final_job
        finally:
            if lease_info is not None:
                self.lease_manager.release_lease(pid, validated_id, lease_info["owner_id"])

    def _workspace_ready(self, project_id: str) -> bool:
        if project_id == SAMPLE_PROJECT_ID:
            return self.manager.sample_source_dir.is_dir()
        try:
            ws_dir = self.manager._resolve_uploaded_workspace(project_id)
            return self.manager._read_verified_upload_metadata(ws_dir, project_id) is not None
        except ProjectNotFoundError:
            return False

    def _verify_ownership_match(self, project_id: str, job_owner: Any) -> bool:
        try:
            ws_dir = self.manager._resolve_uploaded_workspace(project_id)
        except ProjectNotFoundError:
            return False
        meta = self.manager._read_verified_upload_metadata(ws_dir, project_id)
        if meta is None:
            return False
        meta_owner = meta.get("owner_id")
        if (
            not isinstance(job_owner, str)
            or not job_owner
            or not isinstance(meta_owner, str)
            or not meta_owner
        ):
            return False
        return hmac.compare_digest(job_owner, meta_owner)

    def _verify_outputs_exist(self, project_id: str, *, job_id: str | None = None) -> bool:
        _pid, _src, data_dir, is_up = self.manager.resolve_dirs(project_id)
        if not is_up and job_id is not None:
            sample_job_dir = self.manager.sample_job_data_dir(job_id)
            if sample_job_dir.is_dir():
                data_dir = sample_job_dir
        for name in ("flags.json", "graph.json", "risks.json", "explanations.json"):
            p = data_dir / name
            if not p.is_file():
                return False
            try:
                json.loads(p.read_text(encoding="utf-8"))
            except (OSError, UnicodeDecodeError, json.JSONDecodeError):
                return False
        return True

    def _mark_workspace_failed(self, project_id: str, message: str) -> None:
        if project_id == SAMPLE_PROJECT_ID:
            return
        try:
            ws_dir = self.manager._resolve_uploaded_workspace(project_id)
        except ProjectNotFoundError:
            return
        safe_err = sanitize_job_error("ANALYSIS_FAILED", message)["message"]
        with self.lease_manager.lock_for_workspace(project_id):
            meta = self.manager._read_verified_upload_metadata(ws_dir, project_id)
            if meta is None:
                return
            meta["analysis_status"] = "failed"
            meta["static_analysis_status"] = "Failed"
            meta["analysis_error"] = safe_err
            self.manager._save_metadata(ws_dir, meta)

    def _run_with_heartbeat(
        self,
        *,
        pid: str,
        job_id: str,
        lease_info: dict[str, Any] | None,
    ) -> tuple[bool, str | None, str | None]:
        stop_hb = threading.Event()
        hb_interval = min(10.0, max(1.0, self.lease_manager.lease_ttl_seconds / 3.0))

        def _hb_loop() -> None:
            while not stop_hb.wait(hb_interval):
                if lease_info is not None:
                    self.lease_manager.renew_lease(pid, job_id, lease_info["owner_id"])

        hb_thread = threading.Thread(target=_hb_loop, daemon=True)
        hb_thread.start()
        try:
            return self._execute_subprocess(pid, job_id=job_id)
        finally:
            stop_hb.set()
            hb_thread.join(timeout=2.0)

    def _execute_subprocess(
        self,
        project_id: str,
        *,
        job_id: str | None = None,
    ) -> tuple[bool, str | None, str | None]:
        cmd = [
            sys.executable,
            "-m",
            "app.worker",
            "--run-job-task",
            "--project-root",
            str(self.manager.project_root),
            "--workspaces-root",
            str(self.manager.workspaces_root),
            "--project-id",
            project_id,
        ]
        if job_id is not None:
            cmd.extend(["--job-id", job_id])
        env = dict(os.environ)
        existing_pp = env.get("PYTHONPATH", "")
        env["PYTHONPATH"] = f"{BACKEND_DIR}{os.pathsep}{existing_pp}" if existing_pp else str(BACKEND_DIR)

        try:
            proc = subprocess.run(
                cmd,
                cwd=str(self.manager.project_root),
                env=env,
                capture_output=True,
                text=True,
                timeout=self.job_timeout_seconds,
                check=False,
            )
        except subprocess.TimeoutExpired:
            return (
                False,
                "ANALYSIS_TIMEOUT",
                f"Static analysis exceeded the {int(self.job_timeout_seconds)}s execution timeout.",
            )
        except OSError as exc:
            return False, "WORKER_EXEC_ERROR", f"Worker failed to start analysis subprocess: {exc}"

        if proc.returncode != 0:
            err_tail = (proc.stderr or proc.stdout or "").strip().splitlines()[-1:]
            detail = err_tail[0] if err_tail else f"Subprocess exited with code {proc.returncode}."
            return False, "ANALYSIS_FAILED", detail
        return True, None, None

    def _safe_ack(self, job_id: str) -> None:
        try:
            self.job_queue.ack(job_id)
        except QueueUnavailableError as exc:
            logger.warning("Failed to acknowledge job %s: %s", job_id, exc)


def _run_isolated_analysis_task(
    *,
    project_root: Path,
    workspaces_root: Path,
    project_id: str,
    job_id: str | None = None,
) -> int:
    mgr = ProjectManager(project_root=project_root, workspaces_root=workspaces_root)
    data_override = (
        mgr.sample_job_data_dir(job_id)
        if project_id == SAMPLE_PROJECT_ID and job_id is not None
        else None
    )
    mgr.analyze_project(project_id=project_id, data_dir_override=data_override)
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="FlagLens isolated static-analysis worker")
    parser.add_argument("--run-job-task", action="store_true", help="Internal isolated analysis task mode")
    parser.add_argument("--once", action="store_true", help="Process at most one queued job and exit")
    parser.add_argument("--project-root", type=Path, default=None)
    parser.add_argument("--workspaces-root", type=Path, default=None)
    parser.add_argument("--project-id", type=str, default=None)
    parser.add_argument("--job-id", type=str, default=None)
    args = parser.parse_args(argv)

    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
    )

    if args.run_job_task:
        if not args.project_root or not args.workspaces_root or not args.project_id:
            return 2
        return _run_isolated_analysis_task(
            project_root=args.project_root,
            workspaces_root=args.workspaces_root,
            project_id=args.project_id,
            job_id=args.job_id,
        )

    worker = AnalysisWorker(
        project_root=args.project_root,
        workspaces_root=args.workspaces_root,
    )

    def _handle_sig(_signum: int, _frame: Any) -> None:
        worker.stop()

    signal.signal(signal.SIGINT, _handle_sig)
    if hasattr(signal, "SIGTERM"):
        signal.signal(signal.SIGTERM, _handle_sig)

    if args.once:
        worker.reclaim_orphaned_jobs()
        worker.run_once(timeout_seconds=1.0)
        return 0

    worker.run_forever()
    return 0


if __name__ == "__main__":
    sys.exit(main())
