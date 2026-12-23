"""Durable file-backed job state machine for FlagLens Milestone 1."""

from __future__ import annotations

from datetime import datetime, timezone
import hmac
import json
import logging
import os
from pathlib import Path
import re
import secrets
from typing import Any
from uuid import uuid4

from app.projects.locks import CrossProcessFileLock

logger = logging.getLogger(__name__)

JOB_STATES = frozenset({"queued", "running", "succeeded", "failed", "cancelled", "expired"})
ACTIVE_JOB_STATES = frozenset({"queued", "running"})
TERMINAL_JOB_STATES = frozenset({"succeeded", "failed", "cancelled", "expired"})

ALLOWED_JOB_TRANSITIONS: dict[str, frozenset[str]] = {
    "queued": frozenset({"running", "failed", "cancelled", "expired"}),
    "running": frozenset({"succeeded", "failed", "cancelled", "queued", "expired"}),
    "succeeded": frozenset({"expired"}),
    "failed": frozenset({"expired"}),
    "cancelled": frozenset({"expired"}),
    "expired": frozenset(),
}

_SAFE_JOB_ID_RE = re.compile(r"^job_[A-Za-z0-9_-]{8,72}$")
_SAFE_PROJECT_ID_RE = re.compile(r"^[A-Za-z0-9_-]{1,80}$")
_SAFE_OWNER_ID_RE = re.compile(r"^[A-Za-z0-9_.-]{1,80}$")
_SAFE_IDEMPOTENCY_RE = re.compile(r"^[A-Za-z0-9._:-]{1,80}$")
_PATH_SCRUB_RE = re.compile(
    r"(?:[A-Za-z]:[/\\][^\s'\",;]+|\\\\[^\s'\",;]+|(?<!\w)/(?:app|tmp|var|home|Users|etc)/[^\s'\",;]+)"
)


class JobNotFoundError(FileNotFoundError):
    """Raised when a requested job record does not exist."""


class InvalidJobIdError(ValueError):
    """Raised when a supplied job_id or idempotency key fails validation."""


class InvalidJobTransitionError(ValueError):
    """Raised when an invalid state transition is requested."""


class CorruptedJobMetadataError(RuntimeError):
    """Raised when a job JSON manifest on disk fails integrity checks."""


class JobConflictError(ValueError):
    """Raised when expected job version conflicts with persisted state."""


class JobAccessDeniedError(PermissionError):
    """Raised when an authenticated user requests a job they do not own."""


def sanitize_job_error(
    code: str,
    message: str,
    *,
    retryable: bool = False,
) -> dict[str, Any]:
    """Build an API-safe error object stripped of filesystem paths."""
    safe_code = re.sub(r"[^A-Z0-9_]", "_", code.upper()).strip("_") or "JOB_ERROR"
    scrubbed = _PATH_SCRUB_RE.sub("<path>", str(message or "").strip())
    scrubbed = re.sub(r"\s+", " ", scrubbed)[:300] or "Analysis job failed."
    return {
        "code": safe_code[:64],
        "message": scrubbed,
        "retryable": bool(retryable),
    }


def _now_iso() -> str:
    return datetime.now(timezone.utc).astimezone().isoformat(timespec="seconds")


def validate_job_id(job_id: str) -> str:
    if not isinstance(job_id, str) or not _SAFE_JOB_ID_RE.match(job_id):
        raise InvalidJobIdError("Invalid job identifier.")
    if ".." in job_id or "/" in job_id or "\\" in job_id:
        raise InvalidJobIdError("Invalid job identifier.")
    return job_id


def validate_idempotency_key(key: str | None) -> str | None:
    if key is None:
        return None
    cleaned = key.strip()
    if not cleaned:
        return None
    if not _SAFE_IDEMPOTENCY_RE.match(cleaned) or ".." in cleaned:
        raise InvalidJobIdError("Invalid idempotency key.")
    return cleaned


class JobStore:
    """Cross-process file-locked durable store for analysis job manifests (zero global state)."""

    def __init__(self, jobs_dir: Path) -> None:
        raw_dir = Path(jobs_dir)
        if raw_dir.is_symlink():
            raise ValueError("jobs_dir must not be a symbolic link.")
        self.jobs_dir = raw_dir.resolve()

    def _index_lock(self) -> CrossProcessFileLock:
        return CrossProcessFileLock(self.jobs_dir / ".jobs_index.lock")

    def _job_lock(self, job_id: str) -> CrossProcessFileLock:
        return CrossProcessFileLock(self.jobs_dir / f".{job_id}.lock")

    def create_job(
        self,
        project_id: str,
        *,
        owner_id: str | None = None,
        idempotency_key: str | None = None,
        deduplicate_active: bool = True,
    ) -> tuple[dict[str, Any], bool]:
        """Persist a new queued job atomically, or return an existing active/idempotent match."""
        if not isinstance(project_id, str) or not _SAFE_PROJECT_ID_RE.match(project_id):
            raise ValueError("Invalid project identifier.")
        if owner_id is not None and (not isinstance(owner_id, str) or not _SAFE_OWNER_ID_RE.match(owner_id)):
            raise ValueError("Invalid owner identifier.")
        cleaned_key = validate_idempotency_key(idempotency_key)

        with self._index_lock():
            self._ensure_jobs_dir()
            existing = self._find_matching_job_locked(
                project_id=project_id,
                owner_id=owner_id,
                idempotency_key=cleaned_key,
                deduplicate_active=deduplicate_active,
            )
            if existing is not None:
                return existing, False

            stamp = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
            job_id = f"job_{stamp}_{secrets.token_hex(6)}"
            now = _now_iso()
            record: dict[str, Any] = {
                "schema_version": "1.1",
                "job_id": job_id,
                "project_id": project_id,
                "owner_id": owner_id,
                "status": "queued",
                "stage": "queued",
                "attempt": 0,
                "version": 1,
                "idempotency_key": cleaned_key,
                "created_at": now,
                "updated_at": now,
                "started_at": None,
                "completed_at": None,
                "error": None,
            }
            target_path = self._resolve_job_path(job_id)
            with self._job_lock(job_id):
                self._atomic_write_json(target_path, record)
            return dict(record), True

    def delete_unsubmitted_job(self, job_id: str) -> bool:
        """Roll back a freshly created queued job if durable queue enqueue fails."""
        validated_id = validate_job_id(job_id)
        with self._index_lock(), self._job_lock(validated_id):
            if not self.jobs_dir.exists() or self.jobs_dir.is_symlink():
                return False
            target_path = self._resolve_job_path(validated_id)
            try:
                current = self._read_job_locked(validated_id)
            except (JobNotFoundError, CorruptedJobMetadataError, InvalidJobIdError):
                return False
            if current["status"] != "queued" or current["attempt"] != 0:
                return False
            try:
                target_path.unlink()
                return True
            except FileNotFoundError:
                return False

    def get_job(
        self,
        job_id: str,
        *,
        expected_project_id: str | None = None,
        expected_owner_id: str | None = None,
        require_owner_match: bool = False,
    ) -> dict[str, Any]:
        """Load a single job manifest safely from disk with optional owner authorization."""
        validated_id = validate_job_id(job_id)
        with self._job_lock(validated_id):
            record = self._read_job_locked(validated_id)
        if require_owner_match:
            record_owner = record.get("owner_id")
            if (
                not isinstance(record_owner, str)
                or not record_owner
                or not isinstance(expected_owner_id, str)
                or not expected_owner_id
                or not hmac.compare_digest(record_owner, expected_owner_id)
            ):
                raise JobAccessDeniedError("You do not have permission to access this analysis job.")
        elif expected_owner_id is not None and record.get("owner_id") != expected_owner_id:
            raise JobAccessDeniedError("You do not have permission to access this analysis job.")
        if expected_project_id is not None and record["project_id"] != expected_project_id:
            raise JobNotFoundError(f"Job not found: {validated_id}")
        return record

    def list_jobs(
        self,
        *,
        project_id: str | None = None,
        owner_id: str | None = None,
    ) -> list[dict[str, Any]]:
        """List valid persisted jobs, optionally filtered by project_id and owner_id."""
        with self._index_lock():
            if not self.jobs_dir.exists() or self.jobs_dir.is_symlink() or not self.jobs_dir.is_dir():
                return []
            items: list[dict[str, Any]] = []
            for entry in self._iter_job_ids_locked():
                try:
                    record = self._read_job_locked(entry)
                except (CorruptedJobMetadataError, JobNotFoundError, InvalidJobIdError):
                    continue
                if project_id is not None and record["project_id"] != project_id:
                    continue
                if owner_id is not None and record.get("owner_id") != owner_id:
                    continue
                items.append(record)
            items.sort(key=lambda item: (item["created_at"], item["job_id"]), reverse=True)
            return items

    def migrate_legacy_ownership(
        self,
        *,
        target_owner_id: str,
        dry_run: bool = True,
    ) -> dict[str, Any]:
        """Explicit admin migration assigning an owner_id to legacy unowned job manifests."""
        if not isinstance(target_owner_id, str) or not _SAFE_OWNER_ID_RE.match(target_owner_id):
            raise ValueError("Invalid target_owner_id.")
        migrated: list[str] = []
        skipped_owned: list[str] = []
        with self._index_lock():
            if not self.jobs_dir.exists() or self.jobs_dir.is_symlink() or not self.jobs_dir.is_dir():
                return {"migrated": migrated, "skipped_owned": skipped_owned, "dry_run": dry_run}
            for entry_id in self._iter_job_ids_locked():
                with self._job_lock(entry_id):
                    try:
                        current = self._read_job_locked(entry_id)
                    except (CorruptedJobMetadataError, JobNotFoundError, InvalidJobIdError):
                        continue
                    if current.get("owner_id"):
                        skipped_owned.append(entry_id)
                        continue
                    if not dry_run:
                        updated = dict(current)
                        updated["owner_id"] = target_owner_id
                        updated["schema_version"] = "1.1"
                        updated["updated_at"] = _now_iso()
                        self._atomic_write_json(self._resolve_job_path(entry_id), updated)
                    migrated.append(entry_id)
        return {"migrated": migrated, "skipped_owned": skipped_owned, "dry_run": dry_run}

    def transition_job(
        self,
        job_id: str,
        new_state: str,
        *,
        stage: str | None = None,
        error: dict[str, Any] | None = None,
        expected_version: int | None = None,
    ) -> dict[str, Any]:
        """Atomically transition a persisted job across processes following ALLOWED_JOB_TRANSITIONS."""
        validated_id = validate_job_id(job_id)
        if new_state not in JOB_STATES:
            raise InvalidJobTransitionError(f"Unsupported job state: {new_state!r}")

        with self._job_lock(validated_id):
            current = self._read_job_locked(validated_id)
            if expected_version is not None and current["version"] != expected_version:
                raise JobConflictError(
                    f"Version mismatch for job {validated_id}: expected {expected_version}, found {current['version']}"
                )
            old_state = current["status"]
            allowed = ALLOWED_JOB_TRANSITIONS.get(old_state, frozenset())
            if new_state not in allowed:
                raise InvalidJobTransitionError(
                    f"Invalid job state transition: {old_state} -> {new_state}"
                )

            now = _now_iso()
            updated = dict(current)
            updated["status"] = new_state
            updated["updated_at"] = now
            updated["version"] = int(current["version"]) + 1
            if stage is not None:
                updated["stage"] = str(stage)[:64]
            elif new_state in TERMINAL_JOB_STATES or new_state == "running":
                updated["stage"] = new_state

            if new_state == "running":
                updated["attempt"] = int(current["attempt"]) + 1
                updated["started_at"] = current.get("started_at") or now
                updated["error"] = None
            elif new_state == "queued":
                updated["error"] = (
                    sanitize_job_error(
                        error.get("code", "RETRY_QUEUED"),
                        error.get("message", "Job re-queued."),
                        retryable=True,
                    )
                    if isinstance(error, dict)
                    else None
                )
            elif new_state in TERMINAL_JOB_STATES:
                updated["completed_at"] = current.get("completed_at") or now
                if error is not None:
                    updated["error"] = sanitize_job_error(
                        str(error.get("code", f"JOB_{new_state.upper()}")),
                        str(error.get("message", f"Job transitioned to {new_state}.")),
                        retryable=bool(error.get("retryable", False)),
                    )

            target_path = self._resolve_job_path(validated_id)
            self._atomic_write_json(target_path, updated)
            return dict(updated)

    def expire_jobs_for_project(self, project_id: str) -> list[str]:
        """Transition all non-expired jobs for a project to 'expired'."""
        if not isinstance(project_id, str) or not _SAFE_PROJECT_ID_RE.match(project_id):
            return []
        expired_ids: list[str] = []
        with self._index_lock():
            if not self.jobs_dir.exists() or self.jobs_dir.is_symlink() or not self.jobs_dir.is_dir():
                return []
            for entry_id in self._iter_job_ids_locked():
                with self._job_lock(entry_id):
                    try:
                        current = self._read_job_locked(entry_id)
                    except (CorruptedJobMetadataError, JobNotFoundError, InvalidJobIdError):
                        continue
                    if current["project_id"] != project_id or current["status"] == "expired":
                        continue
                    if "expired" not in ALLOWED_JOB_TRANSITIONS.get(current["status"], frozenset()):
                        continue
                    now = _now_iso()
                    updated = dict(current)
                    updated["status"] = "expired"
                    updated["stage"] = "expired"
                    updated["updated_at"] = now
                    updated["completed_at"] = current.get("completed_at") or now
                    updated["version"] = int(current["version"]) + 1
                    if updated.get("error") is None:
                        updated["error"] = sanitize_job_error(
                            "WORKSPACE_EXPIRED",
                            "Associated project workspace expired past retention TTL.",
                            retryable=False,
                        )
                    self._atomic_write_json(self._resolve_job_path(entry_id), updated)
                    expired_ids.append(entry_id)
        return expired_ids

    def _ensure_jobs_dir(self) -> None:
        if self.jobs_dir.is_symlink():
            raise ValueError("jobs_dir must not be a symbolic link.")
        self.jobs_dir.mkdir(parents=True, exist_ok=True)

    def _resolve_job_path(self, job_id: str) -> Path:
        raw_path = self.jobs_dir / f"{job_id}.json"
        if raw_path.is_symlink():
            raise CorruptedJobMetadataError("Job metadata path must not be a symlink.")
        resolved = raw_path.resolve()
        if resolved.parent != self.jobs_dir or not resolved.is_relative_to(self.jobs_dir):
            raise InvalidJobIdError("Invalid job path outside jobs_dir.")
        return resolved

    def _iter_job_ids_locked(self) -> list[str]:
        ids: list[str] = []
        try:
            entries = sorted(os.scandir(self.jobs_dir), key=lambda e: e.name)
        except OSError:
            return ids
        for entry in entries:
            if entry.is_symlink() or not entry.name.endswith(".json") or entry.name.startswith("."):
                continue
            try:
                if not entry.is_file(follow_symlinks=False):
                    continue
            except OSError:
                continue
            candidate_id = entry.name[:-5]
            if _SAFE_JOB_ID_RE.match(candidate_id):
                ids.append(candidate_id)
        return ids

    def _read_job_locked(self, job_id: str) -> dict[str, Any]:
        if not self.jobs_dir.exists() or self.jobs_dir.is_symlink():
            raise JobNotFoundError(f"Job not found: {job_id}")
        raw_path = self.jobs_dir / f"{job_id}.json"
        if raw_path.is_symlink():
            logger.warning("Refused symlinked job manifest for %s.", job_id)
            raise CorruptedJobMetadataError("Job metadata is invalid.")
        if not raw_path.exists():
            raise JobNotFoundError(f"Job not found: {job_id}")
        if not raw_path.is_file():
            raise CorruptedJobMetadataError("Job metadata entry is not a regular file.")
        resolved = raw_path.resolve()
        if resolved.parent != self.jobs_dir or not resolved.is_relative_to(self.jobs_dir):
            raise InvalidJobIdError("Invalid job identifier.")

        try:
            raw_text = resolved.read_text(encoding="utf-8")
            payload = json.loads(raw_text)
        except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
            logger.warning("Corrupted job manifest for %s: %s", job_id, exc)
            raise CorruptedJobMetadataError("Job metadata is corrupted or unreadable.") from exc

        if not _is_valid_job_record(payload, expected_job_id=job_id):
            logger.warning("Schema-invalid job manifest for %s.", job_id)
            raise CorruptedJobMetadataError("Job metadata failed integrity validation.")
        return dict(payload)

    def _find_matching_job_locked(
        self,
        *,
        project_id: str,
        owner_id: str | None,
        idempotency_key: str | None,
        deduplicate_active: bool,
    ) -> dict[str, Any] | None:
        idempotent_match: dict[str, Any] | None = None
        active_match: dict[str, Any] | None = None
        for entry_id in self._iter_job_ids_locked():
            try:
                record = self._read_job_locked(entry_id)
            except (CorruptedJobMetadataError, JobNotFoundError, InvalidJobIdError):
                continue
            if record["project_id"] != project_id or record.get("owner_id") != owner_id:
                continue
            if (
                idempotency_key is not None
                and record.get("idempotency_key") == idempotency_key
                and record["status"] != "expired"
            ):
                idempotent_match = record
            if deduplicate_active and record["status"] in ACTIVE_JOB_STATES:
                active_match = record
        return idempotent_match or active_match

    def _atomic_write_json(self, target_path: Path, payload: dict[str, Any]) -> None:
        self._ensure_jobs_dir()
        tmp_name = f".{target_path.stem}.{uuid4().hex[:8]}.tmp"
        tmp_path = self.jobs_dir / tmp_name
        serialized = json.dumps(payload, indent=2) + "\n"
        try:
            with open(tmp_path, "w", encoding="utf-8") as handle:
                handle.write(serialized)
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(tmp_path, target_path)
        finally:
            if tmp_path.exists():
                try:
                    tmp_path.unlink()
                except OSError:
                    pass


def _is_valid_job_record(payload: Any, *, expected_job_id: str) -> bool:
    if not isinstance(payload, dict):
        return False
    required_str = ("job_id", "project_id", "status", "created_at", "updated_at")
    for field in required_str:
        val = payload.get(field)
        if not isinstance(val, str) or not val.strip():
            return False
    if payload["job_id"] != expected_job_id:
        return False
    if not _SAFE_PROJECT_ID_RE.match(payload["project_id"]):
        return False
    if payload["status"] not in JOB_STATES:
        return False
    owner_id = payload.get("owner_id")
    if owner_id is not None and (not isinstance(owner_id, str) or not _SAFE_OWNER_ID_RE.match(owner_id)):
        return False
    attempt = payload.get("attempt")
    version = payload.get("version")
    if isinstance(attempt, bool) or not isinstance(attempt, int) or attempt < 0:
        return False
    if isinstance(version, bool) or not isinstance(version, int) or version < 1:
        return False
    error = payload.get("error")
    if error is not None:
        if not isinstance(error, dict):
            return False
        if not isinstance(error.get("code"), str) or not isinstance(error.get("message"), str):
            return False
    return True
