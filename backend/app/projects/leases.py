"""Durable cross-process workspace leases for safe TTL cleanup protection."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import json
import logging
import os
from pathlib import Path
from typing import Any
from uuid import uuid4

from app.projects.locks import CrossProcessFileLock

logger = logging.getLogger(__name__)

DEFAULT_LEASE_TTL_SECONDS = 60.0
LEASE_FILENAME = ".lease.json"


def _now_utc() -> datetime:
    return datetime.now(timezone.utc)


def _parse_ts(value: Any) -> datetime | None:
    if not isinstance(value, str) or not value.strip():
        return None
    try:
        dt = datetime.fromisoformat(value.strip())
    except ValueError:
        return None
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt


class WorkspaceLeaseError(RuntimeError):
    """Raised when an active workspace lease cannot be acquired cleanly."""


class WorkspaceLeaseManager:
    """Coordinate active worker leases across processes via file locks, .lease.json, and optional Redis."""

    def __init__(
        self,
        workspaces_root: Path,
        *,
        lease_ttl_seconds: float = DEFAULT_LEASE_TTL_SECONDS,
        redis_client: Any = None,
    ) -> None:
        self.workspaces_root = Path(workspaces_root).resolve()
        self.locks_dir = self.workspaces_root / ".locks"
        self.lease_ttl_seconds = max(5.0, float(lease_ttl_seconds))
        self.redis_client = redis_client

    def lock_for_workspace(self, project_id: str, *, timeout_seconds: float = 10.0) -> CrossProcessFileLock:
        return CrossProcessFileLock(
            self.locks_dir / f"{project_id}.lock",
            timeout_seconds=timeout_seconds,
        )

    @staticmethod
    def _redis_key(project_id: str) -> str:
        return f"flaglens:lease:workspace:{project_id}"

    def acquire_lease(
        self,
        project_id: str,
        job_id: str,
        *,
        owner_id: str | None = None,
    ) -> dict[str, Any]:
        """Acquire a renewable cross-process lease on a workspace directory."""
        holder = owner_id or f"worker:{os.getpid()}:{uuid4().hex[:8]}"
        workspace_dir = (self.workspaces_root / project_id).resolve()
        if workspace_dir.parent != self.workspaces_root or not workspace_dir.is_dir():
            raise WorkspaceLeaseError(f"Workspace not found for lease: {project_id}")

        lease_path = workspace_dir / LEASE_FILENAME
        if lease_path.is_symlink():
            raise WorkspaceLeaseError("Refused symlinked workspace lease file.")

        now = _now_utc()
        expires_at = now + timedelta(seconds=self.lease_ttl_seconds)
        payload: dict[str, Any] = {
            "project_id": project_id,
            "job_id": job_id,
            "owner_id": holder,
            "pid": os.getpid(),
            "acquired_at": now.isoformat(timespec="seconds"),
            "heartbeat_at": now.isoformat(timespec="seconds"),
            "lease_expires_at": expires_at.isoformat(timespec="seconds"),
        }

        with self.lock_for_workspace(project_id):
            existing = self._read_lease_unlocked(lease_path)
            if existing is not None:
                exp = _parse_ts(existing.get("lease_expires_at"))
                if exp is not None and exp > now and existing.get("job_id") != job_id:
                    raise WorkspaceLeaseError(
                        f"Workspace {project_id} is currently leased by job {existing.get('job_id')}."
                    )

            if self.redis_client is not None:
                ttl_ms = int(self.lease_ttl_seconds * 1000)
                key = self._redis_key(project_id)
                acquired = self.redis_client.set(key, f"{holder}:{job_id}", nx=True, px=ttl_ms)
                if not acquired:
                    current_val = self.redis_client.get(key)
                    if current_val != f"{holder}:{job_id}":
                        raise WorkspaceLeaseError(f"Workspace {project_id} Redis lease is already held.")

            self._atomic_write_json(lease_path, payload)
        return payload

    def renew_lease(self, project_id: str, job_id: str, owner_id: str) -> dict[str, Any] | None:
        workspace_dir = (self.workspaces_root / project_id).resolve()
        lease_path = workspace_dir / LEASE_FILENAME
        if not workspace_dir.is_dir() or lease_path.is_symlink():
            return None

        now = _now_utc()
        expires_at = now + timedelta(seconds=self.lease_ttl_seconds)
        with self.lock_for_workspace(project_id):
            existing = self._read_lease_unlocked(lease_path)
            if not existing or existing.get("job_id") != job_id or existing.get("owner_id") != owner_id:
                return None
            updated = dict(existing)
            updated["heartbeat_at"] = now.isoformat(timespec="seconds")
            updated["lease_expires_at"] = expires_at.isoformat(timespec="seconds")
            self._atomic_write_json(lease_path, updated)

            if self.redis_client is not None:
                key = self._redis_key(project_id)
                try:
                    if self.redis_client.get(key) == f"{owner_id}:{job_id}":
                        self.redis_client.pexpire(key, int(self.lease_ttl_seconds * 1000))
                except Exception as exc:  # pragma: no cover - defensive
                    logger.warning("Failed to renew Redis lease for %s: %s", project_id, exc)
            return updated

    def release_lease(self, project_id: str, job_id: str, owner_id: str) -> None:
        workspace_dir = (self.workspaces_root / project_id).resolve()
        lease_path = workspace_dir / LEASE_FILENAME
        with self.lock_for_workspace(project_id):
            existing = self._read_lease_unlocked(lease_path)
            if existing and existing.get("job_id") == job_id and existing.get("owner_id") == owner_id:
                try:
                    if lease_path.exists() and not lease_path.is_symlink():
                        lease_path.unlink()
                except OSError as exc:
                    logger.warning("Failed removing lease file for %s: %s", project_id, exc)

            if self.redis_client is not None:
                key = self._redis_key(project_id)
                try:
                    if self.redis_client.get(key) == f"{owner_id}:{job_id}":
                        self.redis_client.delete(key)
                except Exception as exc:  # pragma: no cover - defensive
                    logger.warning("Failed deleting Redis lease for %s: %s", project_id, exc)

    def is_lease_active(self, project_id: str, *, now: datetime | None = None) -> bool:
        """Fail-closed lease check: returns True if active OR unreadable/uncertain."""
        check_time = now if now is not None else _now_utc()
        if check_time.tzinfo is None:
            check_time = check_time.replace(tzinfo=timezone.utc)

        workspace_dir = (self.workspaces_root / project_id).resolve()
        lease_path = workspace_dir / LEASE_FILENAME
        if lease_path.is_symlink():
            return True

        if lease_path.exists():
            try:
                raw = json.loads(lease_path.read_text(encoding="utf-8"))
            except (OSError, UnicodeDecodeError, json.JSONDecodeError):
                # Fail-closed: treat unreadable/partial lease metadata as active
                return True
            if not isinstance(raw, dict):
                return True
            exp = _parse_ts(raw.get("lease_expires_at"))
            if exp is None or exp > check_time:
                return True

        if self.redis_client is not None:
            try:
                if self.redis_client.exists(self._redis_key(project_id)):
                    return True
            except Exception as exc:
                # Fail-closed when Redis lease authority cannot be reached
                logger.warning("Redis unavailable while checking lease for %s (failing closed): %s", project_id, exc)
                return True

        return False

    @staticmethod
    def _read_lease_unlocked(lease_path: Path) -> dict[str, Any] | None:
        if not lease_path.exists() or lease_path.is_symlink() or not lease_path.is_file():
            return None
        try:
            data = json.loads(lease_path.read_text(encoding="utf-8"))
            return data if isinstance(data, dict) else None
        except (OSError, UnicodeDecodeError, json.JSONDecodeError):
            return None

    @staticmethod
    def _atomic_write_json(target_path: Path, payload: dict[str, Any]) -> None:
        tmp_path = target_path.parent / f".{target_path.name}.{uuid4().hex[:8]}.tmp"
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
