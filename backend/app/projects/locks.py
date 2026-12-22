"""Cross-process file locking helpers (fcntl on POSIX, msvcrt on Windows)."""

from __future__ import annotations

import errno
import os
from pathlib import Path
import threading
import time
from typing import IO

try:
    import fcntl
except ImportError:  # pragma: no cover - Windows
    fcntl = None  # type: ignore[assignment]

try:
    import msvcrt
except ImportError:  # pragma: no cover - POSIX
    msvcrt = None  # type: ignore[assignment]


_IN_PROCESS_LOCKS_GUARD = threading.Lock()
_IN_PROCESS_LOCKS: dict[Path, threading.Lock] = {}


def _get_thread_lock(resolved_path: Path) -> threading.Lock:
    with _IN_PROCESS_LOCKS_GUARD:
        lock = _IN_PROCESS_LOCKS.get(resolved_path)
        if lock is None:
            lock = threading.Lock()
            _IN_PROCESS_LOCKS[resolved_path] = lock
        return lock


class FileLockTimeoutError(TimeoutError):
    """Raised when a cross-process file lock cannot be acquired in time."""


class CrossProcessFileLock:
    """Serialize critical sections across both threads and separate OS processes."""

    def __init__(self, lock_path: Path, *, timeout_seconds: float = 10.0) -> None:
        raw_path = Path(lock_path)
        if raw_path.is_symlink():
            raise ValueError("Lock path must not be a symbolic link.")
        self.lock_path = raw_path.resolve()
        self.timeout_seconds = max(0.0, float(timeout_seconds))
        self._thread_lock = _get_thread_lock(self.lock_path)
        self._handle: IO[bytes] | None = None
        self._locked_thread = False

    def acquire(self, *, blocking: bool = True) -> bool:
        timeout = self.timeout_seconds if blocking else 0.0
        if not self._thread_lock.acquire(timeout=timeout if blocking else 0.001):
            return False
        self._locked_thread = True

        try:
            self.lock_path.parent.mkdir(parents=True, exist_ok=True)
            if self.lock_path.is_symlink():
                raise ValueError("Lock path must not be a symbolic link.")
            handle = open(self.lock_path, "a+b")
            self._handle = handle
            if msvcrt is not None and os.fstat(handle.fileno()).st_size == 0:
                handle.write(b"\x00")
                handle.flush()

            deadline = time.monotonic() + timeout
            while True:
                if self._try_lock_os(handle):
                    return True
                if not blocking or time.monotonic() >= deadline:
                    self._close_handle()
                    self._release_thread()
                    return False
                time.sleep(0.005)
        except Exception:
            self._close_handle()
            self._release_thread()
            raise

    def release(self) -> None:
        try:
            if self._handle is not None:
                self._unlock_os(self._handle)
        finally:
            self._close_handle()
            self._release_thread()

    def __enter__(self) -> CrossProcessFileLock:
        if not self.acquire(blocking=True):
            raise FileLockTimeoutError(
                f"Timed out acquiring cross-process lock: {self.lock_path.name}"
            )
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:  # type: ignore[name-defined]
        self.release()

    def _try_lock_os(self, handle: IO[bytes]) -> bool:
        fd = handle.fileno()
        if fcntl is not None:
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                return True
            except BlockingIOError:
                return False
            except OSError as exc:
                if exc.errno in (errno.EACCES, errno.EAGAIN, errno.EWOULDBLOCK):
                    return False
                raise
        if msvcrt is not None:
            try:
                handle.seek(0)
                msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)
                return True
            except (BlockingIOError, PermissionError):
                return False
            except OSError as exc:
                if exc.errno in (errno.EACCES, errno.EAGAIN, errno.EDEADLOCK):
                    return False
                raise
        return True  # pragma: no cover

    def _unlock_os(self, handle: IO[bytes]) -> None:
        fd = handle.fileno()
        if fcntl is not None:
            try:
                fcntl.flock(fd, fcntl.LOCK_UN)
            except OSError:
                pass
        elif msvcrt is not None:
            try:
                handle.seek(0)
                msvcrt.locking(fd, msvcrt.LK_UNLCK, 1)
            except OSError:
                pass

    def _close_handle(self) -> None:
        if self._handle is not None:
            try:
                self._handle.close()
            finally:
                self._handle = None

    def _release_thread(self) -> None:
        if self._locked_thread:
            self._locked_thread = False
            self._thread_lock.release()
