"""Regression tests for FlagLens secure uploaded-workspace TTL lifecycle management.

Covers:
1. Configurable workspace TTL (24h default, env var overrides, invalid value handling)
2. Expired vs. non-expired uploaded workspace cleanup (and opportunistic API cleanup)
3. Protection during active analysis (running metadata and real concurrent thread barrier)
4. Invalid project identifiers & unowned / out-of-root directory preservation
5. Symlink escape rejection (workspace root, workspace entry, nested symlink, plus mock check)
6. Missing workspaces_root & missing/corrupted metadata safe handling + failure logging
7. Safe concurrent cleanup across multiple threads
8. Bundled sample_app preservation and static-only non-execution guarantee

From the flaglens folder:

    python backend/test_workspace_lifecycle.py
"""

from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from io import BytesIO
import json
import logging
import os
from pathlib import Path
import shutil
import sys
import tempfile
import threading
from unittest.mock import patch
import zipfile

from fastapi.testclient import TestClient

BACKEND_DIR = Path(__file__).resolve().parent
PROJECT_ROOT = BACKEND_DIR.parent
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from app.api.main import create_app  # noqa: E402
from auth_test_utils import TEST_AUTH_SECRET, authenticated_client  # noqa: E402
from app.projects.manager import (  # noqa: E402
    DEFAULT_WORKSPACE_TTL_HOURS,
    DEFAULT_WORKSPACE_TTL_SECONDS,
    ProjectManager,
    ProjectNotFoundError,
    default_workspace_ttl_seconds,
)

SAMPLE_APP = PROJECT_ROOT / "sample_app"


def _make_zip_bytes(trap_path: Path | None = None) -> bytes:
    code = (
        'FLAG_A = "FLAG_A"\n'
        'FLAG_B = "FLAG_B"\n'
        'def is_enabled(name):\n    return False\n'
        'def run(ctx):\n'
        '    if is_enabled(FLAG_A):\n        ctx["k"] = None\n'
        '    if is_enabled(FLAG_B):\n'
        '        if not ctx.get("k"):\n            raise RuntimeError("missing k")\n'
    )
    if trap_path is not None:
        code += f'\nopen(r"{trap_path}", "w").write("EXECUTED")\n'
    buf = BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("service.py", code)
    return buf.getvalue()


def check_ttl_configuration_and_defaults() -> None:
    assert DEFAULT_WORKSPACE_TTL_HOURS == 24.0
    assert DEFAULT_WORKSPACE_TTL_SECONDS == 86400

    with tempfile.TemporaryDirectory() as tmpdir:
        root = Path(tmpdir)
        shutil.copytree(SAMPLE_APP, root / "sample_app")

        with patch.dict(os.environ, {}, clear=False):
            os.environ.pop("FLAGLENS_WORKSPACE_TTL_SECONDS", None)
            os.environ.pop("FLAGLENS_WORKSPACE_TTL_HOURS", None)
            mgr = ProjectManager(project_root=root, workspaces_root=root / "ws")
            assert mgr.workspace_ttl_seconds == 86400.0

        with patch.dict(os.environ, {"FLAGLENS_WORKSPACE_TTL_HOURS": "6"}, clear=False):
            os.environ.pop("FLAGLENS_WORKSPACE_TTL_SECONDS", None)
            assert default_workspace_ttl_seconds() == 21600.0

        with patch.dict(os.environ, {"FLAGLENS_WORKSPACE_TTL_SECONDS": "120"}, clear=False):
            assert default_workspace_ttl_seconds() == 120.0

        with patch.dict(os.environ, {"FLAGLENS_WORKSPACE_TTL_HOURS": "-5"}, clear=False):
            os.environ.pop("FLAGLENS_WORKSPACE_TTL_SECONDS", None)
            assert default_workspace_ttl_seconds() == 86400.0

        try:
            ProjectManager(project_root=root, workspaces_root=root / "ws", workspace_ttl_seconds=-1)
            raise AssertionError("Expected ValueError for negative workspace_ttl_seconds")
        except ValueError:
            pass


def check_expired_and_non_expired_and_api_preservation() -> None:
    with tempfile.TemporaryDirectory() as tmpdir:
        root = Path(tmpdir)
        shutil.copytree(SAMPLE_APP, root / "sample_app")
        ws_root = root / "ws"
        trap = root / "trap_never_exec.txt"

        client = authenticated_client(
            create_app(
                project_root=root,
                workspaces_root=ws_root,
                workspace_ttl_seconds=3600.0,
                auth_secret=TEST_AUTH_SECRET,
            )
        )
        zip_payload = _make_zip_bytes(trap_path=trap)

        up_old = client.post(
            "/projects/upload",
            files={"file": ("old_proj.zip", zip_payload, "application/zip")},
        )
        assert up_old.status_code == 200
        old_pid = up_old.json()["project_id"]

        up_fresh = client.post(
            "/projects/upload",
            files={"file": ("fresh_proj.zip", zip_payload, "application/zip")},
        )
        assert up_fresh.status_code == 200
        fresh_pid = up_fresh.json()["project_id"]

        # Analyze fresh_pid and backdate ONLY old_pid beyond TTL
        assert client.post(f"/analyze?project_id={fresh_pid}").status_code == 200
        old_meta_path = ws_root / old_pid / "metadata.json"
        old_meta = json.loads(old_meta_path.read_text(encoding="utf-8"))
        old_meta["uploaded_at"] = (datetime.now(timezone.utc) - timedelta(hours=25)).isoformat()
        old_meta_path.write_text(json.dumps(old_meta, indent=2), encoding="utf-8")

        # Opportunistic cleanup on GET /projects removes old_pid while keeping fresh_pid & sample_app
        list_resp = client.get("/projects")
        assert list_resp.status_code == 200
        listed_ids = {p["project_id"] for p in list_resp.json()["projects"]}
        assert "sample_app" in listed_ids
        assert fresh_pid in listed_ids
        assert old_pid not in listed_ids
        assert not (ws_root / old_pid).exists()
        assert (ws_root / fresh_pid).exists()
        assert (root / "sample_app").is_dir()
        assert client.get(f"/flags?project_id={fresh_pid}").status_code == 200
        assert client.get(f"/flags?project_id={old_pid}").status_code == 404
        assert not trap.exists(), "Uploaded Python code must never execute during upload/analysis/cleanup"


def check_active_analysis_protection() -> None:
    with tempfile.TemporaryDirectory() as tmpdir:
        root = Path(tmpdir)
        shutil.copytree(SAMPLE_APP, root / "sample_app")
        ws_root = root / "ws"
        mgr = ProjectManager(project_root=root, workspaces_root=ws_root, workspace_ttl_seconds=0.0)
        zip_payload = _make_zip_bytes()

        # 1. Running status in metadata blocks cleanup even with TTL=0 and old timestamps
        meta_running = mgr.create_uploaded_project(zip_payload, "running_proj.zip")
        run_pid = meta_running["project_id"]
        run_meta_path = ws_root / run_pid / "metadata.json"
        m = json.loads(run_meta_path.read_text(encoding="utf-8"))
        m["uploaded_at"] = (datetime.now(timezone.utc) - timedelta(hours=72)).isoformat()
        m["analysis_status"] = "running"
        run_meta_path.write_text(json.dumps(m), encoding="utf-8")

        res1 = mgr.cleanup_expired_workspaces()
        assert run_pid in res1["skipped_active"]
        assert (ws_root / run_pid).exists()

        # 2. Live concurrent analyze_project execution cannot be cleaned up mid-flight
        meta_live = mgr.create_uploaded_project(zip_payload, "live_proj.zip")
        live_pid = meta_live["project_id"]
        live_meta_path = ws_root / live_pid / "metadata.json"
        ml = json.loads(live_meta_path.read_text(encoding="utf-8"))
        ml["uploaded_at"] = (datetime.now(timezone.utc) - timedelta(hours=72)).isoformat()
        live_meta_path.write_text(json.dumps(ml), encoding="utf-8")

        entered_analysis = threading.Event()
        release_analysis = threading.Event()

        import app.projects.manager as mgr_mod

        orig_discover = mgr_mod.discover_flags_with_diagnostics

        def blocking_discover(source_dir):
            if live_pid in str(source_dir):
                entered_analysis.set()
                assert release_analysis.wait(timeout=5.0), "Timed out waiting for cleanup probe"
            return orig_discover(source_dir)

        analysis_errors: list[Exception] = []

        def run_worker():
            try:
                mgr.analyze_project(live_pid)
            except Exception as exc:  # pragma: no cover
                analysis_errors.append(exc)

        with patch("app.projects.manager.discover_flags_with_diagnostics", side_effect=blocking_discover):
            t = threading.Thread(target=run_worker)
            t.start()
            assert entered_analysis.wait(timeout=5.0)
            mid_cleanup = mgr.cleanup_expired_workspaces()
            assert live_pid in mid_cleanup["skipped_active"], mid_cleanup
            assert (ws_root / live_pid).exists()
            release_analysis.set()
            t.join(timeout=10.0)

        assert not analysis_errors, analysis_errors
        assert (ws_root / live_pid / "data" / "risks.json").is_file()


def check_invalid_ids_missing_corrupted_and_sample_preservation() -> None:
    with tempfile.TemporaryDirectory() as tmpdir:
        root = Path(tmpdir)
        shutil.copytree(SAMPLE_APP, root / "sample_app")
        (root / "data").mkdir(parents=True, exist_ok=True)
        (root / "data" / "marker.json").write_text('{"keep": true}', encoding="utf-8")
        ws_root = root / "ws"
        mgr = ProjectManager(project_root=root, workspaces_root=ws_root, workspace_ttl_seconds=0.0)

        # Missing workspaces_root -> returns cleanly without error
        empty_res = mgr.cleanup_expired_workspaces()
        assert empty_res["deleted"] == [] and empty_res["errors"] == []

        ws_root.mkdir(parents=True)

        # Invalid/unsafe folder names and sample_app decoy inside workspaces_root
        invalid_dir = ws_root / "bad dir name!"
        invalid_dir.mkdir()
        (invalid_dir / "keep.txt").write_text("safe", encoding="utf-8")

        decoy_sample = ws_root / "sample_app"
        decoy_sample.mkdir()
        (decoy_sample / "keep.txt").write_text("safe", encoding="utf-8")

        # Directory without metadata.json
        no_meta = ws_root / "proj_20250101_000000_nometa01"
        no_meta.mkdir()
        (no_meta / "orphan.py").write_text("x = 1\n", encoding="utf-8")

        # Directory with corrupted JSON metadata
        bad_json = ws_root / "proj_20250101_000000_badjson1"
        bad_json.mkdir()
        (bad_json / "metadata.json").write_text("{corrupt json", encoding="utf-8")

        # Directory with unowned source_type / mismatched ID
        unowned = ws_root / "proj_20250101_000000_unowned1"
        unowned.mkdir()
        (unowned / "metadata.json").write_text(
            json.dumps({"project_id": "other", "source_type": "manual", "uploaded_at": "2020-01-01T00:00:00+00:00"}),
            encoding="utf-8",
        )

        # Directory with malformed timestamp
        bad_ts = ws_root / "proj_20250101_000000_badtime1"
        bad_ts.mkdir()
        (bad_ts / "metadata.json").write_text(
            json.dumps({"project_id": bad_ts.name, "source_type": "uploaded", "uploaded_at": "not-a-timestamp"}),
            encoding="utf-8",
        )

        res = mgr.cleanup_expired_workspaces()
        assert res["deleted"] == []
        assert "sample_app" in res["skipped_unsafe"]
        assert "bad dir name!" in res["skipped_unsafe"]
        assert no_meta.name in res["skipped_invalid_metadata"]
        assert bad_json.name in res["skipped_invalid_metadata"]
        assert unowned.name in res["skipped_invalid_metadata"]
        assert bad_ts.name in res["skipped_invalid_metadata"]

        for preserved in (
            invalid_dir,
            decoy_sample,
            no_meta,
            bad_json,
            unowned,
            bad_ts,
            root / "sample_app",
            root / "data" / "marker.json",
        ):
            assert preserved.exists(), f"Should not have deleted {preserved}"

        for bad_id in ("../escape", "sample_app", "proj$bad", "nonexistent_id"):
            try:
                mgr.get_project(bad_id) if bad_id != "sample_app" else (_ for _ in ()).throw(ProjectNotFoundError("skip"))
                if bad_id != "sample_app":
                    raise AssertionError(f"Expected ProjectNotFoundError for {bad_id}")
            except ProjectNotFoundError:
                pass


def check_symlink_escape_and_logged_failures() -> None:
    with tempfile.TemporaryDirectory() as tmpdir:
        root = Path(tmpdir)
        shutil.copytree(SAMPLE_APP, root / "sample_app")
        ws_root = root / "ws"
        ws_root.mkdir()
        outside_dir = root / "outside_victim"
        outside_dir.mkdir()
        (outside_dir / "secret.txt").write_text("do not delete", encoding="utf-8")

        mgr = ProjectManager(project_root=root, workspaces_root=ws_root, workspace_ttl_seconds=0.0)
        expired_time = (datetime.now(timezone.utc) - timedelta(hours=48)).isoformat()

        # 1. Mocked symlink at workspace root level must be skipped safely even without OS symlink privileges
        mock_dir = ws_root / "proj_20250101_000000_symlnk01"
        mock_dir.mkdir()
        (mock_dir / "metadata.json").write_text(
            json.dumps({"project_id": mock_dir.name, "source_type": "uploaded", "uploaded_at": expired_time}),
            encoding="utf-8",
        )

        class _FakeSymlinkEntry:
            def __init__(self, path: Path) -> None:
                self.name = path.name
                self.path = str(path)

            def is_symlink(self) -> bool:
                return True

            def is_dir(self, follow_symlinks: bool = True) -> bool:
                return False

        with patch("app.projects.manager.os.scandir", return_value=[_FakeSymlinkEntry(mock_dir)]):
            res_mock_sym = mgr.cleanup_expired_workspaces()
            assert mock_dir.name in res_mock_sym["skipped_unsafe"], res_mock_sym
            assert mock_dir.exists()

        # Real OS symlink checks when OS grants symlink privilege
        sym_ws = ws_root / "proj_20250101_000000_symlnk02"
        nested_ws = ws_root / "proj_20250101_000000_nested01"
        nested_ws.mkdir()
        (nested_ws / "metadata.json").write_text(
            json.dumps({"project_id": nested_ws.name, "source_type": "uploaded", "uploaded_at": expired_time}),
            encoding="utf-8",
        )
        try:
            sym_ws.symlink_to(outside_dir, target_is_directory=True)
            (nested_ws / "escape_link").symlink_to(outside_dir, target_is_directory=True)
            symlinks_created = True
        except OSError:
            symlinks_created = False

        # Test failure logging via simulated PermissionError on deletion
        class CaptureHandler(logging.Handler):
            def __init__(self) -> None:
                super().__init__()
                self.messages: list[str] = []

            def emit(self, record: logging.LogRecord) -> None:
                self.messages.append(record.getMessage())

        mgr_logger = logging.getLogger("app.projects.manager")
        handler = CaptureHandler()
        mgr_logger.addHandler(handler)
        try:
            if symlinks_created:
                res_sym = mgr.cleanup_expired_workspaces()
                assert sym_ws.name in res_sym["skipped_unsafe"], res_sym
                assert any(e["project_id"] == nested_ws.name for e in res_sym["errors"]), res_sym
                assert (outside_dir / "secret.txt").is_file()

            # Create dedicated expired and unexpired workspaces *after* the symlink sweep
            # so prior cleanup runs (e.g. on Linux where os.symlink succeeds) cannot pre-delete fail_ws.
            fail_ws = ws_root / "proj_20250101_000000_faillock01"
            fail_ws.mkdir()
            (fail_ws / "metadata.json").write_text(
                json.dumps({"project_id": fail_ws.name, "source_type": "uploaded", "uploaded_at": expired_time}),
                encoding="utf-8",
            )
            fresh_time = datetime.now(timezone.utc).isoformat()
            keep_ws = ws_root / "proj_20250101_000000_keepfresh1"
            keep_ws.mkdir()
            (keep_ws / "metadata.json").write_text(
                json.dumps({"project_id": keep_ws.name, "source_type": "uploaded", "uploaded_at": fresh_time}),
                encoding="utf-8",
            )

            with patch("app.projects.manager._safe_delete_workspace_dir", side_effect=PermissionError("locked")):
                res_err = mgr.cleanup_expired_workspaces(ttl_seconds=3600.0)
                assert any(e["project_id"] == fail_ws.name and "locked" in e["error"] for e in res_err["errors"]), res_err
                assert any("Failed to delete expired workspace" in msg and fail_ws.name in msg for msg in handler.messages)
                assert fail_ws.exists()
                assert keep_ws.name in res_err["skipped_unexpired"], res_err
                assert keep_ws.exists()
                assert (root / "sample_app").is_dir()
                assert (outside_dir / "secret.txt").is_file()
        finally:
            mgr_logger.removeHandler(handler)


def check_concurrent_cleanup() -> None:
    with tempfile.TemporaryDirectory() as tmpdir:
        root = Path(tmpdir)
        shutil.copytree(SAMPLE_APP, root / "sample_app")
        ws_root = root / "ws"
        mgr = ProjectManager(project_root=root, workspaces_root=ws_root, workspace_ttl_seconds=3600.0)
        zip_payload = _make_zip_bytes()

        # Create all workspaces first so opportunistic cleanup inside create_uploaded_project
        # does not delete earlier expired workspaces before the concurrent barrier starts.
        expired_pids: list[str] = []
        for idx in range(8):
            meta = mgr.create_uploaded_project(zip_payload, f"exp_{idx}.zip")
            expired_pids.append(meta["project_id"])

        fresh_meta = mgr.create_uploaded_project(zip_payload, "keep.zip")
        fresh_pid = fresh_meta["project_id"]

        for pid in expired_pids:
            mpath = ws_root / pid / "metadata.json"
            m = json.loads(mpath.read_text(encoding="utf-8"))
            m["uploaded_at"] = (datetime.now(timezone.utc) - timedelta(hours=30)).isoformat()
            mpath.write_text(json.dumps(m), encoding="utf-8")

        workers = 6
        barrier = threading.Barrier(workers)

        def clean_worker() -> dict:
            barrier.wait(timeout=5.0)
            return mgr.cleanup_expired_workspaces()

        with ThreadPoolExecutor(max_workers=workers) as pool:
            results = list(pool.map(lambda _i: clean_worker(), range(workers)))

        all_deleted = [pid for r in results for pid in r["deleted"]]
        all_errors = [err for r in results for err in r["errors"]]
        assert not all_errors, f"Unexpected concurrent cleanup errors: {all_errors}"
        assert sorted(all_deleted) == sorted(expired_pids), f"Expected each expired deleted once: {all_deleted}"
        for pid in expired_pids:
            assert not (ws_root / pid).exists()
        assert (ws_root / fresh_pid).exists()
        assert (root / "sample_app").is_dir()


def main() -> int:
    check_ttl_configuration_and_defaults()
    check_expired_and_non_expired_and_api_preservation()
    check_active_analysis_protection()
    check_invalid_ids_missing_corrupted_and_sample_preservation()
    check_symlink_escape_and_logged_failures()
    check_concurrent_cleanup()
    print("workspace lifecycle TTL, safety, and concurrency tests: PASSED.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
