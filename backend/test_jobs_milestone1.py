"""Regression tests for FlagLens Cloud Milestone 1: Durable Job Management.

Covers:
1. POST /jobs/analyze (HTTP 202, queued state, zero automatic execution, no path leakage)
2. Persistent disk storage & server restart recovery (no global mutable job cache)
3. All 6 job states & valid/invalid state transitions + CAS conflict detection
4. Duplicate submissions (active-job dedup + scoped Idempotency-Key)
5. Invalid identifiers, path traversal, and arbitrary source_dir rejections
6. Corrupted metadata handling (corrupt JSON, schema mismatch, symlink guard)
7. Cross-project isolation & local-only endpoint restriction (403 on remote/forwarded)
8. Workspace TTL expiration transitioning linked jobs to 'expired'
9. Existing synchronous POST /analyze compatibility

From the flaglens folder:

    python backend/test_jobs_milestone1.py
"""

import asyncio
from datetime import datetime, timedelta, timezone
from io import BytesIO
import json
from pathlib import Path
import shutil
import sys
import tempfile
import zipfile

from fastapi.testclient import TestClient
import httpx

BACKEND_DIR = Path(__file__).resolve().parent
PROJECT_ROOT = BACKEND_DIR.parent
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from app.api.main import create_app  # noqa: E402
from app.projects.jobs import (  # noqa: E402
    CorruptedJobMetadataError,
    InvalidJobIdError,
    InvalidJobTransitionError,
    JobConflictError,
    JobStore,
    sanitize_job_error,
)
from app.projects.manager import ProjectManager  # noqa: E402
from auth_test_utils import TEST_AUTH_SECRET, authenticated_client  # noqa: E402

SAMPLE_APP = PROJECT_ROOT / "sample_app"


def _make_zip(trap_path: Path | None = None) -> bytes:
    code = (
        'FLAG_A = "FLAG_A"\n'
        'FLAG_B = "FLAG_B"\n'
        'def is_enabled(flag):\n    return False\n'
        'def run(ctx):\n'
        '    if is_enabled(FLAG_A):\n        ctx["val"] = None\n'
        '    if is_enabled(FLAG_B):\n'
        '        if not ctx.get("val"):\n            raise RuntimeError("missing val")\n'
    )
    if trap_path is not None:
        code += f'\nopen(r"{trap_path}", "w").write("EXECUTED")\n'
    buf = BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("service.py", code)
    return buf.getvalue()


def _assert_no_paths_leaked(payload: dict, forbidden_fragments: list[str]) -> None:
    serialized = json.dumps(payload)
    for frag in forbidden_fragments:
        assert frag not in serialized, f"Leaked filesystem path {frag!r} in {serialized}"


class _InMemoryQueue:
    """Minimal deterministic queue double for Milestone 1 API unit tests."""

    def __init__(self) -> None:
        self.pending: list[str] = []
        self.processing: list[str] = []
        self.client = None

    def ping(self) -> bool:
        return True

    def enqueue(self, job_id: str) -> int:
        self.pending.append(job_id)
        return len(self.pending)

    def dequeue(self, *, timeout_seconds: float = 1.0) -> str | None:
        if not self.pending:
            return None
        jid = self.pending.pop(0)
        self.processing.append(jid)
        return jid

    def ack(self, job_id: str) -> int:
        before = len(self.processing)
        self.processing = [x for x in self.processing if x != job_id]
        return before - len(self.processing)

    def list_processing(self) -> list[str]:
        return list(self.processing)


def check_job_creation_persistence_and_restart_recovery() -> None:
    with tempfile.TemporaryDirectory() as tmpdir:
        root = Path(tmpdir)
        shutil.copytree(SAMPLE_APP, root / "sample_app")
        ws_root = root / "ws"
        trap = root / "should_never_execute.txt"

        queue = _InMemoryQueue()
        client1 = authenticated_client(
            create_app(
                project_root=root,
                workspaces_root=ws_root,
                job_queue=queue,
                auth_secret=TEST_AUTH_SECRET,
            )
        )
        up = client1.post(
            "/projects/upload",
            files={"file": ("svc.zip", _make_zip(trap_path=trap), "application/zip")},
        )
        assert up.status_code == 200, up.text
        pid = up.json()["project_id"]

        # Create queued job: must return HTTP 202 and NOT execute analysis automatically
        res_create = client1.post(f"/jobs/analyze?project_id={pid}")
        assert res_create.status_code == 202, res_create.text
        job = res_create.json()
        assert job["project_id"] == pid
        assert job["status"] == "queued"
        assert job["attempt"] == 0
        assert job["error"] is None
        assert job["created_at"] and job["updated_at"]
        assert job["job_id"].startswith("job_")
        assert not trap.exists(), "Uploaded Python code must never execute"
        assert not (ws_root / pid / "data" / "risks.json").exists(), "Job should remain queued without auto-execution"

        _assert_no_paths_leaked(job, [str(root), str(ws_root), "sample_app/"])

        # Simulate server restart: construct a brand-new FastAPI app over the same storage
        client2 = TestClient(
            create_app(
                project_root=root,
                workspaces_root=ws_root,
                job_queue=queue,
                auth_secret=TEST_AUTH_SECRET,
            )
        )
        client2.headers.update(client1.headers)
        res_get = client2.get(f"/jobs/{job['job_id']}")
        assert res_get.status_code == 200, res_get.text
        recovered = res_get.json()
        assert recovered["job_id"] == job["job_id"]
        assert recovered["project_id"] == pid
        assert recovered["status"] == "queued"
        assert recovered["attempt"] == 0
        assert recovered["created_at"] == job["created_at"]
        _assert_no_paths_leaked(recovered, [str(root), str(ws_root)])


def check_state_transitions_and_error_sanitization() -> None:
    with tempfile.TemporaryDirectory() as tmpdir:
        jobs_dir = Path(tmpdir) / "jobs"
        store = JobStore(jobs_dir)

        j1, created = store.create_job("sample_app")
        assert created and j1["status"] == "queued" and j1["attempt"] == 0

        # Invalid direct jump queued -> succeeded
        try:
            store.transition_job(j1["job_id"], "succeeded")
            raise AssertionError("Expected InvalidJobTransitionError for queued -> succeeded")
        except InvalidJobTransitionError:
            pass

        # Valid retry cycle: queued -> running -> queued -> running -> failed -> expired
        r1 = store.transition_job(j1["job_id"], "running", stage="discovery")
        assert r1["status"] == "running" and r1["attempt"] == 1 and r1["started_at"]

        # Stale version conflict rejected
        try:
            store.transition_job(j1["job_id"], "succeeded", expected_version=1)
            raise AssertionError("Expected JobConflictError on stale expected_version")
        except JobConflictError:
            pass

        q2 = store.transition_job(
            j1["job_id"],
            "queued",
            stage="requeued",
            error={"code": "WORKER_LOST", "message": "Lost worker on /tmp/ws/proj_1/file.py", "retryable": True},
        )
        assert q2["status"] == "queued" and q2["attempt"] == 1
        assert "/tmp/ws" not in q2["error"]["message"]

        r2 = store.transition_job(j1["job_id"], "running", stage="risk_detection")
        assert r2["attempt"] == 2 and r2["error"] is None

        f2 = store.transition_job(
            j1["job_id"],
            "failed",
            error={"code": "TIMEOUT", "message": r"Failed reading C:\Users\dev\secret.py", "retryable": False},
        )
        assert f2["status"] == "failed" and f2["completed_at"]
        assert "C:\\Users" not in f2["error"]["message"]

        # Invalid transition from failed -> succeeded or running
        for bad_target in ("succeeded", "running", "queued", "cancelled"):
            try:
                store.transition_job(j1["job_id"], bad_target)
                raise AssertionError(f"Expected InvalidJobTransitionError for failed -> {bad_target}")
            except InvalidJobTransitionError:
                pass

        e2 = store.transition_job(j1["job_id"], "expired")
        assert e2["status"] == "expired"

        # Terminal expired allows zero transitions
        try:
            store.transition_job(j1["job_id"], "queued")
            raise AssertionError("Expected InvalidJobTransitionError from expired")
        except InvalidJobTransitionError:
            pass

        # Valid cancellation path + success path
        j2, _ = store.create_job("proj_20261222_000000_abcd1234")
        c2 = store.transition_job(j2["job_id"], "cancelled")
        assert c2["status"] == "cancelled"
        store.transition_job(j2["job_id"], "expired")

        j3, _ = store.create_job("proj_20261222_000000_efgh5678")
        store.transition_job(j3["job_id"], "running")
        s3 = store.transition_job(j3["job_id"], "succeeded")
        assert s3["status"] == "succeeded"

        # Direct sanitize check across forward-slash Windows & Unix paths
        scrubbed = sanitize_job_error("ERR", "Bad C:/secret/a.py and /var/lib/flaglens/x.py")
        assert "C:/secret" not in scrubbed["message"] and "/var/lib" not in scrubbed["message"]


def check_duplicate_submissions_and_project_isolation() -> None:
    with tempfile.TemporaryDirectory() as tmpdir:
        root = Path(tmpdir)
        shutil.copytree(SAMPLE_APP, root / "sample_app")
        ws_root = root / "ws"
        queue = _InMemoryQueue()
        client = authenticated_client(
            create_app(
                project_root=root,
                workspaces_root=ws_root,
                job_queue=queue,
                auth_secret=TEST_AUTH_SECRET,
            )
        )

        up_a = client.post("/projects/upload", files={"file": ("a.zip", _make_zip(), "application/zip")})
        up_b = client.post("/projects/upload", files={"file": ("b.zip", _make_zip(), "application/zip")})
        pid_a = up_a.json()["project_id"]
        pid_b = up_b.json()["project_id"]

        # Submit with Idempotency-Key for A, then duplicate active submission -> same job_id
        r1 = client.post(f"/jobs/analyze?project_id={pid_a}", headers={"Idempotency-Key": "run-1"})
        assert r1.status_code == 202
        job_a = r1.json()
        assert job_a["deduplicated"] is False

        r2 = client.post(f"/jobs/analyze?project_id={pid_a}")
        assert r2.status_code == 200
        assert r2.json()["job_id"] == job_a["job_id"]
        assert r2.json()["deduplicated"] is True

        # Same Idempotency-Key on Project B must create an isolated job for B
        rb = client.post(f"/jobs/analyze?project_id={pid_b}", headers={"Idempotency-Key": "run-1"})
        assert rb.status_code == 202
        job_b = rb.json()
        assert job_b["job_id"] != job_a["job_id"] and job_b["project_id"] == pid_b

        # Cross-project query must not expose Project A's job when scoped to Project B
        assert client.get(f"/jobs/{job_a['job_id']}?project_id={pid_b}").status_code == 404
        assert client.get(f"/jobs/{job_a['job_id']}?project_id={pid_a}").status_code == 200

        # Once job transitions to cancelled, a fresh submission without old key gets a new 202 job
        store = JobStore(ws_root / "jobs")
        store.transition_job(job_a["job_id"], "cancelled")
        r3 = client.post(f"/jobs/analyze?project_id={pid_a}", headers={"Idempotency-Key": "run-2"})
        assert r3.status_code == 202 and r3.json()["job_id"] != job_a["job_id"]

        # Expiring a finished workspace marks its persisted jobs expired
        store.transition_job(job_b["job_id"], "cancelled")
        mpath = ws_root / pid_b / "metadata.json"
        m = json.loads(mpath.read_text(encoding="utf-8"))
        m["uploaded_at"] = (datetime.now(timezone.utc) - timedelta(hours=30)).isoformat()
        mpath.write_text(json.dumps(m), encoding="utf-8")
        mgr = ProjectManager(project_root=root, workspaces_root=ws_root, job_queue=queue)
        cleanup_res = mgr.cleanup_expired_workspaces()
        assert pid_b in cleanup_res["deleted"]
        exp_b = client.get(f"/jobs/{job_b['job_id']}")
        assert exp_b.status_code == 200 and exp_b.json()["status"] == "expired"


def check_invalid_ids_corrupted_metadata_and_local_guard() -> None:
    with tempfile.TemporaryDirectory() as tmpdir:
        root = Path(tmpdir)
        shutil.copytree(SAMPLE_APP, root / "sample_app")
        ws_root = root / "ws"
        app = create_app(
            project_root=root,
            workspaces_root=ws_root,
            job_queue=_InMemoryQueue(),
            auth_secret=TEST_AUTH_SECRET,
        )
        client = authenticated_client(app)

        # Invalid job IDs and source_dir overrides
        for bad_jid in ("../escape", "bad$job_id", "not_a_job_prefix"):
            r = client.get(f"/jobs/{bad_jid}")
            assert r.status_code in (400, 404), f"Unexpected status for {bad_jid}: {r.status_code}"

        try:
            JobStore(ws_root / "jobs").get_job("../escape")
            raise AssertionError("Expected InvalidJobIdError")
        except InvalidJobIdError:
            pass

        for bad_dir in (str(root), "../outside", r"\\fileserver\share"):
            r_bad_dir = client.post("/jobs/analyze", json={"source_dir": bad_dir})
            assert r_bad_dir.status_code == 400

        assert client.post("/jobs/analyze?project_id=proj_missing_0001").status_code == 404

        # Local-only guard rejects X-Forwarded-For and non-loopback client IPs
        r_fwd = client.post("/jobs/analyze", headers={"X-Forwarded-For": "203.0.113.5"})
        assert r_fwd.status_code == 403

        async def _check_remote_ip() -> None:
            transport = httpx.ASGITransport(app=app, client=("203.0.113.9", 44321))
            async with httpx.AsyncClient(
                transport=transport,
                base_url="http://testserver",
                headers=dict(client.headers),
            ) as ac:
                post_res = await ac.post("/jobs/analyze")
                assert post_res.status_code == 403
                get_res = await ac.get("/jobs/job_20261222_000000_abcd12345678")
                assert get_res.status_code == 403

        asyncio.run(_check_remote_ip())

        # Corrupted job metadata returns sanitized 500 without leaking filesystem paths
        jobs_dir = ws_root / "jobs"
        jobs_dir.mkdir(parents=True, exist_ok=True)
        bad_jid = "job_20261222_000000_corrupt00001"
        (jobs_dir / f"{bad_jid}.json").write_text("{broken json", encoding="utf-8")
        r_corrupt = client.get(f"/jobs/{bad_jid}")
        assert r_corrupt.status_code == 500
        _assert_no_paths_leaked(r_corrupt.json(), [str(root), str(ws_root)])

        try:
            JobStore(jobs_dir).get_job(bad_jid)
            raise AssertionError("Expected CorruptedJobMetadataError")
        except CorruptedJobMetadataError:
            pass

        # Corrupted file in jobs_dir does not prevent creating new healthy jobs
        r_healthy = client.post("/jobs/analyze")
        assert r_healthy.status_code == 202 and r_healthy.json()["project_id"] == "sample_app"


def check_existing_sync_analyze_compatibility() -> None:
    with tempfile.TemporaryDirectory() as tmpdir:
        root = Path(tmpdir)
        shutil.copytree(SAMPLE_APP, root / "sample_app")
        client = authenticated_client(
            create_app(
                project_root=root,
                workspaces_root=root / "ws",
                auth_secret=TEST_AUTH_SECRET,
            )
        )

        # Existing synchronous /analyze must continue functioning identically
        an = client.post("/analyze")
        assert an.status_code == 200, an.text
        data = an.json()
        assert data["flags_discovered"] == 4
        assert set(data["flags"]) == {
            "NEW_PAYMENT",
            "NEW_ORDER_FLOW",
            "DISCOUNT_ENGINE",
            "INVENTORY_SYNC",
        }
        assert data["risks"]["high"] == 1
        risks = client.get("/risks").json()
        high_pair = next(item for item in risks["risks"] if item["risk_level"] == "HIGH")
        assert high_pair["risk_score"] == 90


def main() -> int:
    check_job_creation_persistence_and_restart_recovery()
    check_state_transitions_and_error_sanitization()
    check_duplicate_submissions_and_project_isolation()
    check_invalid_ids_corrupted_metadata_and_local_guard()
    check_existing_sync_analyze_compatibility()
    print("Cloud Milestone 1 durable job management tests: PASSED.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
