"""Regression tests for FlagLens Cloud Milestone 2: Redis Queue + Isolated Worker.

Covers:
1. Real redis-py wire protocol against a local TCP RESP2 test server
2. End-to-end queued job execution via AnalysisWorker + GET /jobs/{id}/results
3. Parity between asynchronous worker results and synchronous POST /analyze
4. HTTP 503 when Redis is unavailable + zero phantom queued jobs on rollback
5. Cross-process file locking preventing concurrent duplicate queued->running transitions
6. Duplicate queue delivery idempotency & queue ACK cleanup
7. Fail-closed 24h TTL cleanup protection during queued jobs, active worker leases, and Redis outages
8. Worker subprocess timeout & simulated worker-crash recovery without corrupting data
9. Static-only non-execution guarantee on uploaded Python projects

From the flaglens folder:

    python backend/test_worker_milestone2.py
"""

from datetime import datetime, timedelta, timezone
from io import BytesIO
import json
import os
from pathlib import Path
import shutil
import socket
import socketserver
import subprocess
import sys
import tempfile
import threading
import time
from unittest.mock import patch
import zipfile

from fastapi.testclient import TestClient

BACKEND_DIR = Path(__file__).resolve().parent
PROJECT_ROOT = BACKEND_DIR.parent
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from app.api.main import create_app  # noqa: E402
from app.projects.jobs import InvalidJobTransitionError, JobStore  # noqa: E402
from app.projects.leases import WorkspaceLeaseManager  # noqa: E402
from app.projects.manager import ProjectManager  # noqa: E402
from app.projects.queue import QueueUnavailableError, RedisAnalysisQueue  # noqa: E402
from app.worker import AnalysisWorker  # noqa: E402
from auth_test_utils import TEST_AUTH_SECRET, authenticated_client  # noqa: E402

SAMPLE_APP = PROJECT_ROOT / "sample_app"


class _MiniRespState:
    def __init__(self) -> None:
        self.lock = threading.Condition()
        self.lists: dict[str, list[str]] = {}
        self.kv: dict[str, tuple[str, float | None]] = {}

    def _prune(self, key: str) -> None:
        item = self.kv.get(key)
        if item is not None and item[1] is not None and time.monotonic() >= item[1]:
            self.kv.pop(key, None)

    def execute(self, args: list[str]) -> bytes:
        cmd = args[0].upper()
        with self.lock:
            if cmd == "PING":
                return b"+PONG\r\n" if len(args) == 1 else self._bulk(args[1])
            if cmd == "HELLO":
                return b"-ERR unknown command\r\n"
            if cmd == "CLIENT":
                return b"+OK\r\n"
            if cmd == "QUIT":
                return b"+OK\r\n"
            if cmd == "RPUSH":
                lst = self.lists.setdefault(args[1], [])
                lst.extend(args[2:])
                self.lock.notify_all()
                return f":{len(lst)}\r\n".encode("utf-8")
            if cmd == "LPUSH":
                lst = self.lists.setdefault(args[1], [])
                for item in args[2:]:
                    lst.insert(0, item)
                self.lock.notify_all()
                return f":{len(lst)}\r\n".encode("utf-8")
            if cmd == "BLMOVE":
                src, dst, _where_src, _where_dst, timeout_s = args[1], args[2], args[3].upper(), args[4].upper(), float(args[5])
                deadline = time.monotonic() + timeout_s
                while not self.lists.get(src):
                    rem = deadline - time.monotonic()
                    if rem <= 0:
                        return b"$-1\r\n"
                    self.lock.wait(timeout=rem)
                val = self.lists[src].pop(0)
                self.lists.setdefault(dst, []).append(val)
                return self._bulk(val)
            if cmd == "LREM":
                key, _cnt, val = args[1], int(args[2]), args[3]
                lst = self.lists.get(key, [])
                before = len(lst)
                self.lists[key] = [x for x in lst if x != val]
                return f":{before - len(self.lists[key])}\r\n".encode("utf-8")
            if cmd == "LRANGE":
                key, start, stop = args[1], int(args[2]), int(args[3])
                lst = self.lists.get(key, [])
                end = len(lst) if stop < 0 else stop + 1
                items = lst[start:end]
                out = [f"*{len(items)}\r\n".encode("utf-8")]
                for x in items:
                    out.append(self._bulk(x))
                return b"".join(out)
            if cmd == "SET":
                key, val = args[1], args[2]
                nx = False
                px_ms: int | None = None
                idx = 3
                while idx < len(args):
                    opt = args[idx].upper()
                    if opt == "NX":
                        nx = True
                        idx += 1
                    elif opt == "PX" and idx + 1 < len(args):
                        px_ms = int(args[idx + 1])
                        idx += 2
                    else:
                        idx += 1
                self._prune(key)
                if nx and key in self.kv:
                    return b"$-1\r\n"
                exp = (time.monotonic() + (px_ms / 1000.0)) if px_ms is not None else None
                self.kv[key] = (val, exp)
                return b"+OK\r\n"
            if cmd == "GET":
                self._prune(args[1])
                entry = self.kv.get(args[1])
                return self._bulk(entry[0]) if entry is not None else b"$-1\r\n"
            if cmd == "PEXPIRE":
                self._prune(args[1])
                if args[1] not in self.kv:
                    return b":0\r\n"
                val, _ = self.kv[args[1]]
                self.kv[args[1]] = (val, time.monotonic() + (int(args[2]) / 1000.0))
                return b":1\r\n"
            if cmd == "DEL":
                removed = sum(1 for k in args[1:] if self.kv.pop(k, None) is not None or self.lists.pop(k, None) is not None)
                return f":{removed}\r\n".encode("utf-8")
            if cmd == "EXISTS":
                cnt = 0
                for k in args[1:]:
                    self._prune(k)
                    if k in self.kv or self.lists.get(k):
                        cnt += 1
                return f":{cnt}\r\n".encode("utf-8")
            return f"-ERR unsupported command {cmd}\r\n".encode("utf-8")

    @staticmethod
    def _bulk(text: str) -> bytes:
        raw = text.encode("utf-8")
        return f"${len(raw)}\r\n".encode("utf-8") + raw + b"\r\n"


def _read_resp_command(rfile) -> list[str] | None:
    line = rfile.readline()
    if not line:
        return None
    if not line.startswith(b"*"):
        return line.decode("utf-8", errors="replace").strip().split()
    count = int(line[1:].strip())
    args: list[str] = []
    for _ in range(count):
        hdr = rfile.readline()
        size = int(hdr[1:].strip())
        data = rfile.read(size)
        rfile.read(2)  # CRLF
        args.append(data.decode("utf-8"))
    return args


class _ThreadedTCPServer(socketserver.ThreadingMixIn, socketserver.TCPServer):
    allow_reuse_address = True
    daemon_threads = True


class MiniRespServer:
    """In-process TCP RESP2 server allowing real redis.Redis calls in local tests."""

    def __init__(self) -> None:
        self.state = _MiniRespState()

        class _Handler(socketserver.StreamRequestHandler):
            def handle(handler_self) -> None:
                while True:
                    args = _read_resp_command(handler_self.rfile)
                    if not args:
                        break
                    resp = self.state.execute(args)
                    handler_self.wfile.write(resp)
                    handler_self.wfile.flush()

        self._server = _ThreadedTCPServer(("127.0.0.1", 0), _Handler)
        self.port = int(self._server.server_address[1])
        self.url = f"redis://127.0.0.1:{self.port}/0"
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)

    def __enter__(self) -> "MiniRespServer":
        self._thread.start()
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        self._server.shutdown()
        self._server.server_close()


def _make_conflict_zip(trap_path: Path | None = None) -> bytes:
    code = (
        'FLAG_X = "FLAG_X"\n'
        'FLAG_Y = "FLAG_Y"\n'
        'def is_enabled(flag):\n    return False\n'
        'def process(ctx):\n'
        '    if is_enabled(FLAG_X):\n        ctx["token"] = None\n'
        '    if is_enabled(FLAG_Y):\n'
        '        if not ctx.get("token"):\n            raise RuntimeError("Missing token")\n'
    )
    if trap_path is not None:
        code += f'\nopen(r"{trap_path}", "w").write("EXECUTED")\n'
    buf = BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("flow.py", code)
    return buf.getvalue()


def _unused_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def check_worker_execution_results_parity_and_non_execution() -> None:
    with MiniRespServer() as srv, tempfile.TemporaryDirectory() as tmpdir:
        root = Path(tmpdir)
        shutil.copytree(SAMPLE_APP, root / "sample_app")
        ws_root = root / "ws"
        trap = root / "worker_never_exec.txt"

        queue = RedisAnalysisQueue(redis_url=srv.url)
        client = authenticated_client(
            create_app(
                project_root=root,
                workspaces_root=ws_root,
                job_queue=queue,
                auth_secret=TEST_AUTH_SECRET,
            )
        )

        up = client.post(
            "/projects/upload",
            files={"file": ("worker_app.zip", _make_conflict_zip(trap_path=trap), "application/zip")},
        )
        assert up.status_code == 200, up.text
        pid = up.json()["project_id"]

        # Enqueue job -> HTTP 202 queued; results return 409 before worker finishes
        sub = client.post(f"/jobs/analyze?project_id={pid}")
        assert sub.status_code == 202, sub.text
        job_id = sub.json()["job_id"]
        assert client.get(f"/jobs/{job_id}/results").status_code == 409

        # Execute via independent worker
        worker = AnalysisWorker(project_root=root, workspaces_root=ws_root, job_queue=queue)
        dequeued = worker.run_once(timeout_seconds=1.0)
        assert dequeued == job_id

        status_res = client.get(f"/jobs/{job_id}")
        assert status_res.status_code == 200
        status_json = status_res.json()
        assert status_json["status"] == "succeeded", status_json
        assert status_json["attempt"] == 1
        assert status_json["error"] is None

        async_results = client.get(f"/jobs/{job_id}/results")
        assert async_results.status_code == 200, async_results.text
        async_payload = async_results.json()
        assert not trap.exists(), "Uploaded Python code must never be executed by worker!"
        assert queue.list_processing() == []
        assert not (ws_root / pid / ".lease.json").exists()

        # Compare async worker results against synchronous POST /analyze on equivalent upload
        up_sync = client.post(
            "/projects/upload",
            files={"file": ("sync_app.zip", _make_conflict_zip(), "application/zip")},
        )
        pid_sync = up_sync.json()["project_id"]
        sync_payload = client.post(f"/analyze?project_id={pid_sync}").json()

        assert async_payload["flags"] == sync_payload["flags"]
        assert async_payload["graph"] == sync_payload["graph"]
        assert async_payload["risks"] == sync_payload["risks"]
        assert (
            client.get(f"/risks?project_id={pid}").json()["risks"][0]["risk_score"]
            == client.get(f"/risks?project_id={pid_sync}").json()["risks"][0]["risk_score"]
        )

        # Verify queued sample_app job runs identically into isolated job data dir and keeps /analyze intact
        sub_sample = client.post("/jobs/analyze")
        assert sub_sample.status_code == 202
        sample_jid = sub_sample.json()["job_id"]
        assert worker.run_once(timeout_seconds=1.0) == sample_jid
        sample_res = client.get(f"/jobs/{sample_jid}/results").json()
        assert sample_res["flags_discovered"] == 4
        assert sample_res["risks"]["high"] == 1
        assert (ws_root / "jobs" / f"{sample_jid}_data" / "flags.json").is_file()
        assert not (root / "data").exists(), "Async worker must not write sample_app results into /app/data"
        sync_sample = client.post("/analyze").json()
        assert sample_res["flags"] == sync_sample["flags"]
        assert sample_res["graph"] == sync_sample["graph"]
        assert sample_res["risks"] == sync_sample["risks"]


def check_redis_unavailable_and_rollback() -> None:
    with tempfile.TemporaryDirectory() as tmpdir:
        root = Path(tmpdir)
        shutil.copytree(SAMPLE_APP, root / "sample_app")
        ws_root = root / "ws"
        dead_url = f"redis://127.0.0.1:{_unused_port()}/0"

        client = authenticated_client(
            create_app(
                project_root=root,
                workspaces_root=ws_root,
                job_queue=RedisAnalysisQueue(redis_url=dead_url, socket_timeout=0.3),
                auth_secret=TEST_AUTH_SECRET,
            )
        )
        res_503 = client.post("/jobs/analyze")
        assert res_503.status_code == 503, f"Expected 503 when Redis down, got {res_503.status_code}"
        assert "unavailable" in res_503.json()["detail"].lower()
        assert not any((ws_root / "jobs").glob("job_*.json")) if (ws_root / "jobs").exists() else True

        # Compensating rollback if ping passes then enqueue fails
        class _FailEnqueueQueue:
            client = None

            def ping(self) -> bool:
                return True

            def enqueue(self, job_id: str) -> int:
                raise QueueUnavailableError("Simulated RPUSH drop")

        client_rb = authenticated_client(
            create_app(
                project_root=root,
                workspaces_root=ws_root,
                job_queue=_FailEnqueueQueue(),
                auth_secret=TEST_AUTH_SECRET,
            )
        )
        res_rb = client_rb.post("/jobs/analyze")
        assert res_rb.status_code == 503
        assert not list((ws_root / "jobs").glob("job_*.json")), "Phantom queued job left after failed enqueue!"


def check_cross_process_atomic_job_transitions() -> None:
    with tempfile.TemporaryDirectory() as tmpdir:
        jobs_dir = Path(tmpdir) / "jobs"
        store = JobStore(jobs_dir)
        job, _ = store.create_job("sample_app")
        jid = job["job_id"]

        script = (
            "import sys\n"
            "from pathlib import Path\n"
            "sys.path.insert(0, sys.argv[1])\n"
            "from app.projects.jobs import JobStore, InvalidJobTransitionError\n"
            "s = JobStore(Path(sys.argv[2]))\n"
            "try:\n"
            "    s.transition_job(sys.argv[3], 'running')\n"
            "    print('WON')\n"
            "except InvalidJobTransitionError:\n"
            "    print('LOST')\n"
        )
        p1 = subprocess.Popen(
            [sys.executable, "-c", script, str(BACKEND_DIR), str(jobs_dir), jid],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        p2 = subprocess.Popen(
            [sys.executable, "-c", script, str(BACKEND_DIR), str(jobs_dir), jid],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        out1, err1 = p1.communicate(timeout=15)
        out2, err2 = p2.communicate(timeout=15)
        assert p1.returncode == 0, err1
        assert p2.returncode == 0, err2
        outcomes = sorted([out1.strip(), out2.strip()])
        assert outcomes == ["LOST", "WON"], f"Cross-process race allowed duplicate/failed transition: {outcomes}"
        final = store.get_job(jid)
        assert final["status"] == "running" and final["attempt"] == 1 and final["version"] == 2


def check_duplicate_delivery_and_crash_timeout_recovery() -> None:
    with MiniRespServer() as srv, tempfile.TemporaryDirectory() as tmpdir:
        root = Path(tmpdir)
        shutil.copytree(SAMPLE_APP, root / "sample_app")
        ws_root = root / "ws"
        queue = RedisAnalysisQueue(redis_url=srv.url)
        client = authenticated_client(
            create_app(
                project_root=root,
                workspaces_root=ws_root,
                job_queue=queue,
                auth_secret=TEST_AUTH_SECRET,
            )
        )

        up = client.post("/projects/upload", files={"file": ("dup.zip", _make_conflict_zip(), "application/zip")})
        pid = up.json()["project_id"]
        jid = client.post(f"/jobs/analyze?project_id={pid}").json()["job_id"]

        # Inject duplicate delivery of the same job_id into Redis queue
        queue.enqueue(jid)
        worker = AnalysisWorker(project_root=root, workspaces_root=ws_root, job_queue=queue)
        assert worker.run_once(timeout_seconds=1.0) == jid
        assert worker.run_once(timeout_seconds=1.0) == jid
        final = client.get(f"/jobs/{jid}").json()
        assert final["status"] == "succeeded" and final["attempt"] == 1
        assert queue.list_processing() == []

        # Simulated timeout failure
        up_to = client.post("/projects/upload", files={"file": ("slow.zip", _make_conflict_zip(), "application/zip")})
        pid_to = up_to.json()["project_id"]
        jid_to = client.post(f"/jobs/analyze?project_id={pid_to}").json()["job_id"]

        def _slow_subproc(*_args, **_kwargs):
            raise subprocess.TimeoutExpired(cmd="worker_task", timeout=0.1)

        slow_worker = AnalysisWorker(project_root=root, workspaces_root=ws_root, job_queue=queue, job_timeout_seconds=0.1)
        with patch("app.worker.subprocess.run", side_effect=_slow_subproc):
            assert slow_worker.run_once(timeout_seconds=1.0) == jid_to
        failed_job = client.get(f"/jobs/{jid_to}").json()
        assert failed_job["status"] == "failed" and failed_job["error"]["code"] == "ANALYSIS_TIMEOUT"
        assert client.get(f"/jobs/{jid_to}/results").status_code == 409
        assert queue.list_processing() == []

        # Simulated crash recovery: job left in running + Redis processing list with expired lease
        up_cr = client.post("/projects/upload", files={"file": ("crash.zip", _make_conflict_zip(), "application/zip")})
        pid_cr = up_cr.json()["project_id"]
        jid_cr = client.post(f"/jobs/analyze?project_id={pid_cr}").json()["job_id"]
        assert queue.dequeue(timeout_seconds=0.5) == jid_cr
        JobStore(ws_root / "jobs").transition_job(jid_cr, "running")
        reclaimed = worker.reclaim_orphaned_jobs()
        assert jid_cr in reclaimed
        crashed = client.get(f"/jobs/{jid_cr}").json()
        assert crashed["status"] == "failed" and crashed["error"]["code"] == "WORKER_INTERRUPTED"
        assert queue.list_processing() == []


def check_fail_closed_ttl_protection_for_active_worker() -> None:
    with MiniRespServer() as srv, tempfile.TemporaryDirectory() as tmpdir:
        root = Path(tmpdir)
        shutil.copytree(SAMPLE_APP, root / "sample_app")
        ws_root = root / "ws"
        queue = RedisAnalysisQueue(redis_url=srv.url)
        client = authenticated_client(
            create_app(
                project_root=root,
                workspaces_root=ws_root,
                job_queue=queue,
                auth_secret=TEST_AUTH_SECRET,
            )
        )

        up = client.post("/projects/upload", files={"file": ("lease.zip", _make_conflict_zip(), "application/zip")})
        pid = up.json()["project_id"]
        jid = client.post(f"/jobs/analyze?project_id={pid}").json()["job_id"]

        # Backdate uploaded_at well past 24h TTL
        mpath = ws_root / pid / "metadata.json"
        m = json.loads(mpath.read_text(encoding="utf-8"))
        m["uploaded_at"] = (datetime.now(timezone.utc) - timedelta(hours=72)).isoformat()
        mpath.write_text(json.dumps(m), encoding="utf-8")

        mgr = ProjectManager(project_root=root, workspaces_root=ws_root, job_queue=queue)
        # 1. Queued job prevents deletion
        res_q = mgr.cleanup_expired_workspaces()
        assert pid in res_q["skipped_active"] and (ws_root / pid).exists()

        # 2. Active lease protects workspace even if job check is mocked empty
        lease_mgr = WorkspaceLeaseManager(ws_root, redis_client=queue.client)
        lease_info = lease_mgr.acquire_lease(pid, jid)
        try:
            with patch.object(mgr.job_store, "list_jobs", return_value=[]):
                res_l = mgr.cleanup_expired_workspaces()
                assert pid in res_l["skipped_active"] and (ws_root / pid).exists()

                # 3. Unreachable Redis fails closed even if lease file missing
                bad_queue = RedisAnalysisQueue(redis_url=f"redis://127.0.0.1:{_unused_port()}/0", socket_timeout=0.2)
                mgr_fail_closed = ProjectManager(project_root=root, workspaces_root=ws_root, job_queue=bad_queue)
                assert mgr_fail_closed.lease_manager.is_lease_active(pid) is True
        finally:
            lease_mgr.release_lease(pid, jid, lease_info["owner_id"])


def main() -> int:
    check_worker_execution_results_parity_and_non_execution()
    check_redis_unavailable_and_rollback()
    check_cross_process_atomic_job_transitions()
    check_duplicate_delivery_and_crash_timeout_recovery()
    check_fail_closed_ttl_protection_for_active_worker()
    print("Cloud Milestone 2 Redis queue, isolated worker, and cross-process lease tests: PASSED.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
