"""Security & authorization regression suite for FlagLens Cloud Milestones 4 & 5.

Covers:
1. Fail-closed behavior when FLAGLENS_AUTH_SECRET is missing or short (and strict deployment mode)
2. User registration, login, constant-time/hashed scrypt passwords, session expiration, and logout revocation
3. Cross-user uploaded project isolation (GET /projects, GET /projects/{id}, DELETE, POST /analyze, /flags, /graph, /risks, /results, /explanations)
4. Cross-user job & result isolation (/jobs/analyze deduplication & idempotency isolation, GET /jobs/{id}, GET /jobs/{id}/results) including on shared sample_app
5. Worker ownership integrity & resistance to Redis queue tampering / mismatched metadata
6. Safe fail-closed legacy unowned workspace & job handling + explicit migration helper
7. Trusted explicit CORS origin enforcement (no wildcard '*' with allow_credentials=True)
8. Static-only non-execution guarantee on uploaded Python projects

From the flaglens folder:

    python backend/test_auth_and_cloud_security.py
"""

from __future__ import annotations

from io import BytesIO
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import zipfile

from fastapi.testclient import TestClient

BACKEND_DIR = Path(__file__).resolve().parent
PROJECT_ROOT = BACKEND_DIR.parent
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from app.api.main import create_app  # noqa: E402
from app.projects.auth import (  # noqa: E402
    AuthService,
    InvalidTokenError,
    hash_password,
    verify_password,
)
from app.projects.jobs import JobAccessDeniedError, JobStore  # noqa: E402
from app.projects.manager import ProjectAccessDeniedError, ProjectManager  # noqa: E402
from app.projects.queue import RedisAnalysisQueue  # noqa: E402
from app.worker import AnalysisWorker  # noqa: E402
from auth_test_utils import TEST_AUTH_SECRET, register_user_headers  # noqa: E402
from test_worker_milestone2 import MiniRespServer  # noqa: E402

SAMPLE_APP = PROJECT_ROOT / "sample_app"


def _zip_code(code: str) -> bytes:
    buf = BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("app.py", code)
    return buf.getvalue()


def check_fail_closed_configuration_and_cors() -> None:
    with tempfile.TemporaryDirectory() as tmpdir:
        root = Path(tmpdir)
        shutil.copytree(SAMPLE_APP, root / "sample_app")
        ws = root / "ws"

        # 1. Missing/short FLAGLENS_AUTH_SECRET -> /health stays 200, all auth & data routes fail closed (503)
        old_secret = os.environ.pop("FLAGLENS_AUTH_SECRET", None)
        try:
            client_unconf = TestClient(
                create_app(project_root=root, workspaces_root=ws, auth_secret="")
            )
            assert client_unconf.get("/health").status_code == 200
            cfg = client_unconf.get("/auth/config").json()
            assert cfg["auth_required"] is True and cfg["auth_ready"] is False
            for method, path in (
                ("POST", "/auth/register"),
                ("POST", "/auth/login"),
                ("GET", "/projects"),
                ("POST", "/analyze"),
                ("POST", "/jobs/analyze"),
                ("GET", "/flags"),
            ):
                resp = (
                    client_unconf.post(path, json={"username": "alice", "password": "Password_123!"})
                    if method == "POST"
                    else client_unconf.get(path)
                )
                assert resp.status_code == 503, f"Expected 503 on {method} {path}, got {resp.status_code}"

            # Short (< 32 char) secret also fails closed
            client_short = TestClient(
                create_app(project_root=root, workspaces_root=ws, auth_secret="too-short-secret")
            )
            assert client_short.get("/projects").status_code == 503
        finally:
            if old_secret is not None:
                os.environ["FLAGLENS_AUTH_SECRET"] = old_secret

        # 2. Strict / production deployment mode refuses missing secret or wildcard / missing CORS
        for kwargs in (
            {"auth_secret": "", "cors_origins": ["https://flaglens.example.com"], "strict_config": True},
            {"auth_secret": TEST_AUTH_SECRET, "cors_origins": ["*"], "strict_config": True},
            {"auth_secret": TEST_AUTH_SECRET, "cors_origins": [], "strict_config": True},
            {"auth_secret": TEST_AUTH_SECRET, "cors_origins": ["http://remote.example.com"], "strict_config": True},
        ):
            try:
                create_app(project_root=root, workspaces_root=ws, **kwargs)
                raise AssertionError(f"Expected strict config RuntimeError for {kwargs}")
            except RuntimeError:
                pass

        # 3. Non-wildcard explicit CORS works for trusted origin and blocks untrusted origin
        app_cors = create_app(
            project_root=root,
            workspaces_root=ws,
            auth_secret=TEST_AUTH_SECRET,
            cors_origins=["https://app.flaglens.local"],
            strict_config=True,
        )
        c_cors = TestClient(app_cors)
        ok_pre = c_cors.options(
            "/jobs/analyze",
            headers={
                "Origin": "https://app.flaglens.local",
                "Access-Control-Request-Method": "POST",
                "Access-Control-Request-Headers": "authorization,content-type",
            },
        )
        assert ok_pre.status_code == 200
        assert ok_pre.headers.get("access-control-allow-origin") == "https://app.flaglens.local"
        assert ok_pre.headers.get("access-control-allow-origin") != "*"

        bad_pre = c_cors.options(
            "/jobs/analyze",
            headers={
                "Origin": "https://evil.attacker.invalid",
                "Access-Control-Request-Method": "POST",
            },
        )
        assert "access-control-allow-origin" not in bad_pre.headers


def check_credentials_sessions_expiration_and_logout() -> None:
    with tempfile.TemporaryDirectory() as tmpdir:
        root = Path(tmpdir)
        shutil.copytree(SAMPLE_APP, root / "sample_app")
        ws = root / "ws"

        # Password hashing uses scrypt with per-password random salt
        h1 = hash_password("CorrectHorse_99!")
        h2 = hash_password("CorrectHorse_99!")
        assert h1.startswith("scrypt$") and h1 != h2
        assert verify_password("CorrectHorse_99!", h1)
        assert not verify_password("WrongPassword_99!", h1)

        app = create_app(
            project_root=root,
            workspaces_root=ws,
            auth_secret=TEST_AUTH_SECRET,
            session_ttl_seconds=60,
        )
        client = TestClient(app)

        # Missing / invalid credentials -> 401
        assert client.get("/projects").status_code == 401
        assert client.post("/analyze").status_code == 401
        assert client.post("/projects/upload", files={"file": ("x.zip", _zip_code("x=1\n"), "application/zip")}).status_code == 401
        assert client.get("/auth/me", headers={"Authorization": "Bearer forged.token.value"}).status_code == 401
        assert client.post("/auth/login", json={"username": "nobody", "password": "Password_123!"}).status_code == 401

        # Register + duplicate check -> 409; weak password -> 400
        assert client.post("/auth/register", json={"username": "alice", "password": "short"}).status_code == 400
        hdrs_alice, reg_data = register_user_headers(client, username="alice", password="AlicePassword_99!")
        assert client.post("/auth/register", json={"username": "Alice", "password": "AlicePassword_99!"}).status_code == 409

        # On disk, password hash never contains plaintext password
        users_text = (ws / "auth" / "users.json").read_text(encoding="utf-8")
        assert "AlicePassword_99!" not in users_text

        # /auth/me works while active, fails 401 immediately after /auth/logout
        me = client.get("/auth/me", headers=hdrs_alice)
        assert me.status_code == 200 and me.json()["user"]["username"] == "alice"
        assert client.post("/auth/logout", headers=hdrs_alice).status_code == 200
        assert client.get("/auth/me", headers=hdrs_alice).status_code == 401
        assert client.get("/projects", headers=hdrs_alice).status_code == 401

        # Session expiration enforcement
        auth_svc = AuthService(ws / "auth", auth_secret=TEST_AUTH_SECRET, session_ttl_seconds=1)
        login_res = auth_svc.login("alice", "AlicePassword_99!")
        token = login_res["access_token"]
        # Tamper expires_at on stored session to simulate expiry deterministically
        sess_path = ws / "auth" / "sessions.json"
        sess_data = json.loads(sess_path.read_text(encoding="utf-8"))
        for rec in sess_data["sessions"].values():
            rec["expires_at"] = "2020-01-01T00:00:00+00:00"
        sess_path.write_text(json.dumps(sess_data), encoding="utf-8")
        try:
            auth_svc.authenticate_token(token)
            raise AssertionError("Expected InvalidTokenError for expired session")
        except InvalidTokenError:
            pass
        assert client.get("/projects", headers={"Authorization": f"Bearer {token}"}).status_code == 401


def check_cross_user_project_and_job_isolation() -> None:
    with MiniRespServer() as srv, tempfile.TemporaryDirectory() as tmpdir:
        root = Path(tmpdir)
        shutil.copytree(SAMPLE_APP, root / "sample_app")
        ws = root / "ws"
        trap = root / "never_exec.txt"
        queue = RedisAnalysisQueue(redis_url=srv.url)

        app = create_app(
            project_root=root,
            workspaces_root=ws,
            job_queue=queue,
            auth_secret=TEST_AUTH_SECRET,
        )
        client = TestClient(app)
        hdrs_alice, alice_info = register_user_headers(client, username="alice_owner", password="AlicePassword_99!")
        hdrs_bob, bob_info = register_user_headers(client, username="bob_other", password="BobPassword_99!")
        alice_uid = alice_info["user"]["user_id"]

        # Alice uploads a private project
        code = (
            f'open(r"{trap}", "w").write("RAN")\n'
            'FLAG_A = "FLAG_A"\nFLAG_B = "FLAG_B"\n'
            'def is_enabled(f): return False\n'
            'def run(ctx):\n    if is_enabled(FLAG_A): ctx["k"] = 1\n    if is_enabled(FLAG_B): ctx["k"] = 2\n'
        )
        up = client.post(
            "/projects/upload",
            files={"file": ("alice_proj.zip", _zip_code(code), "application/zip")},
            headers=hdrs_alice,
        )
        assert up.status_code == 200, up.text
        alice_pid = up.json()["project_id"]
        assert up.json()["owner_id"] == alice_uid

        # Both Alice and Bob see sample_app; ONLY Alice sees alice_pid
        alice_list = {p["project_id"] for p in client.get("/projects", headers=hdrs_alice).json()["projects"]}
        bob_list = {p["project_id"] for p in client.get("/projects", headers=hdrs_bob).json()["projects"]}
        assert "sample_app" in alice_list and alice_pid in alice_list
        assert "sample_app" in bob_list and alice_pid not in bob_list

        # Bob cannot read, analyze, inspect, submit jobs, or delete Alice's project (403 Forbidden)
        assert client.get(f"/projects/{alice_pid}", headers=hdrs_bob).status_code == 403
        assert client.post(f"/analyze?project_id={alice_pid}", headers=hdrs_bob).status_code == 403
        assert client.post("/analyze", json={"project_id": alice_pid}, headers=hdrs_bob).status_code == 403
        assert client.post(f"/jobs/analyze?project_id={alice_pid}", headers=hdrs_bob).status_code == 403
        assert client.get(f"/flags?project_id={alice_pid}", headers=hdrs_bob).status_code == 403
        assert client.get(f"/graph?project_id={alice_pid}", headers=hdrs_bob).status_code == 403
        assert client.get(f"/risks?project_id={alice_pid}", headers=hdrs_bob).status_code == 403
        assert client.get(f"/results?project_id={alice_pid}", headers=hdrs_bob).status_code == 403
        assert client.get(f"/explanations?project_id={alice_pid}", headers=hdrs_bob).status_code == 403
        assert client.delete(f"/projects/{alice_pid}", headers=hdrs_bob).status_code == 403
        assert (ws / alice_pid).is_dir()

        # Alice runs async job on her project; worker completes and preserves ownership
        sub_alice = client.post(
            f"/jobs/analyze?project_id={alice_pid}",
            headers={**hdrs_alice, "Idempotency-Key": "shared-key-test"},
        )
        assert sub_alice.status_code == 202
        alice_jid = sub_alice.json()["job_id"]

        worker = AnalysisWorker(project_root=root, workspaces_root=ws, job_queue=queue)
        assert worker.run_once(timeout_seconds=1.0) == alice_jid
        assert not trap.exists(), "Uploaded Python code must never execute!"

        assert client.get(f"/jobs/{alice_jid}", headers=hdrs_alice).status_code == 200
        assert client.get(f"/jobs/{alice_jid}/results", headers=hdrs_alice).status_code == 200
        # Bob blocked from Alice's job status & results -> 403
        assert client.get(f"/jobs/{alice_jid}", headers=hdrs_bob).status_code == 403
        assert client.get(f"/jobs/{alice_jid}/results", headers=hdrs_bob).status_code == 403

        # Shared sample_app jobs are ALSO isolated per owner (no deduplication/idempotency/result leak)
        s_alice = client.post(
            "/jobs/analyze",
            headers={**hdrs_alice, "Idempotency-Key": "same-sample-key"},
        )
        s_bob = client.post(
            "/jobs/analyze",
            headers={**hdrs_bob, "Idempotency-Key": "same-sample-key"},
        )
        assert s_alice.status_code == 202 and s_bob.status_code == 202
        assert s_alice.json()["job_id"] != s_bob.json()["job_id"]
        assert client.get(f"/jobs/{s_alice.json()['job_id']}", headers=hdrs_bob).status_code == 403
        assert worker.run_once(timeout_seconds=1.0) == s_alice.json()["job_id"]
        assert client.get(f"/jobs/{s_alice.json()['job_id']}/results", headers=hdrs_bob).status_code == 403
        assert client.get(f"/jobs/{s_alice.json()['job_id']}/results", headers=hdrs_alice).status_code == 200

        # Bob cannot delete sample_app (403); Alice CAN delete her own finished project, then results return 404/410
        assert client.delete("/projects/sample_app", headers=hdrs_bob).status_code == 403
        del_ok = client.delete(f"/projects/{alice_pid}", headers=hdrs_alice)
        assert del_ok.status_code == 200 and not (ws / alice_pid).exists()
        assert client.get(f"/jobs/{alice_jid}/results", headers=hdrs_alice).status_code == 410


def check_worker_ownership_and_legacy_migration_safety() -> None:
    with MiniRespServer() as srv, tempfile.TemporaryDirectory() as tmpdir:
        root = Path(tmpdir)
        shutil.copytree(SAMPLE_APP, root / "sample_app")
        ws = root / "ws"
        queue = RedisAnalysisQueue(redis_url=srv.url)
        app = create_app(
            project_root=root,
            workspaces_root=ws,
            job_queue=queue,
            auth_secret=TEST_AUTH_SECRET,
        )
        client = TestClient(app)
        hdrs_alice, alice_info = register_user_headers(client, username="alice_mig", password="AlicePassword_99!")
        alice_uid = alice_info["user"]["user_id"]

        # 1. Tampered Redis message cannot create/override ownership
        tampered_msg = '{"job_id":"job_20261223_000000_fake","owner_id":"attacker"}'
        queue.enqueue(tampered_msg)
        worker = AnalysisWorker(project_root=root, workspaces_root=ws, job_queue=queue)
        assert worker.run_once(timeout_seconds=1.0) == tampered_msg
        assert queue.list_processing() == []
        assert not (ws / "jobs").exists() or not list((ws / "jobs").glob("job_*.json"))

        # 2. Mismatched metadata vs job owner fails closed in worker with OWNERSHIP_MISMATCH
        up = client.post(
            "/projects/upload",
            files={"file": ("mismatch.zip", _zip_code("x = 1\n"), "application/zip")},
            headers=hdrs_alice,
        )
        pid = up.json()["project_id"]
        jid = client.post(f"/jobs/analyze?project_id={pid}", headers=hdrs_alice).json()["job_id"]
        # Simulate tampered workspace metadata owner_id
        meta_path = ws / pid / "metadata.json"
        meta = json.loads(meta_path.read_text(encoding="utf-8"))
        meta["owner_id"] = "usr_tampered_99999999"
        meta_path.write_text(json.dumps(meta), encoding="utf-8")

        assert worker.run_once(timeout_seconds=1.0) == jid
        failed = client.get(f"/jobs/{jid}", headers=hdrs_alice).json()
        assert failed["status"] == "failed" and failed["error"]["code"] == "OWNERSHIP_MISMATCH"
        assert failed["owner_id"] == alice_uid
        assert not (ws / pid / "data" / "flags.json").exists()

        # 3. Pre-Milestone-4 legacy unowned workspace & legacy unowned job remain readable on disk
        #    for cleanup/consistency, but FAIL CLOSED for HTTP users until explicitly migrated.
        legacy_pid = "proj_20260101_000000_legacy01"
        legacy_dir = ws / legacy_pid
        (legacy_dir / "source").mkdir(parents=True, exist_ok=True)
        (legacy_dir / "data").mkdir(parents=True, exist_ok=True)
        (legacy_dir / "source" / "legacy.py").write_text('def f(): return False\n', encoding="utf-8")
        (legacy_dir / "metadata.json").write_text(
            json.dumps(
                {
                    "project_id": legacy_pid,
                    "project_name": "legacy_proj",
                    "source_type": "uploaded",
                    "uploaded_at": "2026-12-23T00:00:00+00:00",
                }
            ),
            encoding="utf-8",
        )
        store = JobStore(ws / "jobs")
        legacy_job, _ = store.create_job(legacy_pid, owner_id=None)
        legacy_jid = legacy_job["job_id"]

        listed = {p["project_id"] for p in client.get("/projects", headers=hdrs_alice).json()["projects"]}
        assert legacy_pid not in listed
        assert client.get(f"/projects/{legacy_pid}", headers=hdrs_alice).status_code == 403
        assert client.get(f"/jobs/{legacy_jid}", headers=hdrs_alice).status_code == 403

        # Explicit admin migration (dry_run=True then dry_run=False) claims ownership safely
        mgr = ProjectManager(project_root=root, workspaces_root=ws, job_queue=queue)
        dry_ws = mgr.migrate_legacy_workspaces(target_owner_id=alice_uid, dry_run=True)
        assert legacy_pid in dry_ws["migrated"]
        assert client.get(f"/projects/{legacy_pid}", headers=hdrs_alice).status_code == 403
        mgr.migrate_legacy_workspaces(target_owner_id=alice_uid, dry_run=False)
        store.migrate_legacy_ownership(target_owner_id=alice_uid, dry_run=False)
        assert client.get(f"/projects/{legacy_pid}", headers=hdrs_alice).status_code == 200
        assert client.get(f"/jobs/{legacy_jid}", headers=hdrs_alice).status_code == 200


def check_prod_compose_and_docs() -> None:
    prod_compose = PROJECT_ROOT / "compose.prod.yaml"
    env_example = PROJECT_ROOT / ".env.example"
    readiness_doc = PROJECT_ROOT / "docs" / "CLOUD_DEPLOYMENT_READINESS.md"
    security_doc = PROJECT_ROOT / "docs" / "SECURITY_MODEL.md"
    assert prod_compose.is_file() and env_example.is_file()
    assert readiness_doc.is_file() and security_doc.is_file()

    prod_text = prod_compose.read_text(encoding="utf-8")
    assert "FLAGLENS_ENV: production" in prod_text
    assert 'FLAGLENS_STRICT_CONFIG: "true"' in prod_text
    assert "FLAGLENS_AUTH_SECRET: ${FLAGLENS_AUTH_SECRET:?" in prod_text
    assert "FLAGLENS_CORS_ORIGINS: ${FLAGLENS_CORS_ORIGINS:?" in prod_text
    assert "${FLAGLENS_REDIS_PASSWORD:?" in prod_text
    assert "--requirepass" in prod_text
    assert "$$REDIS_PASSWORD" in prod_text
    import re
    unescaped = re.findall(r"(?<!\$)\$REDIS_PASSWORD\b", prod_text)
    assert not unescaped, f"compose.prod.yaml must escape $REDIS_PASSWORD as $$REDIS_PASSWORD: {unescaped}"
    assert "internal: true" in prod_text
    assert "read_only: true" in prod_text
    assert "127.0.0.1:8000:8000" in prod_text
    assert "flaglens_redis_data:" in prod_text
    assert "flaglens_workspaces:" in prod_text

    # Unconditional regression check on the redis service block & port metadata helper
    from test_v8_docker import assert_no_published_host_ports

    redis_block_match = re.search(r"(?ms)^  redis:\n(.*?)(?=^  \S|\Z)", prod_text)
    assert redis_block_match, "Missing redis service block in compose.prod.yaml"
    redis_block = redis_block_match.group(1)
    assert not re.search(r"(?m)^\s+ports:\s*$", redis_block), "compose.prod.yaml redis service must not declare ports"
    assert "user: redis" in redis_block
    assert "no-new-privileges:true" in redis_block
    assert "read_only: true" in redis_block
    assert "flaglens_internal" in redis_block
    assert "--requirepass" in redis_block and "REDISCLI_AUTH" in redis_block

    # 1. Internal exposed 6379/tcp (no host bindings) is allowed
    assert_no_published_host_ports("{}", '{"6379/tcp": null}', "")
    assert_no_published_host_ports("null", '{"6379/tcp": []}', "")
    # 2. Published host ports on Redis are rejected fail-closed
    for bad_host, bad_net, bad_port in (
        ('{"6379/tcp": [{"HostIp": "127.0.0.1", "HostPort": "6379"}]}', '{"6379/tcp": null}', ""),
        ("{}", '{"6379/tcp": [{"HostIp": "0.0.0.0", "HostPort": "6379"}]}', ""),
        ("{}", '{"6379/tcp": null}', "6379/tcp -> 127.0.0.1:6379"),
    ):
        try:
            assert_no_published_host_ports(bad_host, bad_net, bad_port)
            raise AssertionError("Expected assert_no_published_host_ports to reject host port binding")
        except AssertionError as exc:
            if "Expected assert_no_published_host_ports" in str(exc):
                raise

    try:
        import yaml  # type: ignore

        pdata = yaml.safe_load(prod_text)
        svcs = pdata["services"]
        assert "127.0.0.1:8000:8000" in svcs["flaglens-backend"]["ports"]
        assert not svcs["redis"].get("ports")
        assert not svcs["flaglens-worker"].get("ports")
        assert svcs["redis"]["networks"] == ["flaglens_internal"]
        assert svcs["flaglens-worker"]["networks"] == ["flaglens_internal"]
        assert "ALL" in svcs["redis"]["cap_drop"]
        assert "ALL" in svcs["flaglens-worker"]["cap_drop"]
        assert "ALL" in svcs["flaglens-backend"]["cap_drop"]
        redis_cmd = " ".join(svcs["redis"]["command"])
        redis_hc = " ".join(svcs["redis"]["healthcheck"]["test"])
        assert "$$REDIS_PASSWORD" in redis_cmd and "--requirepass" in redis_cmd
        assert "$$REDIS_PASSWORD" in redis_hc and "REDISCLI_AUTH" in redis_hc
    except ImportError:
        pass

    # Prove app.api.main fails closed at subprocess boot in production mode if secret or CORS invalid
    for bad_env in (
        {"FLAGLENS_ENV": "production", "FLAGLENS_STRICT_CONFIG": "true", "FLAGLENS_CORS_ORIGINS": "https://flaglens.example.com"},
        {"FLAGLENS_ENV": "production", "FLAGLENS_STRICT_CONFIG": "true", "FLAGLENS_AUTH_SECRET": TEST_AUTH_SECRET, "FLAGLENS_CORS_ORIGINS": "*"},
    ):
        env = {k: v for k, v in os.environ.items() if k not in {"FLAGLENS_AUTH_SECRET", "FLAGLENS_CORS_ORIGINS", "FLAGLENS_ENV", "FLAGLENS_STRICT_CONFIG"}}
        env.update(bad_env)
        env["PYTHONPATH"] = str(BACKEND_DIR)
        res = subprocess.run(
            [sys.executable, "-c", "import app.api.main"],
            cwd=PROJECT_ROOT,
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )
        assert res.returncode != 0, f"Expected fail-closed startup exit under {bad_env}"


def main() -> int:
    check_fail_closed_configuration_and_cors()
    check_credentials_sessions_expiration_and_logout()
    check_cross_user_project_and_job_isolation()
    check_worker_ownership_and_legacy_migration_safety()
    check_prod_compose_and_docs()
    print("Cloud Milestones 4 & 5 authentication, ownership, CORS, and migration security tests: PASSED.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
