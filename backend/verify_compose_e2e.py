"""End-to-end Docker Compose integration verification (API -> Redis -> Worker).

Designed to run inside the flaglens-backend container via:
    docker compose exec -T flaglens-backend python - < backend/verify_compose_e2e.py
"""

from __future__ import annotations

import argparse
from datetime import datetime, timedelta, timezone
from io import BytesIO
import json
import os
from pathlib import Path
import secrets
import shutil
import sys
import time
import urllib.error
import urllib.request
import zipfile

import redis

from app.projects.manager import ProjectManager

API_BASE = os.environ.get("FLAGLENS_E2E_API_URL", "http://127.0.0.1:8000").rstrip("/")
REDIS_URL = os.environ.get("FLAGLENS_REDIS_URL", "redis://redis:6379/0")
PROJECT_ROOT = Path(os.environ.get("FLAGLENS_PROJECT_ROOT", "/app"))
WORKSPACES_ROOT = Path(os.environ.get("FLAGLENS_WORKSPACES_ROOT", "/var/lib/flaglens/workspaces"))
TRAP_PATH = Path(os.environ.get("FLAGLENS_TRAP_PATH", "/tmp/flaglens_compose_trap.txt"))
_AUTH_HEADERS: dict[str, str] = {}


def _safe_diag(
    *,
    job_id: str | None = None,
    job: dict | None = None,
    http_status: int | None = None,
    payload: dict | None = None,
) -> str:
    """Format safe diagnostics for CI assertion failures without secrets or host paths."""
    parts: list[str] = []
    if job_id:
        parts.append(f"job_id={job_id}")
    if job is not None:
        parts.append(f"status={job.get('status')}")
        parts.append(f"attempt={job.get('attempt')}")
        if job.get("stage") is not None:
            parts.append(f"stage={job.get('stage')}")
        if job.get("error") is not None:
            parts.append(f"worker_error={job.get('error')}")
    if http_status is not None:
        parts.append(f"http_status={http_status}")
    if payload is not None:
        safe_keys = {
            k: payload[k]
            for k in (
                "status",
                "detail",
                "source_type",
                "flags_discovered",
                "graph",
                "risks",
                "error",
                "deduplicated",
            )
            if k in payload
        }
        parts.append(f"results_available={'flags' in payload and 'risks' in payload}")
        parts.append(f"response={safe_keys}")
    return " | ".join(parts)


def _http_json(
    method: str,
    path: str,
    *,
    body: bytes | None = None,
    headers: dict[str, str] | None = None,
    timeout: float = 30.0,
    include_auth: bool = True,
) -> tuple[int, dict]:
    merged_headers = dict(_AUTH_HEADERS) if include_auth else {}
    if headers:
        merged_headers.update(headers)
    req = urllib.request.Request(
        f"{API_BASE}{path}",
        data=body,
        headers=merged_headers,
        method=method,
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read().decode("utf-8")
            return resp.status, json.loads(raw) if raw else {}
    except urllib.error.HTTPError as exc:
        raw = exc.read().decode("utf-8")
        try:
            parsed = json.loads(raw) if raw else {}
        except json.JSONDecodeError:
            parsed = {"raw": raw}
        return exc.code, parsed


def _multipart_zip(filename: str, zip_bytes: bytes) -> tuple[bytes, dict[str, str]]:
    boundary = "----FlagLensComposeE2EBoundary91a2"
    payload = b"".join(
        [
            f"--{boundary}\r\n".encode("utf-8"),
            f'Content-Disposition: form-data; name="file"; filename="{filename}"\r\n'.encode("utf-8"),
            b"Content-Type: application/zip\r\n\r\n",
            zip_bytes,
            b"\r\n",
            f"--{boundary}--\r\n".encode("utf-8"),
        ]
    )
    return payload, {"Content-Type": f"multipart/form-data; boundary={boundary}"}


def _make_zip(trap_path: Path | None = None) -> bytes:
    code = (
        'FLAG_ALPHA = "FLAG_ALPHA"\n'
        'FLAG_BETA = "FLAG_BETA"\n'
        'def is_enabled(flag):\n    return False\n'
        'def run_flow(ctx):\n'
        '    if is_enabled(FLAG_ALPHA):\n        ctx["token"] = None\n'
        '    if is_enabled(FLAG_BETA):\n'
        '        if not ctx.get("token"):\n            raise RuntimeError("Missing token")\n'
    )
    if trap_path is not None:
        code += f'\nopen("{trap_path.as_posix()}", "w").write("EXECUTED")\n'
    buf = BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("flow.py", code)
    return buf.getvalue()


def _poll_until_terminal(job_id: str, *, timeout_seconds: float = 45.0) -> dict:
    deadline = time.monotonic() + timeout_seconds
    last_payload: dict | None = None
    last_code: int | None = None
    while time.monotonic() < deadline:
        code, payload = _http_json("GET", f"/jobs/{job_id}")
        last_code, last_payload = code, payload
        assert code == 200, (
            f"Unexpected status polling job: {_safe_diag(job_id=job_id, http_status=code, payload=payload)}"
        )
        status = payload["status"]
        if status in {"succeeded", "failed", "cancelled", "expired"}:
            return payload
        time.sleep(0.25)
    raise AssertionError(
        f"Timed out polling job after {timeout_seconds}s: "
        f"{_safe_diag(job_id=job_id, job=last_payload, http_status=last_code, payload=last_payload)}"
    )


def _rpush_calls(r: redis.Redis) -> int:
    stats = r.info("commandstats")
    entry = stats.get("cmdstat_rpush") or {}
    return int(entry.get("calls", 0))


def _lrem_calls(r: redis.Redis) -> int:
    stats = r.info("commandstats")
    entry = stats.get("cmdstat_lrem") or {}
    return int(entry.get("calls", 0))


def _register_ephemeral_user() -> tuple[str, str, dict[str, str]]:
    uname = f"e2e_{secrets.token_hex(4)}"
    pw = f"E2E_{secrets.token_urlsafe(12)}"
    payload = json.dumps({"username": uname, "password": pw}).encode("utf-8")
    st, reg = _http_json(
        "POST",
        "/auth/register",
        body=payload,
        headers={"Content-Type": "application/json"},
        include_auth=False,
    )
    assert st == 201 and "access_token" in reg, f"E2E auth register failed: HTTP {st}"
    return uname, pw, {"Authorization": f"Bearer {reg['access_token']}"}


def _ensure_e2e_auth() -> None:
    if _AUTH_HEADERS:
        return
    st_unauth, _ = _http_json("GET", "/projects", include_auth=False)
    assert st_unauth == 401, f"Expected 401 for unauthenticated /projects, got {st_unauth}"
    uname, pw, _ = _register_ephemeral_user()
    # Explicitly verify POST /auth/login issues a usable session token without exposing secrets
    login_body = json.dumps({"username": uname, "password": pw}).encode("utf-8")
    st_login, login_res = _http_json(
        "POST",
        "/auth/login",
        body=login_body,
        headers={"Content-Type": "application/json"},
        include_auth=False,
    )
    assert st_login == 200 and "access_token" in login_res, f"E2E auth login failed: HTTP {st_login}"
    _AUTH_HEADERS["Authorization"] = f"Bearer {login_res['access_token']}"


def verify_full_pipeline() -> None:
    _ensure_e2e_auth()
    if TRAP_PATH.exists():
        TRAP_PATH.unlink()

    r = redis.Redis.from_url(REDIS_URL, decode_responses=True, socket_timeout=5.0)
    assert r.ping() is True, "Redis ping failed inside Compose network"

    # 1. Trusted sample_app sync baseline vs real async Redis + Worker execution
    st_sync, sync_res = _http_json("POST", "/analyze")
    assert st_sync == 200, f"Sync /analyze failed: {st_sync} {sync_res}"

    rpush_before = _rpush_calls(r)
    lrem_before = _lrem_calls(r)

    st_sub, sub_res = _http_json("POST", "/jobs/analyze")
    assert st_sub == 202, f"Expected 202 from POST /jobs/analyze, got {st_sub}: {sub_res}"
    sample_jid = sub_res["job_id"]
    assert sample_jid.startswith("job_") and sub_res["status"] == "queued"

    rpush_after = _rpush_calls(r)
    assert rpush_after > rpush_before, "Redis did not receive RPUSH for queued job"

    final_sample = _poll_until_terminal(sample_jid, timeout_seconds=45.0)
    assert final_sample["status"] == "succeeded", (
        f"sample_app job did not succeed: {_safe_diag(job_id=sample_jid, job=final_sample)}"
    )
    assert final_sample["attempt"] == 1, _safe_diag(job_id=sample_jid, job=final_sample)
    assert _lrem_calls(r) > lrem_before, "Worker did not ACK completed job via Redis LREM"
    assert r.lrange("flaglens:queue:processing", 0, -1) == []

    st_res, async_res = _http_json("GET", f"/jobs/{sample_jid}/results")
    assert st_res == 200, (
        f"Failed fetching sample_app job results: "
        f"{_safe_diag(job_id=sample_jid, job=final_sample, http_status=st_res, payload=async_res)}"
    )
    assert async_res["flags_discovered"] == sync_res["flags_discovered"] == 4, _safe_diag(
        job_id=sample_jid, job=final_sample, http_status=st_res, payload=async_res
    )
    assert async_res["flags"] == sync_res["flags"]
    assert async_res["graph"] == sync_res["graph"]
    assert async_res["risks"] == sync_res["risks"]

    # 2. Uploaded project static-only worker execution + duplicate submission idempotency
    body_up, hdr_up = _multipart_zip("compose_upload.zip", _make_zip(trap_path=TRAP_PATH))
    st_up, up_res = _http_json("POST", "/projects/upload", body=body_up, headers=hdr_up)
    assert st_up == 200, f"Upload failed: {_safe_diag(http_status=st_up, payload=up_res)}"
    pid = up_res["project_id"]

    st_u1, j_u1 = _http_json(
        "POST",
        f"/jobs/analyze?project_id={pid}",
        headers={"Idempotency-Key": "compose-e2e-dup"},
    )
    assert st_u1 == 202, f"Uploaded job submit failed: {_safe_diag(http_status=st_u1, payload=j_u1)}"
    up_jid = j_u1["job_id"]

    st_u2, j_u2 = _http_json(
        "POST",
        f"/jobs/analyze?project_id={pid}",
        headers={"Idempotency-Key": "compose-e2e-dup"},
    )
    assert st_u2 == 200 and j_u2["job_id"] == up_jid and j_u2["deduplicated"] is True, (
        f"Duplicate submission mismatch: {_safe_diag(job_id=up_jid, http_status=st_u2, payload=j_u2)}"
    )

    final_up = _poll_until_terminal(up_jid, timeout_seconds=45.0)
    assert final_up["status"] == "succeeded", (
        f"Uploaded job did not succeed: {_safe_diag(job_id=up_jid, job=final_up)}"
    )
    assert final_up["attempt"] == 1, _safe_diag(job_id=up_jid, job=final_up)
    assert not TRAP_PATH.exists(), "Uploaded Python code must NEVER execute in API container!"

    st_up_res, up_results = _http_json("GET", f"/jobs/{up_jid}/results")
    assert st_up_res == 200 and up_results.get("source_type") == "uploaded", (
        f"Unexpected uploaded job results response: "
        f"{_safe_diag(job_id=up_jid, job=final_up, http_status=st_up_res, payload=up_results)}"
    )
    # _make_zip places both FLAG_ALPHA and FLAG_BETA in one function (run_flow),
    # which FlagLens heuristically scores at 65/100 (MEDIUM, test_candidates=1).
    expected_up_risks = {"high": 0, "medium": 1, "low": 0, "test_candidates": 1}
    assert up_results.get("flags_discovered") == 2 and up_results.get("flags") == ["FLAG_ALPHA", "FLAG_BETA"], (
        f"Unexpected uploaded flags: "
        f"{_safe_diag(job_id=up_jid, job=final_up, http_status=st_up_res, payload=up_results)}"
    )
    assert up_results.get("risks") == expected_up_risks, (
        f"Uploaded job risk summary mismatch (expected {expected_up_risks}): "
        f"{_safe_diag(job_id=up_jid, job=final_up, http_status=st_up_res, payload=up_results)}"
    )
    st_up_sync, up_sync_res = _http_json("POST", f"/analyze?project_id={pid}")
    assert st_up_sync == 200, (
        f"Sync /analyze parity check failed: {_safe_diag(job_id=up_jid, http_status=st_up_sync, payload=up_sync_res)}"
    )
    assert up_results["flags"] == up_sync_res["flags"]
    assert up_results["graph"] == up_sync_res["graph"]
    assert up_results["risks"] == up_sync_res["risks"]

    # 2b. Cross-user ownership isolation and logout session revocation
    _, _, user_b_hdrs = _register_ephemeral_user()
    st_blist, blist_res = _http_json("GET", "/projects", headers=user_b_hdrs, include_auth=False)
    assert st_blist == 200
    assert pid not in {p["project_id"] for p in blist_res.get("projects", [])}, "User B listed User A project"

    for method, path in (
        ("GET", f"/projects/{pid}"),
        ("POST", f"/analyze?project_id={pid}"),
        ("GET", f"/jobs/{up_jid}"),
        ("GET", f"/jobs/{up_jid}/results"),
        ("DELETE", f"/projects/{pid}"),
    ):
        st_deny, _ = _http_json(method, path, headers=user_b_hdrs, include_auth=False)
        assert st_deny == 403, f"Expected 403 cross-user denial on {method} {path}, got {st_deny}"

    st_logout, _ = _http_json("POST", "/auth/logout", headers=user_b_hdrs, include_auth=False)
    assert st_logout == 200, f"Expected 200 on logout, got {st_logout}"
    for path in ("/projects", f"/jobs/{up_jid}"):
        st_revoked, _ = _http_json("GET", path, headers=user_b_hdrs, include_auth=False)
        assert st_revoked == 401, f"Expected 401 after logout revocation on {path}, got {st_revoked}"

    # 3. Failure paths: invalid job ID, missing project, non-succeeded results (409), real worker failure
    st_bad, bad_payload = _http_json("GET", "/jobs/bad$id")
    assert st_bad == 400, f"Expected 400 for invalid job_id: {_safe_diag(http_status=st_bad, payload=bad_payload)}"
    st_miss, miss_payload = _http_json("POST", "/jobs/analyze?project_id=proj_missing_999999")
    assert st_miss == 404, (
        f"Expected 404 for missing project: {_safe_diag(http_status=st_miss, payload=miss_payload)}"
    )

    body_fail, hdr_fail = _multipart_zip("fail_case.zip", _make_zip())
    st_fup, fup_res = _http_json("POST", "/projects/upload", body=body_fail, headers=hdr_fail)
    assert st_fup == 200, _safe_diag(http_status=st_fup, payload=fup_res)
    fail_pid = fup_res["project_id"]
    # Remove source/ on shared volume after upload validation so worker hits real ANALYSIS_FAILED
    shutil.rmtree(WORKSPACES_ROOT / fail_pid / "source")
    st_fsub, fsub_res = _http_json("POST", f"/jobs/analyze?project_id={fail_pid}")
    assert st_fsub == 202, _safe_diag(http_status=st_fsub, payload=fsub_res)
    fail_jid = fsub_res["job_id"]
    final_fail = _poll_until_terminal(fail_jid, timeout_seconds=45.0)
    assert final_fail["status"] == "failed", (
        f"Expected failed job: {_safe_diag(job_id=fail_jid, job=final_fail)}"
    )
    assert final_fail["error"] and final_fail["error"]["code"] == "ANALYSIS_FAILED", _safe_diag(
        job_id=fail_jid, job=final_fail
    )
    st_409, res_409 = _http_json("GET", f"/jobs/{fail_jid}/results")
    assert st_409 == 409, (
        f"Expected 409 for failed job results: "
        f"{_safe_diag(job_id=fail_jid, job=final_fail, http_status=st_409, payload=res_409)}"
    )

    # 4. Safe TTL workspace cleanup removes expired finished workspace while keeping sample_app
    meta_path = WORKSPACES_ROOT / pid / "metadata.json"
    meta = json.loads(meta_path.read_text(encoding="utf-8"))
    meta["uploaded_at"] = (datetime.now(timezone.utc) - timedelta(hours=48)).isoformat()
    meta["analysis_started_at"] = meta["uploaded_at"]
    meta["analyzed_at"] = meta["uploaded_at"]
    meta_path.write_text(json.dumps(meta), encoding="utf-8")

    mgr = ProjectManager(project_root=PROJECT_ROOT, workspaces_root=WORKSPACES_ROOT)
    clean = mgr.cleanup_expired_workspaces()
    assert pid in clean["deleted"], clean
    assert (PROJECT_ROOT / "sample_app").is_dir()

    st_gone, gone_payload = _http_json("GET", f"/jobs/{up_jid}/results")
    assert st_gone == 410, (
        f"Expected 410 Gone after workspace TTL expiry: "
        f"{_safe_diag(job_id=up_jid, job=final_up, http_status=st_gone, payload=gone_payload)}"
    )

    print("Docker Compose end-to-end API -> Redis -> Worker verification: PASSED.")


def verify_redis_unavailable() -> None:
    _ensure_e2e_auth()
    jobs_dir = WORKSPACES_ROOT / "jobs"
    before = {p.name for p in jobs_dir.glob("job_*.json")} if jobs_dir.exists() else set()
    st, payload = _http_json("POST", "/jobs/analyze")
    assert st == 503, f"Expected HTTP 503 when Redis is stopped, got {st}: {payload}"
    after = {p.name for p in jobs_dir.glob("job_*.json")} if jobs_dir.exists() else set()
    assert before == after, f"Phantom queued job files created during Redis outage: {after - before}"
    print("Docker Compose Redis-unavailable (HTTP 503 + zero phantom jobs) check: PASSED.")


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--redis-down", action="store_true")
    args = parser.parse_args()
    if args.redis_down:
        verify_redis_unavailable()
    else:
        verify_full_pipeline()
    return 0


if __name__ == "__main__":
    sys.exit(main())
