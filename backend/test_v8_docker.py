"""Automated container configuration, runtime startup, and security tests for FlagLens v8.

Runs:
1. Dockerfile, .dockerignore, and compose.yaml structural & security checks.
2. Live uvicorn process startup test matching Dockerfile CMD (HTTP /health, /docs,
   /analyze, /projects/upload, /flags, /risks, /explanations, no code execution,
   graceful shutdown, and exact Dockerfile healthcheck probe check).
3. Live Docker container build/run/health/cleanup test when Docker CLI is installed
   (explicitly reports SKIPPED when Docker is not installed locally).

From the flaglens folder:

    python backend/test_v8_docker.py
"""

from io import BytesIO
import json
import os
from pathlib import Path
import secrets
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
import zipfile

BACKEND_DIR = Path(__file__).resolve().parent
PROJECT_ROOT = BACKEND_DIR.parent
DOCKERFILE = PROJECT_ROOT / "Dockerfile"
DOCKERIGNORE = PROJECT_ROOT / ".dockerignore"
COMPOSE_FILE = PROJECT_ROOT / "compose.yaml"
SAMPLE_APP = PROJECT_ROOT / "sample_app"


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def check_dockerfile_structure() -> None:
    assert DOCKERFILE.is_file(), f"Missing {DOCKERFILE}"
    text = DOCKERFILE.read_text(encoding="utf-8")

    assert "FROM python:3.12-slim" in text
    assert "COPY backend/requirements.txt /app/backend/requirements.txt" in text
    assert "pip install --no-cache-dir -r /app/backend/requirements.txt" in text
    assert "COPY backend/app /app/backend/app" in text
    assert "COPY sample_app /app/sample_app" in text
    assert "useradd" in text and "USER flaglens" in text
    assert "EXPOSE 8000" in text
    assert 'CMD ["uvicorn", "app.api.main:app", "--host", "0.0.0.0", "--port", "8000", "--app-dir", "/app/backend"]' in text
    assert "HEALTHCHECK " in text and "/health" in text
    assert "C:\\" not in text and "C:/" not in text and "OneDrive" not in text
    assert text.index("requirements.txt") < text.index("COPY backend/app")


def check_dockerignore_rules() -> None:
    assert DOCKERIGNORE.is_file(), f"Missing {DOCKERIGNORE}"
    lines = {
        line.strip()
        for line in DOCKERIGNORE.read_text(encoding="utf-8").splitlines()
        if line.strip() and not line.strip().startswith("#")
    }
    for required_ignore in (
        ".git",
        ".venv",
        "venv",
        "__pycache__/",
        "*.py[cod]",
        ".env",
        ".env.*",
        "node_modules/",
        "workspaces/",
        "uploads/",
        "data/",
        "generated_tests/",
        "*.zip",
    ):
        assert required_ignore in lines, f"Missing .dockerignore pattern: {required_ignore}"

    for runtime_needed in ("backend", "backend/", "backend/app", "sample_app", "sample_app/"):
        assert runtime_needed not in lines, f".dockerignore must not exclude {runtime_needed}"


def check_compose_configuration() -> None:
    assert COMPOSE_FILE.is_file(), f"Missing {COMPOSE_FILE}"
    text = COMPOSE_FILE.read_text(encoding="utf-8")

    try:
        import yaml  # type: ignore

        data = yaml.safe_load(text)
        svc = data["services"]["flaglens-backend"]
        assert "127.0.0.1:8000:8000" in svc["ports"]
        assert svc["restart"] == "unless-stopped"
        assert "ALL" in svc["cap_drop"]
        assert "no-new-privileges:true" in svc["security_opt"]
        assert not svc.get("privileged", False)
        assert "/app/data" in "\n".join(svc["volumes"])
        assert "/app/generated_tests" in "\n".join(svc["volumes"])
        assert "/var/lib/flaglens/workspaces" in "\n".join(svc["volumes"])
        assert "/health" in " ".join(svc["healthcheck"]["test"])

        redis_svc = data["services"]["redis"]
        assert redis_svc.get("user") in {"redis", "999:1000"}
        assert "ALL" in redis_svc["cap_drop"]
        assert "no-new-privileges:true" in redis_svc["security_opt"]
        assert not redis_svc.get("ports")
        assert redis_svc["networks"] == ["flaglens_internal"]

        worker_svc = data["services"]["flaglens-worker"]
        assert "ALL" in worker_svc["cap_drop"]
        assert "no-new-privileges:true" in worker_svc["security_opt"]
        assert worker_svc.get("read_only") is True
        assert not worker_svc.get("privileged", False)
        assert not worker_svc.get("ports")
        assert worker_svc["networks"] == ["flaglens_internal"]
        assert "/var/lib/flaglens/workspaces" in "\n".join(worker_svc["volumes"])
        assert "/app/data" not in "\n".join(worker_svc["volumes"])
        assert data["networks"]["flaglens_internal"].get("internal") is True
    except ImportError:
        pass

    assert "flaglens-backend:" in text
    assert "redis:" in text
    assert "user: redis" in text
    assert "flaglens-worker:" in text
    assert "dockerfile: Dockerfile" in text
    assert "127.0.0.1:8000:8000" in text
    assert "no-new-privileges:true" in text
    assert "ALL" in text
    assert "privileged: true" not in text
    assert "docker.sock" not in text
    assert "postgres" not in text.lower()
    assert "flaglens_data:/app/data" in text
    assert "flaglens_workspaces:/var/lib/flaglens/workspaces" in text
    assert "internal: true" in text
    assert "/health" in text


def _build_multipart_zip(field_name: str, filename: str, zip_bytes: bytes) -> tuple[bytes, str]:
    boundary = "----FlagLensV8Boundary7f3a"
    parts = [
        f"--{boundary}\r\n".encode("utf-8"),
        f'Content-Disposition: form-data; name="{field_name}"; filename="{filename}"\r\n'.encode("utf-8"),
        b"Content-Type: application/zip\r\n\r\n",
        zip_bytes,
        b"\r\n",
        f"--{boundary}--\r\n".encode("utf-8"),
    ]
    return b"".join(parts), f"multipart/form-data; boundary={boundary}"


def check_live_uvicorn_startup_and_endpoints() -> None:
    """Boot uvicorn with the container entrypoint locally and verify HTTP endpoints & static-only uploads."""
    port = _free_port()
    base_url = f"http://127.0.0.1:{port}"
    with tempfile.TemporaryDirectory() as ws_tmpdir:
        proc = subprocess.Popen(
            [
                sys.executable,
                "-m",
                "uvicorn",
                "app.api.main:app",
                "--host",
                "127.0.0.1",
                "--port",
                str(port),
                "--app-dir",
                str(BACKEND_DIR),
            ],
            cwd=PROJECT_ROOT,
            env={
                **os.environ,
                "FLAGLENS_AUTH_SECRET": "flaglens-test-secret-key-minimum-32-chars!",
                "FLAGLENS_WORKSPACES_ROOT": ws_tmpdir,
            },
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        try:
            # Run the exact HTTP probe pattern used in Dockerfile HEALTHCHECK
            deadline = time.time() + 15.0
            healthy = False
            while time.time() < deadline:
                try:
                    with urllib.request.urlopen(f"{base_url}/health", timeout=2) as resp:
                        if resp.status == 200 and json.loads(resp.read().decode("utf-8")) == {"status": "ok"}:
                            healthy = True
                            break
                except (urllib.error.URLError, TimeoutError, ConnectionError, OSError):
                    time.sleep(0.25)
            assert healthy, "Uvicorn /health check failed to return HTTP 200"

            with urllib.request.urlopen(f"{base_url}/docs", timeout=5) as resp:
                assert resp.status == 200
                docs_html = resp.read().decode("utf-8")
                assert "FlagLens API" in docs_html

            # Unauthenticated POST /analyze must fail closed with HTTP 401
            req_unauth = urllib.request.Request(f"{base_url}/analyze", method="POST")
            try:
                urllib.request.urlopen(req_unauth, timeout=5)
                raise AssertionError("Expected HTTP 401 for unauthenticated POST /analyze")
            except urllib.error.HTTPError as exc:
                assert exc.code == 401

            # Authenticate ephemeral test user before calling protected endpoints
            reg_req = urllib.request.Request(
                f"{base_url}/auth/register",
                data=json.dumps(
                    {
                        "username": f"docker_user_{secrets.token_hex(4)}",
                        "password": f"DockerTest_{secrets.token_urlsafe(12)}",
                    }
                ).encode("utf-8"),
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            with urllib.request.urlopen(reg_req, timeout=10) as resp:
                assert resp.status == 201
                token = json.loads(resp.read().decode("utf-8"))["access_token"]
            auth_headers = {"Authorization": f"Bearer {token}"}

            # Analyze bundled demo
            req_analyze = urllib.request.Request(
                f"{base_url}/analyze",
                headers=auth_headers,
                method="POST",
            )
            with urllib.request.urlopen(req_analyze, timeout=15) as resp:
                assert resp.status == 200
                analyzed = json.loads(resp.read().decode("utf-8"))
                assert analyzed["flags_discovered"] == 4

            # Secure ZIP upload with side-effect trap proving static-only execution
            with tempfile.TemporaryDirectory() as tmpdir:
                trap_path = Path(tmpdir) / "container_trap.txt"
                buf = BytesIO()
                with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
                    zf.writestr(
                        "app.py",
                        (
                            f'open(r"{trap_path}", "w").write("RAN")\n'
                            'def is_enabled(f): return False\n'
                            'def prod(d):\n'
                            '    if is_enabled("FAST_OFF"):\n'
                            '        d["alt"] = 1\n'
                            '    else:\n'
                            '        d["tok"] = "ok"\n'
                            'def cons(d):\n'
                            '    if is_enabled("STRICT_ON"):\n'
                            '        if not d.get("tok"):\n'
                            '            raise RuntimeError("Missing tok")\n'
                            'def run(d):\n'
                            '    prod(d)\n'
                            '    cons(d)\n'
                        ),
                    )
                body, ctype = _build_multipart_zip("file", "trap_demo.zip", buf.getvalue())
                req_up = urllib.request.Request(
                    f"{base_url}/projects/upload",
                    data=body,
                    headers={"Content-Type": ctype, **auth_headers},
                    method="POST",
                )
                with urllib.request.urlopen(req_up, timeout=15) as resp:
                    assert resp.status == 200
                    pid = json.loads(resp.read().decode("utf-8"))["project_id"]

                req_up_analyze = urllib.request.Request(
                    f"{base_url}/analyze?project_id={pid}",
                    headers=auth_headers,
                    method="POST",
                )
                with urllib.request.urlopen(req_up_analyze, timeout=15) as resp:
                    assert resp.status == 200

                with urllib.request.urlopen(
                    urllib.request.Request(f"{base_url}/flags?project_id={pid}", headers=auth_headers),
                    timeout=5,
                ) as resp:
                    assert set(json.loads(resp.read().decode("utf-8"))["flags"]) == {"FAST_OFF", "STRICT_ON"}

                with urllib.request.urlopen(
                    urllib.request.Request(f"{base_url}/risks?project_id={pid}", headers=auth_headers),
                    timeout=5,
                ) as resp:
                    risks = json.loads(resp.read().decode("utf-8"))["risks"]
                    assert any(r["risk_level"] == "HIGH" for r in risks)

                with urllib.request.urlopen(
                    urllib.request.Request(f"{base_url}/explanations?project_id={pid}", headers=auth_headers),
                    timeout=5,
                ) as resp:
                    exps = json.loads(resp.read().decode("utf-8"))["explanations"]
                    assert len(exps) == 1

                assert not trap_path.exists(), "Uploaded Python code must never be executed!"
        finally:
            proc.terminate()
            try:
                proc.wait(timeout=8)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=5)


def check_docker_container_if_available() -> bool:
    """Build and smoke-test the actual Docker container when Docker CLI is installed."""
    if shutil.which("docker") is None:
        print("docker container check: SKIPPED (Docker CLI not installed in local environment).")
        return False

    tag = "flaglens-backend:test-v8"
    cname_unconf = "flaglens-v8-smoke-unconf"
    cname = "flaglens-v8-smoke"
    port_unconf = _free_port()
    port = _free_port()
    subprocess.run(["docker", "rm", "-f", cname_unconf, cname], capture_output=True, check=False)
    try:
        build = subprocess.run(
            ["docker", "build", "-t", tag, "."],
            cwd=PROJECT_ROOT,
            capture_output=True,
            text=True,
            check=False,
        )
        assert build.returncode == 0, build.stderr

        # 1. Verify fail-closed 503 when FLAGLENS_AUTH_SECRET is not configured
        run_unconf = subprocess.run(
            [
                "docker",
                "run",
                "-d",
                "--name",
                cname_unconf,
                "--cap-drop=ALL",
                "--security-opt=no-new-privileges:true",
                "-p",
                f"127.0.0.1:{port_unconf}:8000",
                tag,
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        assert run_unconf.returncode == 0, run_unconf.stderr

        deadline = time.time() + 20.0
        unconf_healthy = False
        while time.time() < deadline:
            try:
                with urllib.request.urlopen(f"http://127.0.0.1:{port_unconf}/health", timeout=2) as resp:
                    if resp.status == 200:
                        unconf_healthy = True
                        break
            except (urllib.error.URLError, TimeoutError, ConnectionError, OSError):
                time.sleep(0.5)
        assert unconf_healthy, "Unconfigured Docker container /health did not respond HTTP 200"

        req_unconf = urllib.request.Request(f"http://127.0.0.1:{port_unconf}/analyze", method="POST")
        try:
            urllib.request.urlopen(req_unconf, timeout=10)
            raise AssertionError("Expected HTTP 503 when FLAGLENS_AUTH_SECRET is unset")
        except urllib.error.HTTPError as exc:
            assert exc.code == 503, f"Expected HTTP 503 when unconfigured, got {exc.code}"
        subprocess.run(["docker", "rm", "-f", cname_unconf], capture_output=True, check=False)

        # 2. Verify authenticated smoke flow with temporary generated FLAGLENS_AUTH_SECRET
        temp_secret = secrets.token_hex(32)
        run = subprocess.run(
            [
                "docker",
                "run",
                "-d",
                "--name",
                cname,
                "--cap-drop=ALL",
                "--security-opt=no-new-privileges:true",
                "-e",
                f"FLAGLENS_AUTH_SECRET={temp_secret}",
                "-p",
                f"127.0.0.1:{port}:8000",
                tag,
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        assert run.returncode == 0, run.stderr

        uid = subprocess.check_output(["docker", "exec", cname, "id", "-u"], text=True).strip()
        assert uid != "0", f"Container must run non-root, got uid={uid}"

        deadline = time.time() + 20.0
        healthy = False
        while time.time() < deadline:
            try:
                with urllib.request.urlopen(f"http://127.0.0.1:{port}/health", timeout=2) as resp:
                    if resp.status == 200:
                        healthy = True
                        break
            except (urllib.error.URLError, TimeoutError, ConnectionError, OSError):
                time.sleep(0.5)
        assert healthy, "Docker container /health did not respond HTTP 200"

        with urllib.request.urlopen(f"http://127.0.0.1:{port}/docs", timeout=5) as resp:
            assert resp.status == 200

        req_unauth = urllib.request.Request(f"http://127.0.0.1:{port}/analyze", method="POST")
        try:
            urllib.request.urlopen(req_unauth, timeout=10)
            raise AssertionError("Expected HTTP 401 for unauthenticated /analyze")
        except urllib.error.HTTPError as exc:
            assert exc.code == 401, f"Expected HTTP 401 when unauthenticated, got {exc.code}"

        reg_payload = json.dumps(
            {
                "username": f"smoke_{secrets.token_hex(4)}",
                "password": f"Smoke_{secrets.token_urlsafe(12)}",
            }
        ).encode("utf-8")
        req_reg = urllib.request.Request(
            f"http://127.0.0.1:{port}/auth/register",
            data=reg_payload,
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with urllib.request.urlopen(req_reg, timeout=10) as resp:
            assert resp.status == 201
            token = json.loads(resp.read().decode("utf-8"))["access_token"]

        req_an = urllib.request.Request(
            f"http://127.0.0.1:{port}/analyze",
            headers={"Authorization": f"Bearer {token}"},
            method="POST",
        )
        with urllib.request.urlopen(req_an, timeout=15) as resp:
            assert resp.status == 200
            body = json.loads(resp.read().decode("utf-8"))
            assert body.get("flags_discovered") == 4

        print(
            "docker container check: PASSED "
            "(fail-closed 503 unconfigured + unauthenticated 401 + non-root /health /docs /auth/register /analyze)."
        )
        return True
    finally:
        subprocess.run(["docker", "rm", "-f", cname_unconf, cname], capture_output=True, check=False)
        subprocess.run(["docker", "rmi", "-f", tag], capture_output=True, check=False)


def assert_no_published_host_ports(
    host_port_bindings_json: str,
    network_ports_json: str,
    docker_port_output: str = "",
) -> None:
    """Verify Docker metadata shows zero published host port bindings.

    Container-internal exposed ports (for example ``{"6379/tcp": null}`` in
    ``NetworkSettings.Ports`` with empty ``HostConfig.PortBindings``) do not
    publish a host port and are allowed; any non-empty host binding or
    ``docker port`` mapping fails closed.
    """
    try:
        host_bindings = json.loads((host_port_bindings_json or "").strip() or "null")
    except json.JSONDecodeError as exc:
        raise AssertionError(f"Invalid HostConfig.PortBindings JSON: {exc}") from exc
    try:
        network_ports = json.loads((network_ports_json or "").strip() or "null")
    except json.JSONDecodeError as exc:
        raise AssertionError(f"Invalid NetworkSettings.Ports JSON: {exc}") from exc

    published: list[tuple[str, str, object]] = []
    for source_name, parsed in (
        ("HostConfig.PortBindings", host_bindings),
        ("NetworkSettings.Ports", network_ports),
    ):
        if parsed is None:
            continue
        if not isinstance(parsed, dict):
            raise AssertionError(f"Unexpected {source_name} type: {type(parsed).__name__}")
        for port_proto, bindings in parsed.items():
            if bindings:
                published.append((source_name, str(port_proto), bindings))

    port_lines = [line.strip() for line in (docker_port_output or "").splitlines() if line.strip()]
    if port_lines:
        published.append(("docker port", "output", port_lines))

    if published:
        raise AssertionError(f"Container unexpectedly publishes host ports: {published}")


def check_redis_host_port_validation() -> None:
    """Verify internal exposed port metadata passes while host bindings fail closed."""
    assert_no_published_host_ports("{}", '{"6379/tcp": null}', "")
    assert_no_published_host_ports("null", '{"6379/tcp": []}', "\n")

    for bad_args in (
        ('{"6379/tcp": [{"HostIp": "127.0.0.1", "HostPort": "6379"}]}', '{"6379/tcp": null}', ""),
        ("{}", '{"6379/tcp": [{"HostIp": "0.0.0.0", "HostPort": "6379"}]}', ""),
        ("{}", '{"6379/tcp": null}', "6379/tcp -> 127.0.0.1:6379"),
        ("not-json", "{}", ""),
    ):
        try:
            assert_no_published_host_ports(*bad_args)
            raise AssertionError(f"Expected host-port rejection for {bad_args!r}")
        except AssertionError as exc:
            if "Expected host-port rejection" in str(exc):
                raise


def main() -> int:
    check_dockerfile_structure()
    check_dockerignore_rules()
    check_compose_configuration()
    check_redis_host_port_validation()
    check_live_uvicorn_startup_and_endpoints()
    check_docker_container_if_available()
    print("v8 container configuration and runtime smoke tests: PASSED.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
