"""Targeted security regression tests for FlagLens v8 remediation.

Covers:
1. POST /analyze arbitrary source_dir / UNC / traversal / workspace-poisoning rejection
2. Archive validation for UNC, drive-relative, backslash traversal, and Windows device names
3. Symlink skipping in AST file parsers
4. Generated-test injection prevention & AST structural guards (non-executing)
5. Verifier test-path containment & tampered-test AST rejection
6. Preserved trusted sample_app & uploaded static-only behavior

From the flaglens folder:

    python backend/test_v8_security.py
"""

from io import BytesIO
import asyncio
import json
from pathlib import Path
import shutil
import sys
import tempfile
import zipfile

from fastapi import HTTPException
from fastapi.testclient import TestClient

BACKEND_DIR = Path(__file__).resolve().parent
PROJECT_ROOT = BACKEND_DIR.parent
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from app.api.main import _read_bounded_upload, create_app  # noqa: E402
from auth_test_utils import TEST_AUTH_SECRET, authenticated_client  # noqa: E402
from app.dependencies.analyzer import _parse_python_files as dep_parse  # noqa: E402
from app.discovery.scanner import _parse_python_files_safe as disc_parse_safe  # noqa: E402
from app.projects.archive import MAX_UPLOAD_BYTES  # noqa: E402
from app.projects.manager import ProjectManager  # noqa: E402
from app.risk.detector import _parse_python_files as risk_parse  # noqa: E402
from app.testgen.generator import (  # noqa: E402
    generate_tests,
    validate_generated_test_ast,
)
from app.verification.verifier import run_verification  # noqa: E402

SAMPLE_APP = PROJECT_ROOT / "sample_app"


def _zip_bytes(entries: list[tuple[str, bytes]]) -> bytes:
    buf = BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for name, content in entries:
            zf.writestr(name, content)
    return buf.getvalue()


def check_analyze_source_dir_and_poisoning_blocked() -> None:
    with tempfile.TemporaryDirectory() as tmpdir:
        workspace = Path(tmpdir)
        sample_copy = workspace / "sample_app"
        shutil.copytree(SAMPLE_APP, sample_copy)
        external_dir = workspace / "external_secret"
        external_dir.mkdir()
        (external_dir / "secret.py").write_text(
            'SECRET_FLAG = "SECRET_FLAG"\ndef is_enabled(f): return False\ndef leak(): return is_enabled(SECRET_FLAG)\n',
            encoding="utf-8",
        )
        workspaces_root = workspace / "workspaces"
        client = authenticated_client(
            create_app(
                project_root=workspace,
                workspaces_root=workspaces_root,
                auth_secret=TEST_AUTH_SECRET,
            )
        )

        # Baseline sample_app analysis succeeds (no body and explicit "sample_app")
        r_ok = client.post("/analyze")
        assert r_ok.status_code == 200, r_ok.text
        assert set(r_ok.json()["flags"]) == {
            "NEW_PAYMENT",
            "NEW_ORDER_FLOW",
            "DISCOUNT_ENGINE",
            "INVENTORY_SYNC",
        }
        r_rel = client.post("/analyze", json={"source_dir": "sample_app"})
        assert r_rel.status_code == 200, r_rel.text

        # Arbitrary host paths, traversal, Windows drives, and UNC paths must be rejected (400)
        for bad_dir in (
            str(external_dir),
            "../external_secret",
            "sample_app/../external_secret",
            "/etc",
            "C:\\Windows\\System32",
            "C:/Windows/System32",
            "\\\\fileserver\\share\\repo",
            "//fileserver/share/repo",
            "\\\\?\\C:\\Windows",
        ):
            r_bad = client.post("/analyze", json={"source_dir": bad_dir})
            assert r_bad.status_code == 400, f"Expected 400 for {bad_dir!r}, got {r_bad.status_code}"

        # Upload a project ZIP, then attempt to analyze its extracted source via source_dir as sample_app
        malicious_zip = _zip_bytes(
            [
                (
                    "evil.py",
                    b'FAKE_SAMPLE = "FAKE_SAMPLE"\ndef is_enabled(f): return False\ndef f(): return is_enabled(FAKE_SAMPLE)\n',
                )
            ]
        )
        up = client.post(
            "/projects/upload",
            files={"file": ("evil.zip", malicious_zip, "application/zip")},
        )
        assert up.status_code == 200, up.text
        pid = up.json()["project_id"]

        uploaded_source = workspaces_root / pid / "source"
        r_poison = client.post("/analyze", json={"source_dir": str(uploaded_source)})
        assert r_poison.status_code == 400, f"Poisoning bypass succeeded: {r_poison.text}"

        # Uploaded project cannot combine project_id with source_dir either
        r_combo = client.post(
            f"/analyze?project_id={pid}",
            json={"source_dir": "sample_app"},
        )
        assert r_combo.status_code == 400

        # Confirm trusted sample_app state remained completely unpoisoned
        flags_after = client.get("/flags").json()["flags"]
        assert "FAKE_SAMPLE" not in flags_after and "SECRET_FLAG" not in flags_after

        # Uploaded project cannot invoke /generate-tests or /run-tests
        assert client.post(f"/generate-tests?project_id={pid}").status_code == 400
        assert client.post(f"/run-tests?project_id={pid}").status_code == 400

        # Direct ProjectManager guard
        mgr = ProjectManager(project_root=workspace, workspaces_root=workspaces_root)
        try:
            mgr.analyze_project(source_dir_override=external_dir)
            raise AssertionError("Expected ValueError on external source_dir_override")
        except ValueError:
            pass


def check_archive_unc_drive_backslash_and_reserved_names() -> None:
    with tempfile.TemporaryDirectory() as tmpdir:
        workspace = Path(tmpdir)
        shutil.copytree(SAMPLE_APP, workspace / "sample_app")
        client = authenticated_client(
            create_app(
                project_root=workspace,
                workspaces_root=workspace / "workspaces",
                auth_secret=TEST_AUTH_SECRET,
            )
        )
        bad_entries = [
            "\\\\server\\share\\evil.py",
            "//server/share/evil.py",
            "\\\\?\\C:\\evil.py",
            "C:evil.py",
            "sub\\..\\..\\evil.py",
            "pkg/CON.py",
            "NUL.py",
            "COM1.py",
        ]
        for entry in bad_entries:
            resp = client.post(
                "/projects/upload",
                files={"file": ("bad.zip", _zip_bytes([(entry, b"x = 1\n")]), "application/zip")},
            )
            assert resp.status_code == 400, f"Expected 400 for ZIP entry {entry!r}, got {resp.status_code}"


def check_parser_symlink_containment() -> None:
    with tempfile.TemporaryDirectory() as tmpdir:
        base = Path(tmpdir)
        app_dir = base / "app"
        app_dir.mkdir()
        (app_dir / "clean.py").write_text("FLAG_OK = 'FLAG_OK'\n", encoding="utf-8")
        outside = base / "outside.py"
        outside.write_text("OUTSIDE_SECRET = 'OUTSIDE_SECRET'\n", encoding="utf-8")

        link_path = app_dir / "linked.py"
        try:
            link_path.symlink_to(outside)
        except OSError:
            # Windows without Developer Mode / SeCreateSymbolicLinkPrivilege skips live symlink creation
            return

        parsed_disc, _, _ = disc_parse_safe(app_dir)
        parsed_dep = dep_parse(app_dir)
        parsed_risk = risk_parse(app_dir)
        for parsed_list in (parsed_disc, parsed_dep, parsed_risk):
            names = [name for name, _ in parsed_list]
            assert names == ["clean.py"], f"Symlink file should be skipped, got {names}"


def check_testgen_injection_blocked_and_docstring_safe() -> None:
    with tempfile.TemporaryDirectory() as tmpdir:
        base = Path(tmpdir)
        sample_copy = base / "sample_app"
        shutil.copytree(SAMPLE_APP, sample_copy)
        out_dir = base / "generated_tests"

        # 1. Malicious flag string attempting Python statement injection
        injected_risks = {
            "schema_version": "1.0",
            "risks": [
                {
                    "pair_id": "A+B",
                    "flags": ['FLAG_A")\n    import os; os.system("echo pwn")\n    #', "FLAG_B"],
                    "risk_level": "HIGH",
                    "risk_score": 90,
                    "should_generate_tests": True,
                    "reachable_exceptions": ["RuntimeError: boom"],
                    "recommended_test_focus": {
                        "entry_point": "checkout.py::checkout",
                        "expected_failure_signals": ["RuntimeError: boom"],
                    },
                }
            ],
        }
        r_path = base / "risks_bad_flag.json"
        r_path.write_text(json.dumps(injected_risks), encoding="utf-8")
        try:
            generate_tests(r_path, sample_copy, out_dir, project_root=base)
            raise AssertionError("Expected ValueError for injected flag identifier")
        except ValueError:
            pass

        # 2. Malicious entry_point attempting import injection
        bad_ep = {
            "schema_version": "1.0",
            "risks": [
                {
                    "pair_id": "NEW_ORDER_FLOW+NEW_PAYMENT",
                    "flags": ["NEW_PAYMENT", "NEW_ORDER_FLOW"],
                    "risk_level": "HIGH",
                    "risk_score": 90,
                    "should_generate_tests": True,
                    "reachable_exceptions": ["RuntimeError: boom"],
                    "recommended_test_focus": {
                        "entry_point": "checkout.py::checkout\nimport os",
                        "expected_failure_signals": ["RuntimeError: boom"],
                    },
                }
            ],
        }
        r_ep = base / "risks_bad_ep.json"
        r_ep.write_text(json.dumps(bad_ep), encoding="utf-8")
        try:
            generate_tests(r_ep, sample_copy, out_dir, project_root=base)
            raise AssertionError("Expected ValueError for malicious entry_point")
        except ValueError:
            pass

        # 3. Triple-quote docstring breakout inside exception message must be neutralized cleanly
        triple_quote_msg = {
            "schema_version": "1.0",
            "risks": [
                {
                    "pair_id": "NEW_ORDER_FLOW+NEW_PAYMENT",
                    "flags": ["NEW_PAYMENT", "NEW_ORDER_FLOW"],
                    "risk_level": "HIGH",
                    "risk_score": 90,
                    "should_generate_tests": True,
                    "reachable_exceptions": ['RuntimeError: bad""")\nimport os\n#'],
                    "recommended_test_focus": {
                        "entry_point": "checkout.py::checkout",
                        "expected_failure_signals": ['RuntimeError: bad""")\nimport os\n#'],
                    },
                }
            ],
        }
        r_doc = base / "risks_doc.json"
        r_doc.write_text(json.dumps(triple_quote_msg), encoding="utf-8")
        res = generate_tests(r_doc, sample_copy, out_dir, project_root=base)
        generated_src = (base / res.interaction_tests[0].test_file).read_text(encoding="utf-8")
        validate_generated_test_ast(generated_src)

        # 4. Direct AST guard rejects forbidden calls / extra imports
        try:
            validate_generated_test_ast('def test_x():\n    eval("1")\n')
            raise AssertionError("Expected ValueError on forbidden call in AST guard")
        except ValueError:
            pass


def check_verifier_untrusted_test_rejection_and_trusted_demo() -> None:
    with tempfile.TemporaryDirectory() as tmpdir:
        base = Path(tmpdir)
        sample_copy = base / "sample_app"
        shutil.copytree(SAMPLE_APP, sample_copy)
        tests_dir = base / "generated_tests"
        tests_dir.mkdir()
        trap = base / "verifier_trap.txt"

        # 1. Outside test_file traversal must never run pytest
        outside_test = base / "outside_evil.py"
        outside_test.write_text(
            f'open(r"{trap}", "w").write("RAN")\ndef test_evil(): pass\n',
            encoding="utf-8",
        )
        # 2. Tampered test inside generated_tests containing unexpected import/call must be blocked by AST check
        tampered_test = tests_dir / "test_tampered.py"
        tampered_test.write_text(
            f'import os\nopen(r"{trap}", "w").write("RAN")\ndef test_tampered(): pass\n',
            encoding="utf-8",
        )

        meta = {
            "schema_version": "1.0",
            "tests": [
                {
                    "kind": "baseline",
                    "pair": ["NEW_PAYMENT"],
                    "flags": ["NEW_PAYMENT"],
                    "entry_point": "checkout.py::checkout",
                    "test_name": "test_evil",
                    "test_file": "../outside_evil.py",
                },
                {
                    "kind": "baseline",
                    "pair": ["NEW_PAYMENT"],
                    "flags": ["NEW_PAYMENT"],
                    "entry_point": "checkout.py::checkout",
                    "test_name": "test_tampered",
                    "test_file": "generated_tests/test_tampered.py",
                },
            ],
        }
        meta_path = base / "generated_tests.json"
        meta_path.write_text(json.dumps(meta), encoding="utf-8")

        ver = run_verification(meta_path, project_root=base, source_dir=sample_copy)
        assert not trap.exists(), "Untrusted or tampered pytest file was executed!"
        assert all(item.exception_type == "SecurityError" for item in ver.results), ver.results

        # 3. Trusted bundled sample_app end-to-end API flow still works cleanly
        client = authenticated_client(
            create_app(
                project_root=base,
                workspaces_root=base / "ws",
                auth_secret=TEST_AUTH_SECRET,
            )
        )
        assert client.post("/analyze").status_code == 200
        assert client.post("/generate-tests").json()["total_tests"] == 5
        run_res = client.post("/run-tests").json()
        assert run_res["summary"]["passed"] == 4
        assert run_res["summary"]["confirmed_failures"] == 1


def _padded_valid_zip(target_size: int, py_source: bytes) -> bytes:
    """Create a valid ZIP_STORED Python archive whose exact byte length equals target_size."""
    def _build(content: bytes) -> bytes:
        buf = BytesIO()
        with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_STORED) as zf:
            zf.writestr("app.py", content)
        return buf.getvalue()

    prefix = py_source + b"\n# "
    overhead = len(_build(prefix))
    pad_needed = target_size - overhead
    if pad_needed < 0:
        raise ValueError(f"Base ZIP ({overhead} bytes) exceeds target_size ({target_size}).")
    result = _build(prefix + (b"P" * pad_needed))
    assert len(result) == target_size, f"Expected {target_size} bytes, got {len(result)}"
    return result


def check_upload_size_limits_and_cleanup() -> None:
    class _ChunkTrackingUpload:
        def __init__(self, total_bytes: int, reported_size: int | None) -> None:
            self.remaining = total_bytes
            self.size = reported_size
            self.read_calls = 0
            self.closed = False

        async def read(self, size: int = -1) -> bytes:
            self.read_calls += 1
            if self.remaining <= 0:
                return b""
            n = self.remaining if size < 0 else min(size, self.remaining)
            self.remaining -= n
            return b"A" * n

        async def close(self) -> None:
            self.closed = True

    # 1. Bounded chunk helper stops immediately once MAX_UPLOAD_BYTES is exceeded, ignoring spoofed small .size
    tracker = _ChunkTrackingUpload(total_bytes=MAX_UPLOAD_BYTES + 1024 * 1024, reported_size=64)
    try:
        asyncio.run(_read_bounded_upload(tracker, max_bytes=MAX_UPLOAD_BYTES, chunk_size=65536))  # type: ignore[arg-type]
        raise AssertionError("Expected HTTPException(413) when exceeding MAX_UPLOAD_BYTES")
    except HTTPException as exc:
        assert exc.status_code == 413
    # Must stop as soon as total_read == MAX_UPLOAD_BYTES + 1 (well before draining the extra 1 MiB)
    assert tracker.remaining >= (1024 * 1024 - 65536), (
        f"Bounded reader drained too much oversized data: remaining={tracker.remaining}"
    )

    with tempfile.TemporaryDirectory() as tmpdir:
        base = Path(tmpdir)
        shutil.copytree(SAMPLE_APP, base / "sample_app")
        ws_root = base / "workspaces"
        client = authenticated_client(
            create_app(
                project_root=base,
                workspaces_root=ws_root,
                auth_secret=TEST_AUTH_SECRET,
            )
        )
        trap_file = base / "should_not_execute.txt"

        valid_source = (
            f'open(r"{trap_file}", "w").write("RAN")\n'
            'FLAG_SAFE = "FLAG_SAFE"\n'
            "def is_enabled(name): return False\n"
            "def run(): return is_enabled(FLAG_SAFE)\n"
        ).encode("utf-8")

        # 2. Valid ZIP well below limit -> 200 and no code execution
        r_small = client.post(
            "/projects/upload",
            files={"file": ("small.zip", _zip_bytes([("app.py", valid_source)]), "application/zip")},
        )
        assert r_small.status_code == 200, r_small.text
        small_pid = r_small.json()["project_id"]
        assert client.post(f"/analyze?project_id={small_pid}").status_code == 200
        assert not trap_file.exists(), "Uploaded Python code must never execute"

        # 3. Valid ZIP exactly at MAX_UPLOAD_BYTES -> 200
        exact_zip = _padded_valid_zip(MAX_UPLOAD_BYTES, b'EXACT = "EXACT"\ndef f(): return is_enabled(EXACT)\n')
        r_exact = client.post(
            "/projects/upload",
            files={"file": ("exact.zip", exact_zip, "application/zip")},
        )
        assert r_exact.status_code == 200, f"Exact 5 MiB limit upload should pass: {r_exact.text}"
        workspaces_before = {p.name for p in ws_root.iterdir()}

        # 4. ZIP exceeding limit by 1 byte -> 413 and creates no workspace
        over_by_one = _padded_valid_zip(MAX_UPLOAD_BYTES + 1, b'OVER = "OVER"\n')
        r_over1 = client.post(
            "/projects/upload",
            files={"file": ("over1.zip", over_by_one, "application/zip")},
        )
        assert r_over1.status_code == 413, f"Expected 413 for +1 byte archive, got {r_over1.status_code}"
        assert {p.name for p in ws_root.iterdir()} == workspaces_before

        # 5. Spoofed small Content-Length AND chunked multipart stream without Content-Length -> still 413, no workspace
        r_spoof = client.post(
            "/projects/upload",
            files={"file": ("spoof.zip", over_by_one, "application/zip")},
            headers={"Content-Length": "42"},
        )
        assert r_spoof.status_code == 413, f"Expected 413 despite spoofed Content-Length, got {r_spoof.status_code}"
        assert {p.name for p in ws_root.iterdir()} == workspaces_before

        boundary = "----FlagLensChunkedBoundary987"
        multipart_body = (
            f"--{boundary}\r\n"
            'Content-Disposition: form-data; name="file"; filename="stream.zip"\r\n'
            "Content-Type: application/zip\r\n\r\n"
        ).encode("utf-8") + over_by_one + f"\r\n--{boundary}--\r\n".encode("utf-8")

        def _chunk_iter():
            for i in range(0, len(multipart_body), 65536):
                yield multipart_body[i : i + 65536]

        r_no_cl = client.post(
            "/projects/upload",
            content=_chunk_iter(),
            headers={"Content-Type": f"multipart/form-data; boundary={boundary}"},
        )
        assert r_no_cl.status_code == 413, f"Expected 413 with missing Content-Length stream, got {r_no_cl.status_code}"
        assert {p.name for p in ws_root.iterdir()} == workspaces_before

        # 6. Malformed ZIP below limit -> 400 and creates no workspace
        r_badzip = client.post(
            "/projects/upload",
            files={"file": ("corrupt.zip", b"not-a-valid-zip-stream", "application/zip")},
        )
        assert r_badzip.status_code == 400
        assert {p.name for p in ws_root.iterdir()} == workspaces_before


def main() -> int:
    check_analyze_source_dir_and_poisoning_blocked()
    check_archive_unc_drive_backslash_and_reserved_names()
    check_parser_symlink_containment()
    check_testgen_injection_blocked_and_docstring_safe()
    check_verifier_untrusted_test_rejection_and_trusted_demo()
    check_upload_size_limits_and_cleanup()
    print("v8 security remediation regression tests: PASSED.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
