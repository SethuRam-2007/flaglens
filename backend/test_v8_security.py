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
import json
from pathlib import Path
import shutil
import sys
import tempfile
import zipfile

from fastapi.testclient import TestClient

BACKEND_DIR = Path(__file__).resolve().parent
PROJECT_ROOT = BACKEND_DIR.parent
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from app.api.main import create_app  # noqa: E402
from app.dependencies.analyzer import _parse_python_files as dep_parse  # noqa: E402
from app.discovery.scanner import _parse_python_files_safe as disc_parse_safe  # noqa: E402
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
        client = TestClient(create_app(project_root=workspace, workspaces_root=workspaces_root))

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
        client = TestClient(
            create_app(project_root=workspace, workspaces_root=workspace / "workspaces")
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
        client = TestClient(create_app(project_root=base, workspaces_root=base / "ws"))
        assert client.post("/analyze").status_code == 200
        assert client.post("/generate-tests").json()["total_tests"] == 5
        run_res = client.post("/run-tests").json()
        assert run_res["summary"]["passed"] == 4
        assert run_res["summary"]["confirmed_failures"] == 1


def main() -> int:
    check_analyze_source_dir_and_poisoning_blocked()
    check_archive_unc_drive_backslash_and_reserved_names()
    check_parser_symlink_containment()
    check_testgen_injection_blocked_and_docstring_safe()
    check_verifier_untrusted_test_rejection_and_trusted_demo()
    print("v8 security remediation regression tests: PASSED.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
