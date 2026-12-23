"""Comprehensive tests for FlagLens v2: secure ZIP upload, project isolation, and independent projects.

From the flaglens folder:

    python backend/test_v2_upload_and_isolation.py
"""

from io import BytesIO
import json
from pathlib import Path
import shutil
import stat
import sys
import tempfile
import zipfile

from fastapi.testclient import TestClient

from app.api.main import create_app
from auth_test_utils import TEST_AUTH_SECRET, authenticated_client
from app.projects.archive import (
    MAX_DIR_DEPTH,
    MAX_EXTRACTED_BYTES,
    MAX_FILE_COUNT,
    MAX_UPLOAD_BYTES,
)

PROJECT_ROOT = Path(__file__).resolve().parents[1]
SAMPLE_APP = PROJECT_ROOT / "sample_app"
DOC_PROCESSOR = PROJECT_ROOT / "test_fixtures" / "doc_processor"
BOOKING_SERVICE = PROJECT_ROOT / "test_fixtures" / "booking_service"


def _zip_directory(source_dir: Path, wrap_folder: str | None = None) -> bytes:
    buf = BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for path in sorted(source_dir.rglob("*.py")):
            if "__pycache__" in path.parts:
                continue
            rel = path.relative_to(source_dir).as_posix()
            arcname = f"{wrap_folder}/{rel}" if wrap_folder else rel
            zf.writestr(arcname, path.read_text(encoding="utf-8"))
    return buf.getvalue()


def _zip_entries(entries: list[tuple[str, bytes]]) -> bytes:
    buf = BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for name, data in entries:
            zf.writestr(name, data)
    return buf.getvalue()


def check_security_rejections(client: TestClient) -> bool:
    # 1. Invalid / corrupt ZIP
    r = client.post(
        "/projects/upload",
        files={"file": ("broken.zip", b"not-a-zip-payload", "application/zip")},
    )
    assert r.status_code == 400, f"Expected 400 for corrupt zip, got {r.status_code}"

    # 2. Empty file
    r = client.post(
        "/projects/upload",
        files={"file": ("empty.zip", b"", "application/zip")},
    )
    assert r.status_code == 400, f"Expected 400 for empty upload, got {r.status_code}"

    # 3. Wrong extension
    r = client.post(
        "/projects/upload",
        files={"file": ("code.tar.gz", _zip_entries([("a.py", b"x = 1\n")]), "application/gzip")},
    )
    assert r.status_code == 400, f"Expected 400 for non-.zip filename, got {r.status_code}"

    # 4. Path traversal
    r = client.post(
        "/projects/upload",
        files={"file": ("traversal.zip", _zip_entries([("../evil.py", b"x = 1\n")]), "application/zip")},
    )
    assert r.status_code == 400, f"Expected 400 for traversal, got {r.status_code}"

    # 5. Absolute Unix & Windows paths
    for bad_path in ("/etc/evil.py", "C:/Windows/evil.py"):
        r = client.post(
            "/projects/upload",
            files={"file": ("abs.zip", _zip_entries([(bad_path, b"x = 1\n")]), "application/zip")},
        )
        assert r.status_code == 400, f"Expected 400 for absolute path {bad_path}, got {r.status_code}"

    # 6. Symbolic link entry
    buf = BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        info = zipfile.ZipInfo("link.py")
        info.create_system = 3  # Unix
        info.external_attr = (stat.S_IFLNK | 0o777) << 16
        zf.writestr(info, b"/etc/passwd")
    r = client.post(
        "/projects/upload",
        files={"file": ("symlink.zip", buf.getvalue(), "application/zip")},
    )
    assert r.status_code == 400, f"Expected 400 for symlink, got {r.status_code}"

    # 7. Encrypted entry (set general purpose bit 0 in ZIP headers)
    raw_zip = bytearray(_zip_entries([("secret.py", b"x = 1\n")]))
    # Set bit 0 in local file header (offset 6) and central directory header (PK\x01\x02 + 8)
    raw_zip[6] |= 0x01
    cd_offset = raw_zip.find(b"PK\x01\x02")
    assert cd_offset != -1
    raw_zip[cd_offset + 8] |= 0x01
    r = client.post(
        "/projects/upload",
        files={"file": ("encrypted.zip", bytes(raw_zip), "application/zip")},
    )
    assert r.status_code == 400, f"Expected 400 for encrypted archive, got {r.status_code}"

    # 8. Nested archive
    inner = _zip_entries([("inner.py", b"x = 1\n")])
    r = client.post(
        "/projects/upload",
        files={
            "file": (
                "nested.zip",
                _zip_entries([("app.py", b"x = 1\n"), ("inner.zip", inner)]),
                "application/zip",
            )
        },
    )
    assert r.status_code == 400, f"Expected 400 for nested archive, got {r.status_code}"

    # 9. Executable / unsupported dangerous file
    r = client.post(
        "/projects/upload",
        files={
            "file": (
                "exec.zip",
                _zip_entries([("app.py", b"x = 1\n"), ("run.sh", b"#!/bin/sh\nrm -rf /\n")]),
                "application/zip",
            )
        },
    )
    assert r.status_code == 400, f"Expected 400 for executable script, got {r.status_code}"

    # 10. ZIP with no Python files
    r = client.post(
        "/projects/upload",
        files={
            "file": (
                "nopy.zip",
                _zip_entries([("README.md", b"# Hello\n"), ("config.json", b"{}")]),
                "application/zip",
            )
        },
    )
    assert r.status_code == 400, f"Expected 400 for no-Python zip, got {r.status_code}"

    # 11. Deep directory structure (> MAX_DIR_DEPTH)
    deep_path = "/".join(f"d{i}" for i in range(MAX_DIR_DEPTH + 1)) + "/deep.py"
    r = client.post(
        "/projects/upload",
        files={"file": ("deep.zip", _zip_entries([(deep_path, b"x = 1\n")]), "application/zip")},
    )
    assert r.status_code == 400, f"Expected 400 for deep path, got {r.status_code}"

    # 12. Excessive file count (> MAX_FILE_COUNT)
    many_entries = [(f"mod_{i}.py", b"x = 1\n") for i in range(MAX_FILE_COUNT + 1)]
    r = client.post(
        "/projects/upload",
        files={"file": ("many.zip", _zip_entries(many_entries), "application/zip")},
    )
    assert r.status_code == 400, f"Expected 400 for excessive file count, got {r.status_code}"

    # 13. Excessive extracted size (> MAX_EXTRACTED_BYTES, zip-bomb style)
    big_text = b"# " + (b"A" * (MAX_EXTRACTED_BYTES + 1024)) + b"\n"
    r = client.post(
        "/projects/upload",
        files={"file": ("bomb.zip", _zip_entries([("huge.py", big_text)]), "application/zip")},
    )
    assert r.status_code == 400, f"Expected 400 for excessive extracted size, got {r.status_code}"

    # 14. Oversized compressed upload (> MAX_UPLOAD_BYTES)
    oversized = b"PK\x03\x04" + (b"\x00" * (MAX_UPLOAD_BYTES + 1024))
    r = client.post(
        "/projects/upload",
        files={"file": ("oversized.zip", oversized, "application/zip")},
    )
    assert r.status_code == 413, f"Expected 413 for oversized upload, got {r.status_code}"

    print("security checks: all 14 unsafe/invalid archive cases rejected cleanly.")
    return True


def check_no_flags_project(client: TestClient) -> bool:
    no_flags_zip = _zip_entries(
        [
            ("utils.py", b"def add(a, b):\n    return a + b\n"),
            ("main.py", b"from utils import add\ndef run():\n    return add(1, 2)\n"),
        ]
    )
    up = client.post(
        "/projects/upload",
        files={"file": ("plain_python.zip", no_flags_zip, "application/zip")},
        data={"project_name": "plain_python"},
    )
    assert up.status_code == 200, up.text
    pid = up.json()["project_id"]

    an = client.post(f"/analyze?project_id={pid}")
    assert an.status_code == 200, an.text
    an_data = an.json()
    assert an_data["flags_discovered"] == 0
    assert an_data["flags"] == []

    flags_r = client.get(f"/flags?project_id={pid}")
    assert flags_r.status_code == 200
    assert flags_r.json()["total"] == 0
    assert flags_r.json()["warnings"], "Expected warning when no flags detected"

    risks_r = client.get(f"/risks?project_id={pid}")
    assert risks_r.status_code == 200
    assert risks_r.json()["total_pairs_analyzed"] == 0

    print("no-flags project: handled cleanly with 0 flags and explicit warnings.")
    return True


def check_independent_projects_and_isolation(client: TestClient) -> bool:
    # Verify code execution guard: top-level side effect file must NEVER be created
    side_effect_path = Path(tempfile.gettempdir()) / "flaglens_should_never_execute.txt"
    if side_effect_path.exists():
        side_effect_path.unlink()

    doc_zip = _zip_entries(
        [
            (
                f"doc_processor/{p.name}",
                p.read_bytes(),
            )
            for p in sorted(DOC_PROCESSOR.glob("*.py"))
        ]
        + [("doc_processor/README.md", b"# Document Processor\n")]
    )
    # Inject a module-level side effect in doc_processor's pipeline to prove static-only parsing
    doc_zip_with_trap = _zip_entries(
        [
            (
                f"doc_processor/{p.name}",
                (
                    p.read_text(encoding="utf-8")
                    + (
                        f'\nopen(r"{side_effect_path}", "w").write("EXECUTED")\n'
                        if p.name == "flags.py"
                        else ""
                    )
                ).encode("utf-8"),
            )
            for p in sorted(DOC_PROCESSOR.glob("*.py"))
        ]
    )

    up_doc = client.post(
        "/projects/upload",
        files={"file": ("doc_processor.zip", doc_zip_with_trap, "application/zip")},
        data={"project_name": "doc_processor"},
    )
    assert up_doc.status_code == 200, up_doc.text
    doc_pid = up_doc.json()["project_id"]

    # Before analyze: must return 404 (must NOT leak sample_app!)
    assert client.get(f"/flags?project_id={doc_pid}").status_code == 404
    assert client.get(f"/graph?project_id={doc_pid}").status_code == 404
    assert client.get(f"/risks?project_id={doc_pid}").status_code == 404

    an_doc = client.post(f"/analyze?project_id={doc_pid}")
    assert an_doc.status_code == 200, an_doc.text
    assert not side_effect_path.exists(), "Uploaded Python code was executed!"

    doc_flags = client.get(f"/flags?project_id={doc_pid}").json()
    doc_graph = client.get(f"/graph?project_id={doc_pid}").json()
    doc_risks = client.get(f"/risks?project_id={doc_pid}").json()
    doc_exps = client.get(f"/explanations?project_id={doc_pid}").json()
    doc_results = client.get(f"/results?project_id={doc_pid}").json()

    assert set(doc_flags["flags"]) == {
        "OCR_FAST_PATH",
        "STRICT_PII_REDACTION",
        "ENABLE_WATERMARK",
        "COMPRESS_ARCHIVE",
    }, f"Unexpected doc_processor flags: {doc_flags}"
    assert "NEW_PAYMENT" not in json.dumps(doc_risks)
    assert doc_results["runtime_verification_status"] == "Not Executed"
    assert doc_results["execution_allowed"] is False

    # Execution endpoints must reject uploaded projects
    assert client.post(f"/generate-tests?project_id={doc_pid}").status_code == 400
    assert client.post(f"/run-tests?project_id={doc_pid}").status_code == 400

    # Upload second independent project: booking_service (keep package wrapper because __init__.py exists)
    booking_zip = _zip_directory(BOOKING_SERVICE, wrap_folder="booking_service")
    up_book = client.post(
        "/projects/upload",
        files={"file": ("booking_service.zip", booking_zip, "application/zip")},
        data={"project_name": "booking_service"},
    )
    assert up_book.status_code == 200, up_book.text
    book_pid = up_book.json()["project_id"]
    assert book_pid != doc_pid

    an_book = client.post(f"/analyze?project_id={book_pid}")
    assert an_book.status_code == 200, an_book.text

    book_flags = client.get(f"/flags?project_id={book_pid}").json()
    book_graph = client.get(f"/graph?project_id={book_pid}").json()
    book_risks = client.get(f"/risks?project_id={book_pid}").json()
    book_exps = client.get(f"/explanations?project_id={book_pid}").json()

    assert set(book_flags["flags"]) == {
        "INSTANT_HOLD_RELEASE",
        "REQUIRE_HOLD_TOKEN",
        "DYNAMIC_PRICING",
        "SEND_SMS_RECEIPT",
    }, f"Unexpected booking_service flags: {book_flags}"
    assert "OCR_FAST_PATH" not in json.dumps(book_risks)
    assert "NEW_PAYMENT" not in json.dumps(book_risks)

    # Confirm sample_app remained completely isolated & intact
    sample_flags = client.get("/flags").json()
    assert set(sample_flags["flags"]) == {
        "NEW_PAYMENT",
        "NEW_ORDER_FLOW",
        "DISCOUNT_ENGINE",
        "INVENTORY_SYNC",
    }

    print("\n=== FIRST PREDICTIONS: doc_processor ===")
    print("Evaluation:", json.dumps(an_doc.json()["evaluation"], indent=2))
    print(
        "Risks:",
        json.dumps(
            [
                {
                    "pair_id": r["pair_id"],
                    "risk_score": r["risk_score"],
                    "risk_level": r["risk_level"],
                    "score_breakdown": r["score_breakdown"],
                    "shared_symbols": r["shared_symbols"],
                    "reachable_exceptions": r["reachable_exceptions"],
                }
                for r in doc_risks["risks"]
            ],
            indent=2,
        ),
    )

    print("\n=== FIRST PREDICTIONS: booking_service ===")
    print("Evaluation:", json.dumps(an_book.json()["evaluation"], indent=2))
    print(
        "Risks:",
        json.dumps(
            [
                {
                    "pair_id": r["pair_id"],
                    "risk_score": r["risk_score"],
                    "risk_level": r["risk_level"],
                    "score_breakdown": r["score_breakdown"],
                    "shared_symbols": r["shared_symbols"],
                    "reachable_exceptions": r["reachable_exceptions"],
                }
                for r in book_risks["risks"]
            ],
            indent=2,
        ),
    )
    print(
        f"\nGraph sizes -> doc_processor: {len(doc_graph['nodes'])} nodes / {len(doc_graph['edges'])} edges | "
        f"booking_service: {len(book_graph['nodes'])} nodes / {len(book_graph['edges'])} edges"
    )
    print(
        f"Explanations -> doc_processor: {doc_exps['total_explanations']} | booking_service: {book_exps['total_explanations']}"
    )
    return True


def main() -> int:
    with tempfile.TemporaryDirectory() as folder:
        workspace = Path(folder)
        shutil.copytree(SAMPLE_APP, workspace / "sample_app")
        workspaces_root = workspace / "uploaded_workspaces"

        client = authenticated_client(
            create_app(
                project_root=workspace,
                workspaces_root=workspaces_root,
                auth_secret=TEST_AUTH_SECRET,
            )
        )
        assert check_security_rejections(client)
        assert check_no_flags_project(client)
        assert check_independent_projects_and_isolation(client)

    print("\nv2 upload, security, isolation, and independent evaluation tests: PASSED.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
