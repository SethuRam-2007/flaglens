"""Execute generated pytest suites and record verification results."""

from dataclasses import asdict, dataclass
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
from typing import Any

from app.testgen.generator import (
    validate_entry_point,
    validate_flag_identifier,
    validate_generated_test_ast,
)


SCHEMA_VERSION = "1.0"


@dataclass(frozen=True)
class VerificationResult:
    """Captured execution outcome for one generated test case."""

    kind: str
    pair: list[str]
    flags: list[str]
    test_name: str
    test_file: str
    entry_point: str
    status: str  # Application behavior status: "PASS" or "FAIL"
    pytest_status: str  # Raw pytest status: "PASSED" or "FAILED"
    verification_status: str  # "BASELINE_PASS", "CONFIRMED_FAILURE", "UNEXPECTED_FAILURE", "NO_FAILURE"
    exception_type: str | None
    exception_message: str | None
    traceback: str | None
    duration: float

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class VerificationReport:
    """Top-level report written to data/test_results.json."""

    schema_version: str
    executed_at: str
    source_metadata: str
    summary: dict[str, int]
    results: list[VerificationResult]

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "executed_at": self.executed_at,
            "source_metadata": self.source_metadata,
            "summary": dict(self.summary),
            "results": [item.to_dict() for item in self.results],
        }


def run_verification(
    metadata_path: str | Path,
    project_root: str | Path | None = None,
    source_dir: str | Path | None = None,
) -> VerificationReport:
    """Execute every generated test in metadata_path and return a VerificationReport."""
    meta_file = Path(metadata_path)
    if not meta_file.is_file():
        raise FileNotFoundError(f"Generated test metadata not found: {meta_file}")

    root_dir = Path(project_root) if project_root is not None else meta_file.resolve().parents[1]
    app_dir = Path(source_dir) if source_dir is not None else root_dir / "sample_app"
    backend_dir = Path(__file__).resolve().parents[2]

    metadata = json.loads(meta_file.read_text(encoding="utf-8"))
    test_entries = list(metadata.get("tests", []))
    if not test_entries:
        test_entries = list(metadata.get("interaction_tests", [])) + list(
            metadata.get("baseline_tests", [])
        )

    results: list[VerificationResult] = []
    for entry in test_entries:
        result = _execute_single_test(
            entry=entry,
            root_dir=root_dir,
            app_dir=app_dir,
            backend_dir=backend_dir,
        )
        results.append(result)

    passed_count = sum(1 for item in results if item.status == "PASS")
    failed_count = sum(1 for item in results if item.status == "FAIL")
    confirmed_failures = sum(
        1 for item in results if item.verification_status == "CONFIRMED_FAILURE"
    )

    return VerificationReport(
        schema_version=SCHEMA_VERSION,
        executed_at=datetime.now(timezone.utc).astimezone().isoformat(timespec="seconds"),
        source_metadata=_relative_posix(meta_file, root_dir),
        summary={
            "total": len(results),
            "passed": passed_count,
            "failed": failed_count,
            "confirmed_failures": confirmed_failures,
        },
        results=results,
    )


def save_results(report: VerificationReport, output_path: str | Path) -> Path:
    """Persist VerificationReport to data/test_results.json."""
    target = Path(output_path)
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(
        json.dumps(report.to_dict(), indent=2) + "\n",
        encoding="utf-8",
    )
    return target


def format_report(report: VerificationReport) -> str:
    """Format verification results for terminal output."""
    lines = [
        (
            f"Executed {report.summary['total']} tests | "
            f"PASS={report.summary['passed']} FAIL={report.summary['failed']} "
            f"(confirmed failures={report.summary['confirmed_failures']})"
        ),
        "",
    ]
    for item in report.results:
        label = " + ".join(item.flags)
        lines.append(f"{label} -> {item.status} (pytest: {item.pytest_status})")
        if item.exception_type:
            lines.append(
                f"  Exception: {item.exception_type}: {item.exception_message or ''}".rstrip()
            )
    return "\n".join(lines)


def _execute_single_test(
    entry: dict[str, Any],
    root_dir: Path,
    app_dir: Path,
    backend_dir: Path,
) -> VerificationResult:
    test_rel = entry["test_file"]
    approved_tests_dir = (root_dir / "generated_tests").resolve()
    raw_test_path = Path(test_rel)
    if not raw_test_path.is_absolute():
        raw_test_path = root_dir / test_rel
    test_path = raw_test_path.resolve()

    if (
        raw_test_path.is_symlink()
        or not test_path.is_relative_to(approved_tests_dir)
        or test_path.suffix != ".py"
    ):
        return VerificationResult(
            kind=entry.get("kind", "unknown"),
            pair=list(entry.get("pair", [])),
            flags=list(entry.get("flags", [])),
            test_name=entry.get("test_name", ""),
            test_file=test_rel,
            entry_point=entry.get("entry_point", ""),
            status="FAIL",
            pytest_status="ERROR",
            verification_status="UNEXPECTED_FAILURE",
            exception_type="SecurityError",
            exception_message=f"Refused untrusted generated test path outside approved directory: {test_rel}",
            traceback=None,
            duration=0.0,
        )

    if not test_path.is_file():
        return VerificationResult(
            kind=entry.get("kind", "unknown"),
            pair=list(entry.get("pair", [])),
            flags=list(entry.get("flags", [])),
            test_name=entry.get("test_name", ""),
            test_file=test_rel,
            entry_point=entry.get("entry_point", ""),
            status="FAIL",
            pytest_status="ERROR",
            verification_status="UNEXPECTED_FAILURE",
            exception_type="FileNotFoundError",
            exception_message=f"Test file not found: {test_path}",
            traceback=None,
            duration=0.0,
        )

    try:
        validate_generated_test_ast(test_path.read_text(encoding="utf-8"))
    except ValueError as exc:
        return VerificationResult(
            kind=entry.get("kind", "unknown"),
            pair=list(entry.get("pair", [])),
            flags=list(entry.get("flags", [])),
            test_name=entry.get("test_name", ""),
            test_file=test_rel,
            entry_point=entry.get("entry_point", ""),
            status="FAIL",
            pytest_status="ERROR",
            verification_status="UNEXPECTED_FAILURE",
            exception_type="SecurityError",
            exception_message=str(exc),
            traceback=None,
            duration=0.0,
        )

    pytest_payload = _run_pytest_subprocess(test_path, root_dir, backend_dir)
    test_records = pytest_payload.get("tests", [])
    record = test_records[0] if test_records else {}

    pytest_status = record.get("outcome") or (
        "PASSED" if pytest_payload.get("exit_status") == 0 else "FAILED"
    )
    exc_type = record.get("exception_type")
    exc_message = record.get("exception_message")
    tb_text = record.get("traceback")
    duration = float(record.get("duration", 0.0))

    kind = entry.get("kind", "baseline")
    expected_exception = entry.get("expected_exception")

    if kind == "interaction":
        if pytest_status == "PASSED" and expected_exception:
            # Generated test confirmed the expected exception via pytest.raises;
            # execute an unguarded probe to record the real runtime exception and traceback.
            probe = _probe_entry_point_exception(
                app_dir=app_dir,
                entry_point=entry.get("entry_point", "checkout.py::checkout"),
                flags=list(entry.get("flags", [])),
            )
            status = "FAIL" if probe["raised"] else "PASS"
            verification_status = (
                "CONFIRMED_FAILURE" if probe["raised"] else "NO_FAILURE"
            )
            exc_type = probe["exception_type"]
            exc_message = probe["exception_message"]
            tb_text = probe["traceback"]
        elif pytest_status == "PASSED":
            status = "PASS"
            verification_status = "NO_FAILURE"
        else:
            status = "FAIL"
            verification_status = (
                "CONFIRMED_FAILURE" if exc_type else "UNEXPECTED_FAILURE"
            )
    else:
        if pytest_status == "PASSED":
            status = "PASS"
            verification_status = "BASELINE_PASS"
        else:
            status = "FAIL"
            verification_status = "UNEXPECTED_FAILURE"

    return VerificationResult(
        kind=kind,
        pair=list(entry.get("pair", [])),
        flags=list(entry.get("flags", [])),
        test_name=entry.get("test_name", record.get("name", "")),
        test_file=test_rel,
        entry_point=entry.get("entry_point", ""),
        status=status,
        pytest_status=pytest_status,
        verification_status=verification_status,
        exception_type=exc_type,
        exception_message=exc_message,
        traceback=tb_text,
        duration=duration,
    )


def _run_pytest_subprocess(
    test_path: Path,
    root_dir: Path,
    backend_dir: Path,
) -> dict[str, Any]:
    with tempfile.NamedTemporaryFile(suffix=".json", delete=False) as tmp:
        report_file = Path(tmp.name)

    try:
        env = os.environ.copy()
        existing_pp = env.get("PYTHONPATH", "")
        pp_parts = [str(backend_dir)] + ([existing_pp] if existing_pp else [])
        env["PYTHONPATH"] = os.pathsep.join(pp_parts)
        env["FLAGLENS_PYTEST_REPORT"] = str(report_file)

        proc = subprocess.run(
            [
                sys.executable,
                "-m",
                "pytest",
                str(test_path),
                "-q",
                "--tb=short",
                "-p",
                "app.verification._pytest_plugin",
            ],
            cwd=str(root_dir),
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )
        if report_file.is_file() and report_file.stat().st_size > 0:
            return json.loads(report_file.read_text(encoding="utf-8"))
        return {
            "exit_status": proc.returncode,
            "tests": [
                {
                    "name": test_path.stem,
                    "outcome": "PASSED" if proc.returncode == 0 else "FAILED",
                    "duration": 0.0,
                    "exception_type": None if proc.returncode == 0 else "PytestError",
                    "exception_message": None if proc.returncode == 0 else (proc.stderr or proc.stdout).strip(),
                    "traceback": None if proc.returncode == 0 else (proc.stdout + "\n" + proc.stderr).strip(),
                }
            ],
        }
    finally:
        if report_file.exists():
            report_file.unlink()


def _probe_entry_point_exception(
    app_dir: Path,
    entry_point: str,
    flags: list[str],
) -> dict[str, Any]:
    """Run the entry point directly with flags enabled to capture real exception + traceback."""
    module_name, func_name = validate_entry_point(entry_point)
    validated_flags = [validate_flag_identifier(flag) for flag in flags]
    resolved_app_dir = app_dir.resolve()
    if app_dir.is_symlink() or not resolved_app_dir.is_dir():
        raise ValueError(f"Unsafe or missing verification source directory: {app_dir}")

    probe_script = """
import importlib
import json
import sys
import traceback

app_dir, module_name, func_name, flags_json = sys.argv[1:5]
sys.path.insert(0, app_dir)

flags_mod = importlib.import_module("flags")
flags_mod.reset()
try:
    inv_mod = importlib.import_module("inventory")
    if hasattr(inv_mod, "reset_inventory"):
        inv_mod.reset_inventory()
except ImportError:
    pass

for flag in json.loads(flags_json):
    flags_mod.enable(flag)

target_mod = importlib.import_module(module_name)
fn = getattr(target_mod, func_name)

cart = [
    {"sku": "mug", "name": "Coffee mug", "price": 12.0, "qty": 1},
    {"sku": "shirt", "name": "T-shirt", "price": 20.0, "qty": 1},
]
email = "ada@example.com"

try:
    fn(cart, email)
    print(json.dumps({"raised": False, "exception_type": None, "exception_message": None, "traceback": None}))
except Exception as exc:
    print(json.dumps({
        "raised": True,
        "exception_type": type(exc).__name__,
        "exception_message": str(exc),
        "traceback": traceback.format_exc(),
    }))
"""
    proc = subprocess.run(
        [
            sys.executable,
            "-c",
            probe_script,
            str(resolved_app_dir),
            module_name,
            func_name,
            json.dumps(validated_flags),
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode == 0 and proc.stdout.strip():
        return json.loads(proc.stdout.strip().splitlines()[-1])
    return {
        "raised": True,
        "exception_type": "ProbeError",
        "exception_message": proc.stderr.strip() or "Failed to probe entry point",
        "traceback": proc.stderr.strip() or None,
    }


def _relative_posix(path: Path, root_dir: Path) -> str:
    try:
        return path.resolve().relative_to(root_dir.resolve()).as_posix()
    except ValueError:
        return path.as_posix()
