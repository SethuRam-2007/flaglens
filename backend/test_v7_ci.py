"""Automated CI/CD CLI, quality gate, report, security, and workflow tests for FlagLens v7.

From the flaglens folder:

    python backend/test_v7_ci.py
"""

from hashlib import sha256
import json
from pathlib import Path
import subprocess
import sys
import tempfile

BACKEND_DIR = Path(__file__).resolve().parent
PROJECT_ROOT = BACKEND_DIR.parent
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from flaglens_ci import (  # noqa: E402
    EXIT_ANALYZER_ERROR,
    EXIT_OK,
    EXIT_QUALITY_GATE_FAILED,
    main as ci_main,
    run_ci_analysis,
)

SAMPLE_APP = PROJECT_ROOT / "sample_app"
WORKFLOW_FILE = PROJECT_ROOT / ".github" / "workflows" / "flaglens-ci.yml"

PROTECTED_BENCHMARK_HASHES = {
    "benchmark/ground_truth.json": "25A12D155D11E41E0A04CF9497B6B610BA0E0194C5019C35E31F768DC31A5EAB",
    "benchmark/results/benchmark_results.json": "61DE407F1F63AE009FF0014BD950C4F1F5EB6FE86402E5C5CE95F4FC4F8C9E98",
    "benchmark/results/confusion_matrix.json": "78619719251EC92A957DFC0780A8F1AB20DEF316BA23CC1643F09BC7E272ABC4",
    "benchmark/results/pair_predictions.csv": "D15A498B6B18F545DECB772BA202BD5A2D81C2590ED5C2F900B01F2D6CEC43B3",
    "benchmark/results/summary_metrics.csv": "78B8248E0B704D8807E3CA1B78AE46E5087ADF45FF98B386AE25E025DA7735C3",
    "benchmark/results/v6_evaluation_summary.json": "AB23C2812F8FD0E8D417CB664862C6300D3EB881199C18D57DAF46434334AA21",
}


def check_valid_high_project_and_report_schema() -> None:
    with tempfile.TemporaryDirectory() as tmpdir:
        out_dir = Path(tmpdir) / "reports"

        # Default informational mode (--fail-on none) must exit 0 even with HIGH risk
        code_info, payload = run_ci_analysis(
            project_dir=SAMPLE_APP,
            output_dir=out_dir,
            fail_on="none",
            report_format="both",
        )
        assert code_info == EXIT_OK, payload["quality_gate"]
        assert payload["static_analysis_only"] is True
        assert payload["runtime_verification_executed"] is False
        assert payload["summary"]["flags_detected"] == 4
        assert payload["summary"]["pairs_evaluated"] == 6
        assert payload["summary"]["high"] == 1

        required_top_keys = {
            "project_id",
            "analysis_timestamp",
            "analyzer_version",
            "detected_flags",
            "evaluated_flag_pairs",
            "risk_findings",
            "explanations",
            "unsupported_pattern_warnings",
            "analysis_limitations",
            "quality_gate",
        }
        assert required_top_keys.issubset(payload.keys())
        assert str(SAMPLE_APP.resolve()) not in json.dumps(payload), "Must not leak local paths"

        by_pair = {f["pair_id"]: f for f in payload["risk_findings"]}
        high_item = by_pair["NEW_ORDER_FLOW+NEW_PAYMENT"]
        assert high_item["severity"] == "HIGH"
        assert high_item["risk_score"] == 90
        assert high_item["score_is_heuristic"] is True
        assert "SHARED_STATE" in high_item["evidence_categories"]
        assert high_item["source_locations"]
        assert high_item["explanation"]

        json_file = out_dir / "flaglens-report.json"
        md_file = out_dir / "flaglens-report.md"
        assert json_file.is_file()
        assert md_file.is_file()
        md_text = md_file.read_text(encoding="utf-8")
        for heading in (
            "## Analysis Summary",
            "## Quality Gate Outcome",
            "## HIGH Risk Findings",
            "## MEDIUM Risk Findings",
            "## LOW Risk Findings",
            "## Unsupported Constructs & Warnings",
            "## Analysis Limitations",
        ):
            assert heading in md_text, f"Missing heading: {heading}"

        # Blocking thresholds on HIGH risk project
        code_med, _ = run_ci_analysis(SAMPLE_APP, out_dir, fail_on="medium")
        code_high, _ = run_ci_analysis(SAMPLE_APP, out_dir, fail_on="high")
        assert code_med == EXIT_QUALITY_GATE_FAILED
        assert code_high == EXIT_QUALITY_GATE_FAILED


def check_medium_only_and_low_only_policies() -> None:
    medium_only_code = '''
def is_enabled(flag): return False

class Router:
    def __init__(self):
        self.mode = "std"

    def route(self):
        if is_enabled("USE_CACHE_BYPASS"):
            self.mode = "cached"
        elif is_enabled("ENFORCE_COMPLIANCE_CHECK"):
            self.mode = "audited"
        return self.mode
'''
    low_only_code = '''
def is_enabled(flag): return False

def step_a(state):
    if is_enabled("FLAG_ALPHA"):
        state["alpha"] = 1

def step_b(state):
    if is_enabled("FLAG_BETA"):
        state["beta"] = 2

def pipeline(state):
    step_a(state)
    step_b(state)
'''
    with tempfile.TemporaryDirectory() as tmpdir:
        base = Path(tmpdir)
        med_dir = base / "med_app"
        low_dir = base / "low_app"
        out_med = base / "out_med"
        out_low = base / "out_low"
        med_dir.mkdir()
        low_dir.mkdir()
        (med_dir / "router.py").write_text(medium_only_code, encoding="utf-8")
        (low_dir / "app.py").write_text(low_only_code, encoding="utf-8")

        c_none, p_med = run_ci_analysis(med_dir, out_med, fail_on="none")
        c_high, _ = run_ci_analysis(med_dir, out_med, fail_on="high")
        c_med, _ = run_ci_analysis(med_dir, out_med, fail_on="medium")
        assert p_med["summary"]["medium"] == 1 and p_med["summary"]["high"] == 0
        assert c_none == EXIT_OK
        assert c_high == EXIT_OK
        assert c_med == EXIT_QUALITY_GATE_FAILED

        for pol in ("none", "medium", "high"):
            c_low, p_low = run_ci_analysis(low_dir, out_low, fail_on=pol)
            assert p_low["summary"]["high"] == 0 and p_low["summary"]["medium"] == 0
            assert c_low == EXIT_OK


def check_no_flags_and_unsupported_syntax_and_no_execution() -> None:
    with tempfile.TemporaryDirectory() as tmpdir:
        base = Path(tmpdir)
        trap_file = base / "executed_trap.txt"

        # 1. No feature flags + module-level execution trap
        no_flags_dir = base / "plain_app"
        no_flags_dir.mkdir()
        (no_flags_dir / "worker.py").write_text(
            f'open(r"{trap_file}", "w").write("EXECUTED")\n\ndef greet():\n    return "hi"\n',
            encoding="utf-8",
        )
        c_nf, p_nf = run_ci_analysis(no_flags_dir, base / "out_nf", fail_on="high")
        assert c_nf == EXIT_OK
        assert p_nf["summary"]["flags_detected"] == 0
        assert not trap_file.exists(), "CI analyzer must NEVER execute analyzed source code!"

        # 2. Unsupported syntax + unsupported pattern + execution trap
        bad_dir = base / "syntax_app"
        bad_dir.mkdir()
        (bad_dir / "broken.py").write_text("def broken(:\n    pass\n", encoding="utf-8")
        (bad_dir / "legacy.py").write_text(
            "import os\ndef check():\n    return os.getenv('LEGACY_FLAG')\n",
            encoding="utf-8",
        )
        c_bad, p_bad = run_ci_analysis(bad_dir, base / "out_bad", fail_on="none")
        assert c_bad == EXIT_OK
        assert p_bad["unsupported_pattern_warnings"]["syntax_errors"]
        assert p_bad["unsupported_pattern_warnings"]["unsupported_patterns"]

        # 3. Single-format CLI flags (--format json vs --format markdown)
        out_json_only = base / "json_only"
        rc_j = ci_main(
            [
                "--project",
                str(no_flags_dir),
                "--output-dir",
                str(out_json_only),
                "--format",
                "json",
            ]
        )
        assert rc_j == EXIT_OK
        assert (out_json_only / "flaglens-report.json").is_file()
        assert not (out_json_only / "flaglens-report.md").exists()

        out_md_only = base / "md_only"
        rc_m = ci_main(
            [
                "--project",
                str(no_flags_dir),
                "--output-dir",
                str(out_md_only),
                "--format",
                "markdown",
            ]
        )
        assert rc_m == EXIT_OK
        assert (out_md_only / "flaglens-report.md").is_file()
        assert not (out_md_only / "flaglens-report.json").exists()
        assert not trap_file.exists()


def check_invalid_paths_and_cli_subprocess() -> None:
    with tempfile.TemporaryDirectory() as tmpdir:
        base = Path(tmpdir)
        out_dir = base / "out"
        missing = base / "does_not_exist"
        regular_file = base / "not_a_dir.py"
        regular_file.write_text("x = 1\n", encoding="utf-8")

        assert ci_main(["--project", str(missing), "--output-dir", str(out_dir)]) == EXIT_ANALYZER_ERROR
        assert ci_main(["--project", str(regular_file), "--output-dir", str(out_dir)]) == EXIT_ANALYZER_ERROR

        # Simulate real CLI invocation from repo root (cross-platform subprocess)
        proc_ok = subprocess.run(
            [
                sys.executable,
                "backend/flaglens_ci.py",
                "--project",
                "sample_app",
                "--output-dir",
                str(out_dir),
                "--fail-on",
                "none",
            ],
            cwd=PROJECT_ROOT,
            capture_output=True,
            text=True,
            check=False,
        )
        assert proc_ok.returncode == EXIT_OK, proc_ok.stderr

        proc_block = subprocess.run(
            [
                sys.executable,
                "backend/flaglens_ci.py",
                "--project",
                "sample_app",
                "--output-dir",
                str(out_dir),
                "--fail-on",
                "high",
            ],
            cwd=PROJECT_ROOT,
            capture_output=True,
            text=True,
            check=False,
        )
        assert proc_block.returncode == EXIT_QUALITY_GATE_FAILED, proc_block.stderr


def check_workflow_file_and_historical_hashes() -> None:
    assert WORKFLOW_FILE.is_file(), f"Missing workflow file: {WORKFLOW_FILE}"
    wf_text = WORKFLOW_FILE.read_text(encoding="utf-8")

    assert "pull_request_target" not in wf_text
    assert "contents: read" in wf_text
    assert "ubuntu-latest" in wf_text
    assert "actions/checkout@v4" in wf_text
    assert "actions/setup-python@v5" in wf_text
    assert "actions/upload-artifact@v4" in wf_text
    assert "backend/requirements.txt" in wf_text
    assert "backend/flaglens_ci.py" in wf_text
    assert "workflow_dispatch:" in wf_text
    for test_script in sorted((PROJECT_ROOT / "backend").glob("test_*.py")):
        assert f"backend/{test_script.name}" in wf_text, f"Missing in CI workflow: {test_script.name}"

    for rel_path, expected_sha in PROTECTED_BENCHMARK_HASHES.items():
        actual_sha = sha256((PROJECT_ROOT / rel_path).read_bytes()).hexdigest().upper()
        assert actual_sha == expected_sha, f"Historical benchmark modified: {rel_path}"


def main() -> int:
    check_valid_high_project_and_report_schema()
    check_medium_only_and_low_only_policies()
    check_no_flags_and_unsupported_syntax_and_no_execution()
    check_invalid_paths_and_cli_subprocess()
    check_workflow_file_and_historical_hashes()
    print("v7 CI CLI, quality gate, report, security, and workflow tests: PASSED.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
