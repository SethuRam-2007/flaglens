"""End-to-end integration tests for the full FlagLens backend and FastAPI pipeline.

From the flaglens folder:

    python backend/test_integration.py
"""

import ast
import io
import shutil
import sys
import tempfile
import zipfile
from pathlib import Path
from unittest.mock import patch

from fastapi.testclient import TestClient

from app.api.main import create_app
from auth_test_utils import TEST_AUTH_SECRET, authenticated_client
from app.dependencies.analyzer import build_graph, save_graph
from app.discovery import scanner as discovery_scanner
from app.discovery.scanner import discover_flags
from app.explainability.explainer import generate_explanations, save_explanations
from app.risk.detector import detect_risks, save_risks
from app.testgen.generator import generate_tests, save_metadata
from app.verification.verifier import run_verification, save_results

PROJECT_ROOT = Path(__file__).resolve().parents[1]
SAMPLE_APP = PROJECT_ROOT / "sample_app"


def check_pipeline_modules():
    """Verify Discovery -> Dependencies -> Risk -> TestGen -> Verification -> Explainability."""
    with tempfile.TemporaryDirectory() as folder:
        workspace = Path(folder)
        app_dir = workspace / "sample_app"
        data_dir = workspace / "data"
        tests_dir = workspace / "generated_tests"
        shutil.copytree(SAMPLE_APP, app_dir)

        usages = discover_flags(app_dir)
        flag_names = [u.flag_name for u in usages]
        if set(flag_names) != {
            "NEW_PAYMENT",
            "NEW_ORDER_FLOW",
            "DISCOUNT_ENGINE",
            "INVENTORY_SYNC",
        }:
            print(f"Discovery mismatch: {flag_names}")
            return False

        graph = build_graph(app_dir)
        graph_path = save_graph(graph, data_dir / "graph.json")

        risk_report = detect_risks(app_dir, graph_path=graph_path)
        risks_path = save_risks(risk_report, data_dir / "risks.json")
        if risk_report.summary["high"] != 1 or risk_report.summary["test_candidates"] != 1:
            print(f"Unexpected risk summary: {risk_report.summary}")
            return False

        gen_result = generate_tests(
            risks_path=risks_path,
            source_dir=app_dir,
            output_dir=tests_dir,
            project_root=workspace,
        )
        meta_path = save_metadata(gen_result, data_dir / "generated_tests.json")
        if gen_result.total_tests != 5:
            print(f"Expected 5 generated tests, got {gen_result.total_tests}")
            return False

        ver_report = run_verification(
            metadata_path=meta_path,
            project_root=workspace,
            source_dir=app_dir,
        )
        results_path = save_results(ver_report, data_dir / "test_results.json")
        if ver_report.summary["passed"] != 4 or ver_report.summary["failed"] != 1:
            print(f"Unexpected verification summary: {ver_report.summary}")
            return False

        exp_report = generate_explanations(
            risks_path=risks_path,
            results_path=results_path,
            project_root=workspace,
        )
        save_explanations(exp_report, data_dir / "explanations.json")
        if exp_report.total_explanations != 6:
            print(f"Expected 6 explanations, got {exp_report.total_explanations}")
            return False

    print("pipeline modules: full end-to-end flow passed.")
    return True


def check_fastapi_endpoints():
    """Verify all FastAPI endpoints against an isolated workspace copy."""
    with tempfile.TemporaryDirectory() as folder:
        workspace = Path(folder)
        shutil.copytree(SAMPLE_APP, workspace / "sample_app")

        client = authenticated_client(
            create_app(project_root=workspace, auth_secret=TEST_AUTH_SECRET)
        )

        health = client.get("/health")
        if health.status_code != 200 or health.json().get("status") != "ok":
            print(f"/health failed: {health.status_code} {health.text}")
            return False

        if client.get("/results").status_code != 404:
            print("Expected /results to return 404 before tests run.")
            return False

        analyze = client.post("/analyze")
        if analyze.status_code != 200 or analyze.json().get("flags_discovered") != 4:
            print(f"POST /analyze failed: {analyze.status_code} {analyze.text}")
            return False

        flags_resp = client.get("/flags")
        if flags_resp.status_code != 200 or flags_resp.json().get("total") != 4:
            print(f"GET /flags failed: {flags_resp.status_code} {flags_resp.text}")
            return False

        graph_resp = client.get("/graph")
        if graph_resp.status_code != 200 or not graph_resp.json().get("nodes"):
            print(f"GET /graph failed: {graph_resp.status_code} {graph_resp.text}")
            return False

        risks_resp = client.get("/risks")
        risks_data = risks_resp.json()
        if risks_resp.status_code != 200 or risks_data["summary"]["high"] != 1:
            print(f"GET /risks failed: {risks_resp.status_code} {risks_resp.text}")
            return False

        if client.post("/run-tests").status_code != 400:
            print("Expected POST /run-tests before POST /generate-tests to return 400.")
            return False

        gen_resp = client.post("/generate-tests")
        if gen_resp.status_code != 200 or gen_resp.json().get("total_tests") != 5:
            print(f"POST /generate-tests failed: {gen_resp.status_code} {gen_resp.text}")
            return False

        run_resp = client.post("/run-tests")
        run_data = run_resp.json()
        if (
            run_resp.status_code != 200
            or run_data["summary"]["passed"] != 4
            or run_data["summary"]["failed"] != 1
        ):
            print(f"POST /run-tests failed: {run_resp.status_code} {run_resp.text}")
            return False

        results_resp = client.get("/results")
        results_data = results_resp.json()
        if results_resp.status_code != 200:
            print(f"GET /results failed: {results_resp.status_code} {results_resp.text}")
            return False
        failed_items = [r for r in results_data["results"] if r["status"] == "FAIL"]
        if (
            len(failed_items) != 1
            or failed_items[0]["exception_type"] != "RuntimeError"
            or failed_items[0]["exception_message"] != "Payment token missing"
        ):
            print(f"GET /results unexpected failure payload: {failed_items}")
            return False

        exp_resp = client.get("/explanations")
        exp_data = exp_resp.json()
        if exp_resp.status_code != 200 or exp_data["total_explanations"] != 6:
            print(f"GET /explanations failed: {exp_resp.status_code} {exp_resp.text}")
            return False
        high_exp = next(
            (e for e in exp_data["explanations"] if e["pair_id"] == "NEW_ORDER_FLOW+NEW_PAYMENT"),
            None,
        )
        if not high_exp or high_exp["verification_status"] != "CONFIRMED_FAILURE":
            print(f"GET /explanations missing confirmed failure: {high_exp}")
            return False

    print("fastapi integration: all 9 API endpoints verified end-to-end.")
    return True


def check_single_parse_ast_and_discovery_reuse():
    """Verify full analysis parses each file once and never leaks state across projects."""
    from app.dependencies import analyzer as dependencies_analyzer
    from app.projects.manager import ProjectManager
    from app.risk import detector as risk_detector
    from flaglens_ci import EXIT_OK, run_ci_analysis

    expected_sample_files = len(
        [p for p in SAMPLE_APP.rglob("*.py") if "__pycache__" not in p.parts]
    )
    orig_parse = ast.parse
    orig_bundle_fn = discovery_scanner.discover_flags_with_bundle

    def run_counted(fn):
        counts = {"ast_parse": 0, "discover_bundle": 0}

        def counting_parse(*args, **kwargs):
            counts["ast_parse"] += 1
            return orig_parse(*args, **kwargs)

        def counting_bundle(*args, **kwargs):
            counts["discover_bundle"] += 1
            return orig_bundle_fn(*args, **kwargs)

        with (
            patch.object(ast, "parse", side_effect=counting_parse),
            patch.object(discovery_scanner, "discover_flags_with_bundle", side_effect=counting_bundle),
            patch.object(dependencies_analyzer, "discover_flags_with_bundle", side_effect=counting_bundle),
            patch.object(risk_detector, "discover_flags_with_bundle", side_effect=counting_bundle),
        ):
            result = fn()
        return result, counts

    with tempfile.TemporaryDirectory() as tmpdir:
        tmp = Path(tmpdir)
        pm_root = tmp / "pm_root"
        shutil.copytree(SAMPLE_APP, pm_root / "sample_app")
        pm = ProjectManager(
            project_root=pm_root,
            workspaces_root=tmp / "workspaces",
        )
        summary, counts = run_counted(lambda: pm.analyze_project("sample_app"))
        assert summary["flags_discovered"] == 4
        assert summary["evaluation"]["pairs_analyzed"] == 6
        assert counts["ast_parse"] == expected_sample_files, (
            f"Expected 1x ast.parse per file ({expected_sample_files}), got {counts}"
        )
        assert counts["discover_bundle"] == 1, f"Expected 1x discovery, got {counts}"

        # Standalone APIs also parse each file only once internally
        _g, g_counts = run_counted(lambda: build_graph(SAMPLE_APP))
        assert g_counts["ast_parse"] == expected_sample_files, g_counts
        assert g_counts["discover_bundle"] == 1, g_counts

        _r, r_counts = run_counted(lambda: detect_risks(SAMPLE_APP))
        assert r_counts["ast_parse"] == expected_sample_files, r_counts
        assert r_counts["discover_bundle"] == 1, r_counts

        (ci_code, ci_payload), ci_counts = run_counted(
            lambda: run_ci_analysis(SAMPLE_APP, tmp / "ci_out", fail_on="none")
        )
        assert ci_code == EXIT_OK
        assert ci_payload["summary"]["flags_detected"] == 4
        assert ci_counts["ast_parse"] == expected_sample_files, ci_counts
        assert ci_counts["discover_bundle"] == 1, ci_counts

        # Cross-project isolation via API upload: second project must not leak sample_app state
        zip_buf = io.BytesIO()
        with zipfile.ZipFile(zip_buf, "w") as zf:
            zf.writestr(
                "mini_app.py",
                "FLAG_ISOLATION_X = 'FLAG_ISOLATION_X'\n"
                "FLAG_ISOLATION_Y = 'FLAG_ISOLATION_Y'\n"
                "def handler(ctx):\n"
                "    if is_enabled(FLAG_ISOLATION_X):\n"
                "        ctx['val'] = 1\n"
                "    if is_enabled(FLAG_ISOLATION_Y):\n"
                "        ctx['val'] = 2\n",
            )
        api_root = tmp / "api_root"
        shutil.copytree(SAMPLE_APP, api_root / "sample_app")
        app = create_app(
            project_root=api_root,
            auth_secret=TEST_AUTH_SECRET,
        )
        client = authenticated_client(app)
        up = client.post(
            "/projects/upload",
            files={"file": ("mini.zip", zip_buf.getvalue(), "application/zip")},
        )
        assert up.status_code == 200, up.text
        up_pid = up.json()["project_id"]

        an_sample = client.post("/analyze", json={"project_id": "sample_app"})
        assert an_sample.status_code == 200, an_sample.text
        an_up = client.post("/analyze", json={"project_id": up_pid})
        assert an_up.status_code == 200, an_up.text
        flags_up = client.get("/flags", params={"project_id": up_pid}).json()["flags"]
        assert flags_up == ["FLAG_ISOLATION_X", "FLAG_ISOLATION_Y"], flags_up
        blocked_exec = client.post("/run-tests", params={"project_id": up_pid})
        assert blocked_exec.status_code in {400, 403}, blocked_exec.text

    print("single-parse AST & discovery reuse (manager, standalone, CI, isolation): PASSED.")
    return True


def main():
    if (
        check_pipeline_modules()
        and check_fastapi_endpoints()
        and check_single_parse_ast_and_discovery_reuse()
    ):
        return 0
    return 1


if __name__ == "__main__":
    sys.exit(main())
