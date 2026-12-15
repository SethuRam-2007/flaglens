"""Verify Module 5 (Verification Engine) on generated_tests.

From the flaglens folder:

    python backend/test_verification.py
"""

import json
import sys
import tempfile
from pathlib import Path

from app.verification.verifier import format_report, run_verification, save_results

PROJECT_ROOT = Path(__file__).resolve().parents[1]
METADATA_JSON = PROJECT_ROOT / "data" / "generated_tests.json"
SAMPLE_APP = PROJECT_ROOT / "sample_app"


def check_verification():
    report = run_verification(
        metadata_path=METADATA_JSON,
        project_root=PROJECT_ROOT,
        source_dir=SAMPLE_APP,
    )
    print(format_report(report))
    print()

    if report.summary["total"] != 5:
        print(f"Expected 5 test results, got {report.summary['total']}")
        return False

    by_pair = {tuple(item.flags): item for item in report.results}

    for single_flag in (
        "NEW_PAYMENT",
        "NEW_ORDER_FLOW",
        "DISCOUNT_ENGINE",
        "INVENTORY_SYNC",
    ):
        res = by_pair.get((single_flag,))
        if res is None or res.status != "PASS" or res.pytest_status != "PASSED":
            print(f"Expected {single_flag} baseline to PASS, got {res}")
            return False

    combo = by_pair.get(("NEW_PAYMENT", "NEW_ORDER_FLOW"))
    if combo is None or combo.status != "FAIL":
        print(f"Expected NEW_PAYMENT + NEW_ORDER_FLOW to FAIL, got {combo}")
        return False
    if combo.exception_type != "RuntimeError" or combo.exception_message != "Payment token missing":
        print(f"Unexpected exception details: {combo}")
        return False
    if not combo.traceback or "RuntimeError: Payment token missing" not in combo.traceback:
        print("Missing traceback for NEW_PAYMENT + NEW_ORDER_FLOW.")
        return False

    with tempfile.TemporaryDirectory() as folder:
        out_path = Path(folder) / "test_results.json"
        save_results(report, out_path)
        saved = json.loads(out_path.read_text(encoding="utf-8"))
        if saved["summary"]["failed"] != 1 or saved["summary"]["passed"] != 4:
            print("Saved test_results.json summary mismatch.")
            return False

    print("verification: 4 baselines PASS; NEW_PAYMENT + NEW_ORDER_FLOW FAIL with RuntimeError.")
    return True


def main():
    if check_verification():
        return 0
    return 1


if __name__ == "__main__":
    sys.exit(main())
