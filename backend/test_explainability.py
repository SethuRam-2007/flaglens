"""Verify Module 6 (Explainability Engine).

From the flaglens folder:

    python backend/test_explainability.py
"""

import json
import sys
import tempfile
from pathlib import Path

from app.explainability.explainer import (
    format_report,
    generate_explanations,
    save_explanations,
)

PROJECT_ROOT = Path(__file__).resolve().parents[1]
RISKS_JSON = PROJECT_ROOT / "data" / "risks.json"
RESULTS_JSON = PROJECT_ROOT / "data" / "test_results.json"


def check_explanations():
    report = generate_explanations(
        risks_path=RISKS_JSON,
        results_path=RESULTS_JSON,
        project_root=PROJECT_ROOT,
    )
    print(format_report(report))
    print()

    if report.total_explanations != 6:
        print(f"Expected 6 explanations, got {report.total_explanations}")
        return False

    by_pair = {item.pair_id: item for item in report.explanations}
    high = by_pair.get("NEW_ORDER_FLOW+NEW_PAYMENT")
    if high is None or high.risk_level != "HIGH":
        print(f"Missing HIGH explanation for NEW_PAYMENT + NEW_ORDER_FLOW: {high}")
        return False
    if "payment_token" not in high.explanation or "RuntimeError: Payment token missing" not in high.explanation:
        print(f"Explanation missing expected details:\n{high.explanation}")
        return False
    if high.verification_status != "CONFIRMED_FAILURE" or high.test_status != "FAIL":
        print(f"Unexpected verification status on high risk explanation: {high}")
        return False

    low = by_pair.get("DISCOUNT_ENGINE+INVENTORY_SYNC")
    if low is None or low.risk_level != "LOW":
        print(f"Missing LOW explanation for DISCOUNT_ENGINE + INVENTORY_SYNC: {low}")
        return False

    with tempfile.TemporaryDirectory() as folder:
        out_path = Path(folder) / "explanations.json"
        save_explanations(report, out_path)
        saved = json.loads(out_path.read_text(encoding="utf-8"))
        if saved.get("total_explanations") != 6:
            print("Saved explanations.json count mismatch.")
            return False

    print("explainability: verified HIGH and LOW explanations backed by evidence and test results.")
    return True


def main():
    if check_explanations():
        return 0
    return 1


if __name__ == "__main__":
    sys.exit(main())
