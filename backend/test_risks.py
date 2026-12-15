"""Verify Module 3 risk detection on sample_app and synthetic edge cases.

From the flaglens folder:

    python backend/test_risks.py
"""

import json
import sys
import tempfile
from pathlib import Path

from app.risk.detector import detect_risks, format_report, save_risks

PROJECT_ROOT = Path(__file__).resolve().parents[1]
SAMPLE_APP = PROJECT_ROOT / "sample_app"
GRAPH_JSON = PROJECT_ROOT / "data" / "graph.json"


def _find_pair(report, flag_a, flag_b):
    pair_id = "+".join(sorted([flag_a, flag_b]))
    for item in report.risks:
        if item.pair_id == pair_id:
            return item
    return None


def check_sample_app():
    report = detect_risks(SAMPLE_APP, graph_path=GRAPH_JSON)
    print(format_report(report))
    print()

    if report.total_flags != 4 or report.total_pairs_analyzed != 6:
        print(
            f"Expected 4 flags and 6 pairs, got {report.total_flags} flags "
            f"and {report.total_pairs_analyzed} pairs."
        )
        return False

    high_pair = _find_pair(report, "NEW_PAYMENT", "NEW_ORDER_FLOW")
    if high_pair is None or high_pair.risk_level != "HIGH":
        print(f"Expected NEW_PAYMENT + NEW_ORDER_FLOW to be HIGH, got {high_pair}")
        return False
    if not high_pair.should_generate_tests or high_pair.risk_score < 70:
        print(f"Unexpected score/test flag for high pair: {high_pair}")
        return False
    if "payment_token" not in high_pair.shared_symbols:
        print(f"Expected payment_token in shared_symbols, got {high_pair.shared_symbols}")
        return False
    if "RuntimeError: Payment token missing" not in high_pair.reachable_exceptions:
        print(
            "Expected RuntimeError: Payment token missing in reachable_exceptions, "
            f"got {high_pair.reachable_exceptions}"
        )
        return False

    low_pair = _find_pair(report, "DISCOUNT_ENGINE", "INVENTORY_SYNC")
    if low_pair is None or low_pair.risk_level != "LOW":
        print(f"Expected DISCOUNT_ENGINE + INVENTORY_SYNC to be LOW, got {low_pair}")
        return False
    if low_pair.should_generate_tests:
        print("Expected DISCOUNT_ENGINE + INVENTORY_SYNC not to generate tests.")
        return False

    for item in report.risks:
        if item.pair_id != high_pair.pair_id and item.risk_level != "LOW":
            print(f"Expected non-conflicting pair {item.pair_id} to be LOW, got {item.risk_level}")
            return False

    with tempfile.TemporaryDirectory() as folder:
        out_file = Path(folder) / "risks.json"
        save_risks(report, out_file)
        saved = json.loads(out_file.read_text(encoding="utf-8"))

    if saved.get("schema_version") != "1.0" or len(saved.get("risks", [])) != 6:
        print("Saved risks.json did not match expected schema.")
        return False

    print("sample_app: NEW_PAYMENT + NEW_ORDER_FLOW -> HIGH; DISCOUNT_ENGINE + INVENTORY_SYNC -> LOW.")
    return True


def check_synthetic_write_write_conflict():
    source = '''
FLAG_A = "FLAG_A"
FLAG_B = "FLAG_B"

def is_enabled(flag):
    return False

def run_flow(ctx):
    if is_enabled(FLAG_A):
        ctx["mode"] = None
    if is_enabled(FLAG_B):
        if not ctx.get("mode"):
            raise ValueError("Mode missing")
'''
    with tempfile.TemporaryDirectory() as folder:
        app_dir = Path(folder)
        (app_dir / "flow.py").write_text(source, encoding="utf-8")
        report = detect_risks(app_dir)

    pair = _find_pair(report, "FLAG_A", "FLAG_B")
    if pair is None or pair.risk_level not in {"MEDIUM", "HIGH"}:
        print(f"Expected synthetic FLAG_A + FLAG_B to be MEDIUM/HIGH, got {pair}")
        return False
    if "ValueError: Mode missing" not in pair.reachable_exceptions:
        print(f"Expected ValueError: Mode missing, got {pair.reachable_exceptions}")
        return False

    print("synthetic: shared-function state + exception conflict detected.")
    return True


def main():
    sample_ok = check_sample_app()
    synthetic_ok = check_synthetic_write_write_conflict()
    if sample_ok and synthetic_ok:
        return 0
    return 1


if __name__ == "__main__":
    sys.exit(main())
