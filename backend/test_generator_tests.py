"""Verify Module 4 targeted test generation without executing generated tests.

From the flaglens folder:

    python backend/test_generator_tests.py
"""

import ast
import json
import sys
import tempfile
from pathlib import Path

from app.testgen.generator import format_summary, generate_tests, save_metadata

PROJECT_ROOT = Path(__file__).resolve().parents[1]
RISKS_JSON = PROJECT_ROOT / "data" / "risks.json"
SAMPLE_APP = PROJECT_ROOT / "sample_app"

EXPECTED_BASELINE_FLAGS = [
    "NEW_PAYMENT",
    "NEW_ORDER_FLOW",
    "DISCOUNT_ENGINE",
    "INVENTORY_SYNC",
]


def check_generation_with_temp_output():
    with tempfile.TemporaryDirectory() as folder:
        temp_root = Path(folder)
        out_dir = temp_root / "generated_tests"
        meta_file = temp_root / "generated_tests.json"

        result = generate_tests(
            risks_path=RISKS_JSON,
            source_dir=SAMPLE_APP,
            output_dir=out_dir,
            project_root=PROJECT_ROOT,
        )
        print(format_summary(result))
        print()

        if result.total_tests != 5:
            print(f"Expected 5 generated tests, got {result.total_tests}")
            return False
        if len(result.interaction_tests) != 1 or len(result.baseline_tests) != 4:
            print(
                f"Expected 1 interaction and 4 baseline tests, got "
                f"{len(result.interaction_tests)} and {len(result.baseline_tests)}"
            )
            return False

        pair_test = result.interaction_tests[0]
        if pair_test.pair != ["NEW_PAYMENT", "NEW_ORDER_FLOW"]:
            print(f"Unexpected pair metadata: {pair_test.pair}")
            return False
        expected_file = out_dir / "test_new_payment_new_order_flow.py"
        if not expected_file.is_file():
            print(f"Missing generated pair test file: {expected_file}")
            return False

        pair_source = expected_file.read_text(encoding="utf-8")
        ast.parse(pair_source)
        if 'enable("NEW_PAYMENT")' not in pair_source or 'enable("NEW_ORDER_FLOW")' not in pair_source:
            print("Pair test did not enable both required flags.")
            return False
        if "pytest.raises(RuntimeError" not in pair_source or "Payment token missing" not in pair_source:
            print("Pair test did not assert RuntimeError('Payment token missing').")
            return False

        for flag_name in EXPECTED_BASELINE_FLAGS:
            baseline_file = out_dir / f"test_baseline_{flag_name.lower()}.py"
            if not baseline_file.is_file():
                print(f"Missing baseline file for {flag_name}: {baseline_file}")
                return False
            baseline_source = baseline_file.read_text(encoding="utf-8")
            ast.parse(baseline_source)
            if f'enable("{flag_name}")' not in baseline_source:
                print(f"Baseline file did not enable {flag_name}.")
                return False
            if "pytest.raises" in baseline_source:
                print(f"Baseline file for {flag_name} should expect PASS, not raises.")
                return False

        save_metadata(result, meta_file)
        saved = json.loads(meta_file.read_text(encoding="utf-8"))
        if saved.get("total_tests") != 5 or len(saved.get("interaction_tests", [])) != 1:
            print("Saved metadata JSON did not match expected counts.")
            return False

    print("testgen: generated 1 high-risk interaction test and 4 baseline tests with valid syntax.")
    return True


def main():
    if check_generation_with_temp_output():
        return 0
    return 1


if __name__ == "__main__":
    sys.exit(main())
