"""Regression and integrity tests for the FlagLens v5 benchmark framework.

From the flaglens folder:

    python backend/test_v5_benchmark.py
"""

import csv
import json
from pathlib import Path
import sys
import tempfile

BACKEND_DIR = Path(__file__).resolve().parent
PROJECT_ROOT = BACKEND_DIR.parent
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from evaluate_benchmark import RESULTS_DIR, evaluate_all  # noqa: E402


def check_dataset_separation_and_structure() -> None:
    gt = json.loads((PROJECT_ROOT / "benchmark" / "ground_truth.json").read_text(encoding="utf-8"))
    projects = gt["projects"]
    dev_projects = [p for p in projects if p["split"] == "dev"]
    held_out_projects = [p for p in projects if p["split"] == "held_out"]

    assert len(dev_projects) == 4
    assert len(held_out_projects) == 4

    dev_paths = {p["path"] for p in dev_projects}
    held_out_paths = {p["path"] for p in held_out_projects}
    assert not (dev_paths & held_out_paths), "Dev and held-out sets must be strictly disjoint"
    for p in held_out_projects:
        assert p["path"].startswith("benchmark/held_out/")
        assert (PROJECT_ROOT / p["path"]).is_dir()


def check_benchmark_evaluation_and_artifacts() -> None:
    with tempfile.TemporaryDirectory() as tmpdir:
        out_dir = Path(tmpdir)
        results = evaluate_all(write_outputs=True, results_dir=out_dir)

        assert results["methodology"]["scoring_rules_modified"] is False
        assert results["splits"]["dev"]["flaglens_medium_plus"]["total_pairs"] == 28
        assert results["splits"]["held_out"]["flaglens_medium_plus"]["total_pairs"] == 58
        assert results["splits"]["combined"]["flaglens_medium_plus"]["total_pairs"] == 86

        held_fl = results["splits"]["held_out"]["flaglens_medium_plus"]
        held_base = results["splits"]["held_out"]["function_overlap_baseline"]
        assert held_fl["f1_score"] > held_base["f1_score"], (held_fl, held_base)
        assert held_fl["false_positive_rate"] < held_base["false_positive_rate"]

        # Unsupported cases must never be credited as true-positive risk detections
        assert len(results["unsupported_cases"]) == 5
        assert all(case["detected_as_risk"] is False for case in results["unsupported_cases"])

        # Three-flag cases must be reported explicitly
        assert len(results["three_flag_cases"]) == 2
        assert any(c["ground_truth"] == "POSITIVE" for c in results["three_flag_cases"])

        # Verify exported JSON and CSV artifacts in both temp export & committed historical dir
        for check_dir in (out_dir, RESULTS_DIR):
            for fname in (
                "benchmark_results.json",
                "confusion_matrix.json",
                "pair_predictions.csv",
                "summary_metrics.csv",
            ):
                assert (check_dir / fname).is_file(), f"Missing artifact: {check_dir / fname}"

        with (out_dir / "pair_predictions.csv").open(encoding="utf-8") as fh:
            rows = list(csv.DictReader(fh))
        assert len(rows) == 86

        with (out_dir / "summary_metrics.csv").open(encoding="utf-8") as fh:
            summary_rows = list(csv.DictReader(fh))
        assert len(summary_rows) == 9  # 3 splits x 3 models


def main() -> int:
    check_dataset_separation_and_structure()
    check_benchmark_evaluation_and_artifacts()
    print("v5 benchmark integrity and evaluation tests: PASSED.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
