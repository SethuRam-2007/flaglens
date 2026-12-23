"""Regression tests for external evaluation labeling validation and metric calculation.

All label sets inside this test file use explicit temporary synthetic fixtures
to verify script correctness; they do not represent real external human annotations.
"""

from __future__ import annotations

import csv
import json
from pathlib import Path
import subprocess
import sys
import tempfile

BACKEND_DIR = Path(__file__).resolve().parent
PROJECT_ROOT = BACKEND_DIR.parent
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from evaluate_external import (  # noqa: E402
    DEFAULT_LABELS_CSV,
    DEFAULT_PREDICTIONS_JSON,
    ExternalEvaluationError,
    PENDING_MESSAGE,
    evaluate_external_labels,
)


def _write_preds(path: Path, scores: dict[str, int]) -> None:
    payload = {
        "schema_version": "1.0",
        "predictions": {
            pid: {
                "pair_id": pid,
                "repository": "synthetic/repo",
                "commit_sha": "0" * 40,
                "flag_pair": f"A_{pid}+B_{pid}",
                "risk_score": score,
                "risk_level": "HIGH" if score >= 70 else ("MEDIUM" if score >= 35 else "LOW"),
            }
            for pid, score in scores.items()
        },
    }
    path.write_text(json.dumps(payload, indent=2), encoding="utf-8")


def _write_csv(path: Path, rows: list[dict[str, str]], *, fieldnames: list[str] | None = None) -> None:
    cols = fieldnames or [
        "pair_id",
        "repository",
        "commit_sha",
        "flag_a",
        "flag_b",
        "relevant_source_locations",
        "source_code_context_reference",
        "reviewer_label",
        "reviewer_explanation",
        "reviewer_confidence",
        "reviewer_identity",
        "review_date",
    ]
    with path.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=cols)
        writer.writeheader()
        for row in rows:
            writer.writerow(row)


def _base_row(pair_id: str, label: str) -> dict[str, str]:
    return {
        "pair_id": pair_id,
        "repository": "synthetic/repo",
        "commit_sha": "0" * 40,
        "flag_a": f"FLAG_A_{pair_id}",
        "flag_b": f"FLAG_B_{pair_id}",
        "relevant_source_locations": "mod.py:10",
        "source_code_context_reference": "Synthetic fixture row",
        "reviewer_label": label,
        "reviewer_explanation": "Synthetic test reasoning" if label else "",
        "reviewer_confidence": "HIGH" if label else "",
        "reviewer_identity": "synthetic_test" if label else "",
        "review_date": "2026-12-23" if label else "",
    }


def check_repo_blind_csv_is_pending_and_clean() -> None:
    # Verify actual repository blind CSV stays unannotated and omits predictions.
    blind_text = DEFAULT_LABELS_CSV.read_text(encoding="utf-8")
    assert "risk_score" not in blind_text and "risk_level" not in blind_text
    res = evaluate_external_labels(DEFAULT_LABELS_CSV, DEFAULT_PREDICTIONS_JSON)
    assert res["status"] == "PENDING", res
    assert res["message"] == PENDING_MESSAGE
    assert res["total_rows"] == 11
    assert res["completed_reviews"] == 0
    assert res["pending_reviews"] == 11
    assert res["precision"] is None and res["recall"] is None and res["f1_score"] is None

    proc = subprocess.run(
        [sys.executable, str(BACKEND_DIR / "evaluate_external.py")],
        cwd=PROJECT_ROOT,
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr
    assert PENDING_MESSAGE in proc.stdout


def check_empty_and_partial_reviewer_labels() -> None:
    with tempfile.TemporaryDirectory() as tmpdir:
        base = Path(tmpdir)
        preds = base / "preds.json"
        _write_preds(preds, {"p1": 80, "p2": 10})

        # All blank labels -> PENDING
        csv_empty = base / "empty.csv"
        _write_csv(csv_empty, [_base_row("p1", ""), _base_row("p2", "")])
        res_e = evaluate_external_labels(csv_empty, preds)
        assert res_e["status"] == "PENDING"
        assert res_e["message"] == PENDING_MESSAGE
        assert res_e["completed_reviews"] == 0

        # Zero rows -> PENDING
        csv_zero = base / "zero.csv"
        _write_csv(csv_zero, [])
        assert evaluate_external_labels(csv_zero, preds)["status"] == "PENDING"

        # Partially blank -> PENDING (no premature accuracy)
        csv_part = base / "partial.csv"
        _write_csv(csv_part, [_base_row("p1", "POSITIVE"), _base_row("p2", "")])
        res_p = evaluate_external_labels(csv_part, preds)
        assert res_p["status"] == "PENDING"
        assert res_p["completed_reviews"] == 1
        assert res_p["pending_reviews"] == 1
        assert res_p["precision"] is None


def check_missing_duplicate_and_invalid_inputs() -> None:
    with tempfile.TemporaryDirectory() as tmpdir:
        base = Path(tmpdir)
        preds = base / "preds.json"
        _write_preds(preds, {"p1": 80, "p2": 20})

        # Missing pair_id value
        csv_blank_id = base / "blank_id.csv"
        _write_csv(csv_blank_id, [_base_row("", "POSITIVE")])
        try:
            evaluate_external_labels(csv_blank_id, preds)
            raise AssertionError("Expected error for blank pair_id")
        except ExternalEvaluationError:
            pass

        # Unknown pair_id missing from predictions
        csv_unknown = base / "unknown_id.csv"
        _write_csv(csv_unknown, [_base_row("p_missing", "POSITIVE")])
        try:
            evaluate_external_labels(csv_unknown, preds)
            raise AssertionError("Expected error for unknown candidate pair_id")
        except ExternalEvaluationError:
            pass

        # Duplicate pair_id
        csv_dup = base / "dup.csv"
        _write_csv(csv_dup, [_base_row("p1", "POSITIVE"), _base_row("p1", "NEGATIVE")])
        try:
            evaluate_external_labels(csv_dup, preds)
            raise AssertionError("Expected error for duplicate pair_id")
        except ExternalEvaluationError:
            pass

        # Invalid label token
        csv_bad_lbl = base / "bad_lbl.csv"
        _write_csv(csv_bad_lbl, [_base_row("p1", "RISKY")])
        try:
            evaluate_external_labels(csv_bad_lbl, preds)
            raise AssertionError("Expected error for invalid reviewer_label")
        except ExternalEvaluationError:
            pass


def check_ambiguous_unsupported_and_zero_denominators() -> None:
    with tempfile.TemporaryDirectory() as tmpdir:
        base = Path(tmpdir)
        preds = base / "preds.json"
        _write_preds(preds, {"p1": 75, "p2": 25, "p3": 85, "p4": 15})

        # Ambiguous & Unsupported excluded from binary confusion matrix
        csv_mixed = base / "mixed.csv"
        _write_csv(
            csv_mixed,
            [
                _base_row("p1", "AMBIGUOUS"),
                _base_row("p2", "UNSUPPORTED"),
                _base_row("p3", "POSITIVE"),
                _base_row("p4", "NEGATIVE"),
            ],
        )
        res_m = evaluate_external_labels(csv_mixed, preds, threshold=35)
        assert res_m["status"] == "COMPLETED"
        assert res_m["total_rows"] == 4
        assert res_m["ambiguous_count"] == 1
        assert res_m["unsupported_count"] == 1
        assert res_m["eligible_binary_pairs"] == 2
        assert res_m["tp"] == 1 and res_m["fp"] == 0 and res_m["tn"] == 1 and res_m["fn"] == 0
        assert res_m["precision"] == 1.0 and res_m["recall"] == 1.0 and res_m["f1_score"] == 1.0

        # Zero positive cases (all NEGATIVE -> recall/f1 None safely; no ZeroDivisionError)
        csv_zero_pos = base / "zero_pos.csv"
        _write_csv(
            csv_zero_pos,
            [
                _base_row("p1", "NEGATIVE"),  # score 75 -> FP
                _base_row("p2", "NEGATIVE"),  # score 25 -> TN
                _base_row("p3", "AMBIGUOUS"),
            ],
        )
        res_zp = evaluate_external_labels(csv_zero_pos, preds, threshold=35)
        assert res_zp["eligible_binary_pairs"] == 2
        assert res_zp["positive_ground_truth"] == 0
        assert res_zp["fp"] == 1 and res_zp["tn"] == 1 and res_zp["tp"] == 0 and res_zp["fn"] == 0
        assert res_zp["precision"] == 0.0
        assert res_zp["recall"] is None
        assert res_zp["f1_score"] is None
        assert res_zp["false_positive_rate"] == 0.5

        # Zero negative cases (all POSITIVE -> fpr None safely; no ZeroDivisionError)
        csv_zero_neg = base / "zero_neg.csv"
        _write_csv(
            csv_zero_neg,
            [
                _base_row("p1", "POSITIVE"),  # score 75 -> TP
                _base_row("p2", "POSITIVE"),  # score 25 -> FN
                _base_row("p4", "UNSUPPORTED"),
            ],
        )
        res_zn = evaluate_external_labels(csv_zero_neg, preds, threshold=35)
        assert res_zn["eligible_binary_pairs"] == 2
        assert res_zn["negative_ground_truth"] == 0
        assert res_zn["tp"] == 1 and res_zn["fn"] == 1 and res_zn["fp"] == 0 and res_zn["tn"] == 0
        assert res_zn["precision"] == 1.0
        assert res_zn["recall"] == 0.5
        assert res_zn["f1_score"] == 0.6667
        assert res_zn["false_positive_rate"] is None


def check_valid_completed_labels_and_thresholds() -> None:
    with tempfile.TemporaryDirectory() as tmpdir:
        base = Path(tmpdir)
        preds = base / "preds.json"
        _write_preds(preds, {"p1": 80, "p2": 50, "p3": 40, "p4": 20, "p5": 10})

        csv_ok = base / "ok.csv"
        _write_csv(
            csv_ok,
            [
                _base_row("p1", "POSITIVE"),
                _base_row("p2", "POSITIVE"),
                _base_row("p3", "NEGATIVE"),
                _base_row("p4", "NEGATIVE"),
                _base_row("p5", "POSITIVE"),
            ],
        )
        res_med = evaluate_external_labels(csv_ok, preds, threshold=35)
        assert res_med["tp"] == 2 and res_med["fp"] == 1 and res_med["tn"] == 1 and res_med["fn"] == 1
        assert res_med["precision"] == 0.6667
        assert res_med["recall"] == 0.6667
        assert res_med["f1_score"] == 0.6667

        res_high = evaluate_external_labels(csv_ok, preds, threshold=70)
        assert res_high["tp"] == 1 and res_high["fp"] == 0 and res_high["tn"] == 2 and res_high["fn"] == 2
        assert res_high["precision"] == 1.0
        assert res_high["recall"] == 0.3333
        assert res_high["f1_score"] == 0.5


def main() -> int:
    check_repo_blind_csv_is_pending_and_clean()
    check_empty_and_partial_reviewer_labels()
    check_missing_duplicate_and_invalid_inputs()
    check_ambiguous_unsupported_and_zero_denominators()
    check_valid_completed_labels_and_thresholds()
    print("External evaluation protocol, validation, and zero-denominator tests: PASSED.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
