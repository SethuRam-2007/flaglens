"""Compare independently annotated external labels against existing FlagLens predictions.

Reads a completed blind reviewer CSV (default: benchmark/external_review_blind.csv)
and joins rows by pair_id to pre-existing FlagLens static predictions
(default: benchmark/external_existing_predictions.json).

If reviewer labels are missing/incomplete, refuses to compute accuracy and
prints:
    Independent external evaluation pending: human ground-truth labels required.
"""

from __future__ import annotations

import argparse
import csv
import json
from pathlib import Path
import sys
from typing import Any

PROJECT_ROOT = Path(__file__).resolve().parents[1]
DEFAULT_LABELS_CSV = PROJECT_ROOT / "benchmark" / "external_review_blind.csv"
DEFAULT_PREDICTIONS_JSON = PROJECT_ROOT / "benchmark" / "external_existing_predictions.json"

ALLOWED_LABELS = frozenset({"POSITIVE", "NEGATIVE", "AMBIGUOUS", "UNSUPPORTED"})
PENDING_MESSAGE = "Independent external evaluation pending: human ground-truth labels required."


class ExternalEvaluationError(ValueError):
    """Raised when external review CSV or prediction data fails integrity validation."""


def _safe_div(num: int, den: int) -> float | None:
    if den <= 0:
        return None
    return round(num / den, 4)


def _format_metric(value: float | None) -> str:
    return "N/A" if value is None else f"{value:.4f}"


def load_predictions(predictions_json: Path) -> dict[str, dict[str, Any]]:
    """Load pre-existing predictions keyed by stable pair_id."""
    if not predictions_json.is_file():
        raise ExternalEvaluationError(f"Predictions file not found: {predictions_json}")
    try:
        raw = json.loads(predictions_json.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise ExternalEvaluationError(f"Failed to read predictions JSON: {exc}") from exc

    preds = raw.get("predictions")
    if not isinstance(preds, dict) or not preds:
        raise ExternalEvaluationError("Predictions JSON must contain a non-empty 'predictions' mapping.")

    normalized: dict[str, dict[str, Any]] = {}
    for pair_id, entry in preds.items():
        pid = str(pair_id).strip()
        if not pid or not isinstance(entry, dict) or "risk_score" not in entry:
            raise ExternalEvaluationError(f"Invalid prediction record for pair_id={pair_id!r}.")
        normalized[pid] = entry
    return normalized


def evaluate_external_labels(
    labels_csv: Path | str = DEFAULT_LABELS_CSV,
    predictions_json: Path | str = DEFAULT_PREDICTIONS_JSON,
    *,
    threshold: int = 35,
) -> dict[str, Any]:
    """Validate completed human labels and join against existing FlagLens predictions."""
    labels_path = Path(labels_csv)
    preds_path = Path(predictions_json)
    if not labels_path.is_file():
        raise ExternalEvaluationError(f"Labels CSV file not found: {labels_path}")

    predictions = load_predictions(preds_path)

    with labels_path.open("r", encoding="utf-8", newline="") as handle:
        reader = csv.DictReader(handle)
        if not reader.fieldnames:
            raise ExternalEvaluationError("Labels CSV has no header row.")
        required_cols = {"pair_id", "reviewer_label"}
        missing_cols = required_cols - set(reader.fieldnames)
        if missing_cols:
            raise ExternalEvaluationError(
                f"Labels CSV is missing required column(s): {', '.join(sorted(missing_cols))}"
            )
        rows = list(reader)

    seen_ids: set[str] = set()
    parsed_rows: list[tuple[str, str]] = []
    blank_label_count = 0

    for row_idx, row in enumerate(rows, start=2):
        pair_id = (row.get("pair_id") or "").strip()
        if not pair_id:
            raise ExternalEvaluationError(f"Row {row_idx}: missing candidate pair_id.")
        if pair_id in seen_ids:
            raise ExternalEvaluationError(f"Row {row_idx}: duplicate pair_id '{pair_id}'.")
        seen_ids.add(pair_id)

        if pair_id not in predictions:
            raise ExternalEvaluationError(
                f"Row {row_idx}: unknown candidate pair_id '{pair_id}' not found in predictions."
            )

        raw_label = (row.get("reviewer_label") or "").strip()
        if not raw_label:
            blank_label_count += 1
            parsed_rows.append((pair_id, ""))
            continue

        label = raw_label.upper()
        if label not in ALLOWED_LABELS:
            raise ExternalEvaluationError(
                f"Row {row_idx} ({pair_id}): invalid reviewer_label '{raw_label}'. "
                f"Allowed values: {', '.join(sorted(ALLOWED_LABELS))}."
            )
        parsed_rows.append((pair_id, label))

    total_rows = len(parsed_rows)
    if total_rows == 0 or blank_label_count > 0:
        completed_count = total_rows - blank_label_count
        return {
            "status": "PENDING",
            "message": PENDING_MESSAGE,
            "threshold": int(threshold),
            "total_rows": total_rows,
            "completed_reviews": completed_count,
            "pending_reviews": blank_label_count,
            "eligible_binary_pairs": 0,
            "ambiguous_count": 0,
            "unsupported_count": 0,
            "tp": None,
            "fp": None,
            "tn": None,
            "fn": None,
            "precision": None,
            "recall": None,
            "f1_score": None,
            "false_positive_rate": None,
        }

    tp = fp = tn = fn = 0
    ambiguous_count = 0
    unsupported_count = 0
    positive_gt = 0
    negative_gt = 0

    for pair_id, label in parsed_rows:
        if label == "AMBIGUOUS":
            ambiguous_count += 1
            continue
        if label == "UNSUPPORTED":
            unsupported_count += 1
            continue

        score = float(predictions[pair_id]["risk_score"])
        pred_pos = score >= float(threshold)
        if label == "POSITIVE":
            positive_gt += 1
            if pred_pos:
                tp += 1
            else:
                fn += 1
        elif label == "NEGATIVE":
            negative_gt += 1
            if pred_pos:
                fp += 1
            else:
                tn += 1

    eligible_binary = positive_gt + negative_gt
    precision = _safe_div(tp, tp + fp)
    recall = _safe_div(tp, tp + fn)
    if precision is None or recall is None:
        f1_score: float | None = None
    elif (precision + recall) == 0.0:
        f1_score = 0.0
    else:
        f1_score = round((2.0 * precision * recall) / (precision + recall), 4)
    fpr = _safe_div(fp, tn + fp)

    return {
        "status": "COMPLETED",
        "message": "External ground-truth comparison completed.",
        "threshold": int(threshold),
        "total_rows": total_rows,
        "completed_reviews": total_rows,
        "pending_reviews": 0,
        "eligible_binary_pairs": eligible_binary,
        "positive_ground_truth": positive_gt,
        "negative_ground_truth": negative_gt,
        "ambiguous_count": ambiguous_count,
        "unsupported_count": unsupported_count,
        "tp": tp,
        "fp": fp,
        "tn": tn,
        "fn": fn,
        "precision": precision,
        "recall": recall,
        "f1_score": f1_score,
        "false_positive_rate": fpr,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Evaluate FlagLens pre-existing external predictions against completed human labels."
    )
    parser.add_argument("--labels-csv", type=Path, default=DEFAULT_LABELS_CSV)
    parser.add_argument("--predictions-json", type=Path, default=DEFAULT_PREDICTIONS_JSON)
    parser.add_argument("--threshold", type=int, default=35)
    parser.add_argument("--json-out", type=Path, default=None)
    args = parser.parse_args(argv)

    try:
        summary = evaluate_external_labels(
            args.labels_csv,
            args.predictions_json,
            threshold=args.threshold,
        )
    except ExternalEvaluationError as exc:
        print(f"External evaluation error: {exc}", file=sys.stderr)
        return 1

    if summary["status"] == "PENDING":
        print(PENDING_MESSAGE)
        print(
            f"Candidate rows={summary['total_rows']} "
            f"(completed={summary['completed_reviews']}, pending={summary['pending_reviews']})"
        )
    else:
        print(
            f"External evaluation (threshold>={summary['threshold']}): "
            f"total={summary['total_rows']}, eligible={summary['eligible_binary_pairs']}, "
            f"AMBIGUOUS={summary['ambiguous_count']}, UNSUPPORTED={summary['unsupported_count']}"
        )
        print(
            f"TP={summary['tp']} FP={summary['fp']} TN={summary['tn']} FN={summary['fn']} | "
            f"Precision={_format_metric(summary['precision'])} "
            f"Recall={_format_metric(summary['recall'])} "
            f"F1={_format_metric(summary['f1_score'])} "
            f"FPR={_format_metric(summary['false_positive_rate'])}"
        )

    if args.json_out is not None:
        args.json_out.parent.mkdir(parents=True, exist_ok=True)
        args.json_out.write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")

    return 0


if __name__ == "__main__":
    sys.exit(main())
