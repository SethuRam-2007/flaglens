"""Reproducible benchmark & baseline evaluation runner for FlagLens v5.

From the flaglens folder:

    python backend/evaluate_benchmark.py
"""

from __future__ import annotations

import csv
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from itertools import combinations
import json
from pathlib import Path
import sys
import time
from typing import Any

BACKEND_DIR = Path(__file__).resolve().parent
PROJECT_ROOT = BACKEND_DIR.parent
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from app.dependencies.analyzer import build_graph, collect_unsupported_constructs  # noqa: E402
from app.discovery.scanner import discover_flags_with_diagnostics  # noqa: E402
from app.risk.detector import (  # noqa: E402
    MEDIUM_RISK_THRESHOLD,
    _analyze_functions,
    _collect_flag_aliases,
    _compute_flag_reachability,
    _extract_flags,
    _find_common_orchestrators,
    _parse_python_files,
    detect_risks,
)

BENCHMARK_DIR = PROJECT_ROOT / "benchmark"
GROUND_TRUTH_PATH = BENCHMARK_DIR / "ground_truth.json"
RESULTS_DIR = BENCHMARK_DIR / "results"


@dataclass
class PairRecord:
    split: str
    project_id: str
    pair_id: str
    ground_truth: int
    flaglens_score: int
    flaglens_level: str
    flaglens_pred: int
    flaglens_high_pred: int
    baseline_pred: int
    shared_symbols: str
    affected_functions: str
    flaglens_outcome: str
    baseline_outcome: str
    rationale: str


def _outcome_label(truth: int, pred: int) -> str:
    if truth == 1 and pred == 1:
        return "TP"
    if truth == 0 and pred == 1:
        return "FP"
    if truth == 0 and pred == 0:
        return "TN"
    return "FN"


def _compute_metrics(pairs: list[PairRecord], pred_attr: str) -> dict[str, Any]:
    tp = sum(1 for p in pairs if p.ground_truth == 1 and getattr(p, pred_attr) == 1)
    fp = sum(1 for p in pairs if p.ground_truth == 0 and getattr(p, pred_attr) == 1)
    tn = sum(1 for p in pairs if p.ground_truth == 0 and getattr(p, pred_attr) == 0)
    fn = sum(1 for p in pairs if p.ground_truth == 1 and getattr(p, pred_attr) == 0)

    precision = tp / (tp + fp) if (tp + fp) else 0.0
    recall = tp / (tp + fn) if (tp + fn) else 0.0
    f1 = (
        2 * precision * recall / (precision + recall)
        if (precision + recall)
        else 0.0
    )
    fpr = fp / (fp + tn) if (fp + tn) else 0.0
    accuracy = (tp + tn) / len(pairs) if pairs else 0.0

    return {
        "total_pairs": len(pairs),
        "positives": tp + fn,
        "negatives": tn + fp,
        "tp": tp,
        "fp": fp,
        "tn": tn,
        "fn": fn,
        "precision": round(precision, 4),
        "recall": round(recall, 4),
        "f1_score": round(f1, 4),
        "false_positive_rate": round(fpr, 4),
        "accuracy": round(accuracy, 4),
        "confusion_matrix": {
            "actual_positive": {"predicted_positive": tp, "predicted_negative": fn},
            "actual_negative": {"predicted_positive": fp, "predicted_negative": tn},
        },
    }


def _compute_baseline_overlap(project_dir: Path, expected_flags: list[str]) -> dict[str, dict[str, Any]]:
    """Compute naive function/pipeline-overlap predictions for each pair.

    Baseline rule: two flags are predicted risky (1) if they reach a shared function
    OR co-execute under at least one common caller/orchestrator pipeline, without
    any branch-sensitivity or shared-state conflict verification.
    """
    graph = build_graph(project_dir)
    parsed_files = _parse_python_files(project_dir)
    known_flags, _flag_order = _extract_flags(project_dir, graph)
    aliases = _collect_flag_aliases(parsed_files, known_flags)
    function_facts = _analyze_functions(parsed_files, graph, known_flags, aliases)
    _direct, reachable = _compute_flag_reachability(graph, expected_flags, function_facts)

    preds: dict[str, dict[str, Any]] = {}
    for flag_a, flag_b in combinations(sorted(expected_flags), 2):
        pair_id = "+".join(sorted([flag_a, flag_b]))
        reach_a = reachable.get(flag_a, set())
        reach_b = reachable.get(flag_b, set())
        direct_overlap = sorted(reach_a & reach_b)
        common_callers = _find_common_orchestrators(
            graph, flag_a, flag_b, reach_a, reach_b, function_facts
        )
        is_overlap = bool(direct_overlap or common_callers)
        preds[pair_id] = {
            "pred": 1 if is_overlap else 0,
            "shared_functions": len(direct_overlap),
            "common_callers": len(common_callers),
        }
    return preds


def evaluate_all(
    write_outputs: bool = True,
    results_dir: Path | None = None,
) -> dict[str, Any]:
    target_results_dir = results_dir or RESULTS_DIR
    gt_payload = json.loads(GROUND_TRUTH_PATH.read_text(encoding="utf-8"))
    projects = gt_payload["projects"]

    all_pairs: list[PairRecord] = []
    project_summaries: list[dict[str, Any]] = []
    unsupported_findings: list[dict[str, Any]] = []
    three_flag_findings: list[dict[str, Any]] = []

    for proj in projects:
        project_id = proj["project_id"]
        split = proj["split"]
        project_dir = PROJECT_ROOT / proj["path"]
        expected_flags = sorted(proj["flags"])
        positives_map: dict[str, str] = proj.get("positives", {})

        # Measure full static analysis wall-clock latency
        t0 = time.perf_counter()
        usages, disc_diag = discover_flags_with_diagnostics(project_dir)
        graph = build_graph(project_dir)
        risk_report = detect_risks(project_dir)
        unsupported_constructs = collect_unsupported_constructs(project_dir)
        elapsed_ms = round((time.perf_counter() - t0) * 1000, 2)

        discovered_flag_names = sorted({u.flag_name for u in usages})
        risk_by_pair = {item.pair_id: item for item in risk_report.risks}

        t_base0 = time.perf_counter()
        baseline_by_pair = _compute_baseline_overlap(project_dir, expected_flags)
        baseline_ms = round((time.perf_counter() - t_base0) * 1000, 2)

        proj_pairs: list[PairRecord] = []
        for flag_a, flag_b in combinations(expected_flags, 2):
            pair_id = "+".join(sorted([flag_a, flag_b]))
            truth = 1 if pair_id in positives_map else 0
            rationale = positives_map.get(
                pair_id, "Independent behavior at runtime (no conflict expected)."
            )

            item = risk_by_pair.get(pair_id)
            score = item.risk_score if item else 0
            level = item.risk_level if item else "LOW"
            fl_pred = 1 if score >= MEDIUM_RISK_THRESHOLD else 0
            fl_high = 1 if level == "HIGH" else 0
            base_pred = baseline_by_pair.get(pair_id, {}).get("pred", 0)

            record = PairRecord(
                split=split,
                project_id=project_id,
                pair_id=pair_id,
                ground_truth=truth,
                flaglens_score=score,
                flaglens_level=level,
                flaglens_pred=fl_pred,
                flaglens_high_pred=fl_high,
                baseline_pred=base_pred,
                shared_symbols=";".join(item.shared_symbols) if item else "",
                affected_functions=";".join(item.affected_functions) if item else "",
                flaglens_outcome=_outcome_label(truth, fl_pred),
                baseline_outcome=_outcome_label(truth, base_pred),
                rationale=rationale,
            )
            proj_pairs.append(record)
            all_pairs.append(record)

        fl_proj_metrics = _compute_metrics(proj_pairs, "flaglens_pred")
        base_proj_metrics = _compute_metrics(proj_pairs, "baseline_pred")

        unsupported_patterns = list(disc_diag.unsupported_patterns)

        for exp_unsup in proj.get("unsupported_patterns_expected", []):
            pat_lower = exp_unsup["pattern"].lower()
            matched_signals = []
            if "getenv" in pat_lower and any("getenv" in p["pattern"].lower() for p in unsupported_patterns):
                matched_signals.append("discovery:getenv_warning")
            if "enabled" in pat_lower and any("enabled" in p["pattern"].lower() for p in unsupported_patterns):
                matched_signals.append("discovery:sdk_enabled_warning")
            if "inheritance" in pat_lower and any("inheritance" in c.lower() for c in unsupported_constructs):
                matched_signals.append("analyzer:inheritance_warning")
            if "super" in pat_lower and any("super()" in c.lower() for c in unsupported_constructs):
                matched_signals.append("analyzer:super_warning")
            if "getattr" in pat_lower and any("getattr" in c.lower() for c in unsupported_constructs):
                matched_signals.append("analyzer:getattr_warning")

            unsupported_findings.append(
                {
                    "split": split,
                    "project_id": project_id,
                    "case_id": exp_unsup["case_id"],
                    "pattern": exp_unsup["pattern"],
                    "file": exp_unsup["file"],
                    "description": exp_unsup["description"],
                    "detected_as_risk": False,
                    "diagnostic_warning_emitted": bool(matched_signals),
                    "matched_signals": matched_signals,
                }
            )

        for triplet in proj.get("three_flag_cases", []):
            flags_sorted = sorted(triplet["flags"])
            sub_pairs = []
            for fa, fb in combinations(flags_sorted, 2):
                pid = "+".join([fa, fb])
                r_item = risk_by_pair.get(pid)
                sub_pairs.append(
                    {
                        "pair_id": pid,
                        "flaglens_score": r_item.risk_score if r_item else 0,
                        "flaglens_level": r_item.risk_level if r_item else "LOW",
                        "pairwise_truth": 1 if pid in positives_map else 0,
                    }
                )
            max_pair = max(sub_pairs, key=lambda x: x["flaglens_score"])
            flagged_sub_pairs = [
                sp["pair_id"]
                for sp in sub_pairs
                if sp["flaglens_score"] >= MEDIUM_RISK_THRESHOLD
            ]
            if triplet["label"] == "POSITIVE":
                obs = (
                    f"Pairwise analyzer flagged {len(flagged_sub_pairs)}/3 sub-pair(s) "
                    f"({', '.join(flagged_sub_pairs) or 'none'}; peak {max_pair['pair_id']}="
                    f"{max_pair['flaglens_score']} {max_pair['flaglens_level']}), without modeling the "
                    f"3-way conjunction required at runtime."
                )
            else:
                obs = (
                    f"Pairwise analyzer flagged {len(flagged_sub_pairs)}/3 sub-pair(s) "
                    f"(peak {max_pair['pair_id']}={max_pair['flaglens_score']} {max_pair['flaglens_level']})."
                )
            three_flag_findings.append(
                {
                    "split": split,
                    "project_id": project_id,
                    "triplet": "+".join(flags_sorted),
                    "ground_truth": triplet["label"],
                    "rationale": triplet["rationale"],
                    "native_three_way_analysis_supported": False,
                    "sub_pair_predictions": sub_pairs,
                    "observation": obs,
                }
            )

        project_summaries.append(
            {
                "project_id": project_id,
                "split": split,
                "domain": proj["domain"],
                "python_files": len([p for p in project_dir.rglob("*.py") if "__pycache__" not in p.parts]),
                "flags_expected": len(expected_flags),
                "flags_discovered": len(discovered_flag_names),
                "discovered_flag_names": discovered_flag_names,
                "graph_nodes": graph.number_of_nodes(),
                "graph_edges": graph.number_of_edges(),
                "latency_ms": elapsed_ms,
                "baseline_latency_ms": baseline_ms,
                "flaglens_metrics": fl_proj_metrics,
                "baseline_metrics": base_proj_metrics,
                "unsupported_patterns": unsupported_patterns,
                "unsupported_constructs": unsupported_constructs,
            }
        )

    dev_pairs = [p for p in all_pairs if p.split == "dev"]
    held_out_pairs = [p for p in all_pairs if p.split == "held_out"]

    splits_summary = {}
    for split_name, subset in (
        ("dev", dev_pairs),
        ("held_out", held_out_pairs),
        ("combined", all_pairs),
    ):
        proj_subset = [
            ps
            for ps in project_summaries
            if split_name == "combined" or ps["split"] == split_name
        ]
        latencies = [ps["latency_ms"] for ps in proj_subset]
        splits_summary[split_name] = {
            "projects": len(proj_subset),
            "avg_latency_ms": round(sum(latencies) / len(latencies), 2) if latencies else 0.0,
            "total_latency_ms": round(sum(latencies), 2),
            "flaglens_medium_plus": _compute_metrics(subset, "flaglens_pred"),
            "flaglens_high_only": _compute_metrics(subset, "flaglens_high_pred"),
            "function_overlap_baseline": _compute_metrics(subset, "baseline_pred"),
        }

    results = {
        "schema_version": "1.0",
        "generated_at": datetime.now(timezone.utc).astimezone().isoformat(timespec="seconds"),
        "methodology": {
            "flaglens_positive_threshold": f"risk_score >= {MEDIUM_RISK_THRESHOLD} (MEDIUM or HIGH)",
            "baseline_definition": "Predicts POSITIVE (1) if two flags share a reachable function OR co-execute in a common caller/orchestrator pipeline.",
            "unsupported_policy": "Unsupported patterns/constructs are tracked and scored separately for diagnostic warning coverage, never credited as risk detections.",
            "scoring_rules_modified": False,
        },
        "splits": splits_summary,
        "projects": project_summaries,
        "unsupported_cases": unsupported_findings,
        "three_flag_cases": three_flag_findings,
        "pair_predictions": [asdict(p) for p in all_pairs],
    }

    if write_outputs:
        target_results_dir.mkdir(parents=True, exist_ok=True)
        (target_results_dir / "benchmark_results.json").write_text(
            json.dumps(results, indent=2), encoding="utf-8"
        )
        confusion_payload = {
            split_name: {
                "flaglens_medium_plus": data["flaglens_medium_plus"]["confusion_matrix"],
                "flaglens_high_only": data["flaglens_high_only"]["confusion_matrix"],
                "function_overlap_baseline": data["function_overlap_baseline"]["confusion_matrix"],
            }
            for split_name, data in splits_summary.items()
        }
        (target_results_dir / "confusion_matrix.json").write_text(
            json.dumps(confusion_payload, indent=2), encoding="utf-8"
        )

        with (target_results_dir / "pair_predictions.csv").open(
            "w", newline="", encoding="utf-8"
        ) as fh:
            fieldnames = list(PairRecord.__dataclass_fields__.keys())
            writer = csv.DictWriter(fh, fieldnames=fieldnames)
            writer.writeheader()
            for row in all_pairs:
                writer.writerow(asdict(row))

        with (target_results_dir / "summary_metrics.csv").open(
            "w", newline="", encoding="utf-8"
        ) as fh:
            summary_fields = [
                "split",
                "model",
                "total_pairs",
                "tp",
                "fp",
                "tn",
                "fn",
                "precision",
                "recall",
                "f1_score",
                "false_positive_rate",
                "accuracy",
                "avg_latency_ms",
            ]
            writer = csv.DictWriter(fh, fieldnames=summary_fields)
            writer.writeheader()
            for split_name, data in splits_summary.items():
                for model_key, model_label in (
                    ("flaglens_medium_plus", "FlagLens (MEDIUM+ >=35)"),
                    ("flaglens_high_only", "FlagLens (HIGH >=70)"),
                    ("function_overlap_baseline", "Function-Overlap Baseline"),
                ):
                    m = data[model_key]
                    writer.writerow(
                        {
                            "split": split_name,
                            "model": model_label,
                            "total_pairs": m["total_pairs"],
                            "tp": m["tp"],
                            "fp": m["fp"],
                            "tn": m["tn"],
                            "fn": m["fn"],
                            "precision": m["precision"],
                            "recall": m["recall"],
                            "f1_score": m["f1_score"],
                            "false_positive_rate": m["false_positive_rate"],
                            "accuracy": m["accuracy"],
                            "avg_latency_ms": data["avg_latency_ms"],
                        }
                    )

    return results


def main() -> int:
    results = evaluate_all(write_outputs=True)
    for split_name in ("dev", "held_out", "combined"):
        s = results["splits"][split_name]
        fl = s["flaglens_medium_plus"]
        base = s["function_overlap_baseline"]
        print(f"=== {split_name.upper()} ({s['projects']} projects, {fl['total_pairs']} pairs, avg {s['avg_latency_ms']} ms) ===")
        print(
            f"  FlagLens (MEDIUM+): TP={fl['tp']} FP={fl['fp']} TN={fl['tn']} FN={fl['fn']} | "
            f"P={fl['precision']:.4f} R={fl['recall']:.4f} F1={fl['f1_score']:.4f} FPR={fl['false_positive_rate']:.4f}"
        )
        print(
            f"  Overlap Baseline  : TP={base['tp']} FP={base['fp']} TN={base['tn']} FN={base['fn']} | "
            f"P={base['precision']:.4f} R={base['recall']:.4f} F1={base['f1_score']:.4f} FPR={base['false_positive_rate']:.4f}"
        )
    print(f"\nUnsupported cases tracked separately: {len(results['unsupported_cases'])}")
    print(f"Three-flag cases evaluated separately: {len(results['three_flag_cases'])}")
    print(f"Wrote benchmark outputs to {RESULTS_DIR}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
