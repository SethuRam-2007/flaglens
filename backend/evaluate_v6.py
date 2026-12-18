"""Reproducible v6 diagnostic + blind independent evaluation runner.

Preserves all original v5 benchmark artifacts untouched while comparing:
1. Historical v5 benchmark results (read from benchmark/results/benchmark_results.json)
2. v6 behavior on previously examined v5 cases (in-memory only, no v5 file writes)
3. v6 performance on fresh blind independent fixtures (benchmark/v6_independent/)

From the flaglens folder:

    python backend/evaluate_v6.py
"""

from __future__ import annotations

from dataclasses import asdict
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

from app.dependencies.analyzer import build_graph  # noqa: E402
from app.discovery.scanner import discover_flags_with_diagnostics  # noqa: E402
from app.risk.detector import MEDIUM_RISK_THRESHOLD, detect_risks  # noqa: E402
from evaluate_benchmark import (  # noqa: E402
    RESULTS_DIR,
    PairRecord,
    _compute_baseline_overlap,
    _compute_metrics,
    _outcome_label,
    evaluate_all,
)

V6_INDEPENDENT_GT = PROJECT_ROOT / "benchmark" / "v6_independent" / "ground_truth.json"
V6_SUMMARY_PATH = RESULTS_DIR / "v6_evaluation_summary.json"


def evaluate_blind_v6() -> dict[str, Any]:
    gt_payload = json.loads(V6_INDEPENDENT_GT.read_text(encoding="utf-8"))
    pairs: list[PairRecord] = []
    project_summaries: list[dict[str, Any]] = []

    for proj in gt_payload["projects"]:
        project_id = proj["project_id"]
        project_dir = PROJECT_ROOT / proj["path"]
        expected_flags = sorted(proj["flags"])
        positives_map: dict[str, str] = proj.get("positives", {})

        t0 = time.perf_counter()
        usages, _diag = discover_flags_with_diagnostics(project_dir)
        graph = build_graph(project_dir)
        report = detect_risks(project_dir)
        elapsed_ms = round((time.perf_counter() - t0) * 1000, 2)

        baseline_by_pair = _compute_baseline_overlap(project_dir, expected_flags)
        risk_by_pair = {item.pair_id: item for item in report.risks}

        proj_pairs: list[PairRecord] = []
        for fa, fb in combinations(expected_flags, 2):
            pair_id = "+".join(sorted([fa, fb]))
            truth = 1 if pair_id in positives_map else 0
            item = risk_by_pair.get(pair_id)
            score = item.risk_score if item else 0
            level = item.risk_level if item else "LOW"
            fl_pred = 1 if score >= MEDIUM_RISK_THRESHOLD else 0
            fl_high = 1 if level == "HIGH" else 0
            base_pred = baseline_by_pair.get(pair_id, {}).get("pred", 0)
            rec = PairRecord(
                split="v6_blind",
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
                rationale=positives_map.get(pair_id, "Independent behavior at runtime."),
            )
            proj_pairs.append(rec)
            pairs.append(rec)

        project_summaries.append(
            {
                "project_id": project_id,
                "python_files": len([p for p in project_dir.rglob("*.py") if "__pycache__" not in p.parts]),
                "flags_expected": len(expected_flags),
                "flags_discovered": len({u.flag_name for u in usages}),
                "graph_nodes": graph.number_of_nodes(),
                "graph_edges": graph.number_of_edges(),
                "latency_ms": elapsed_ms,
                "flaglens_metrics": _compute_metrics(proj_pairs, "flaglens_pred"),
                "baseline_metrics": _compute_metrics(proj_pairs, "baseline_pred"),
            }
        )

    latencies = [p["latency_ms"] for p in project_summaries]
    return {
        "projects": project_summaries,
        "avg_latency_ms": round(sum(latencies) / len(latencies), 2) if latencies else 0.0,
        "flaglens_medium_plus": _compute_metrics(pairs, "flaglens_pred"),
        "flaglens_high_only": _compute_metrics(pairs, "flaglens_high_pred"),
        "function_overlap_baseline": _compute_metrics(pairs, "baseline_pred"),
        "pair_predictions": [asdict(p) for p in pairs],
    }


def run_v6_evaluation(write_summary: bool = True) -> dict[str, Any]:
    historical_v5 = json.loads((RESULTS_DIR / "benchmark_results.json").read_text(encoding="utf-8"))
    # Read-only re-run on v5 benchmark cases (strictly write_outputs=False!)
    v6_on_v5_cases = evaluate_all(write_outputs=False)
    v6_blind = evaluate_blind_v6()

    v5_hist_by_pair = {
        (p["project_id"], p["pair_id"]): p for p in historical_v5["pair_predictions"]
    }
    changed_v5_cases = []
    for p_new in v6_on_v5_cases["pair_predictions"]:
        key = (p_new["project_id"], p_new["pair_id"])
        p_old = v5_hist_by_pair.get(key)
        if p_old and (
            p_old["flaglens_score"] != p_new["flaglens_score"]
            or p_old["flaglens_outcome"] != p_new["flaglens_outcome"]
        ):
            changed_v5_cases.append(
                {
                    "split": p_new["split"],
                    "project_id": p_new["project_id"],
                    "pair_id": p_new["pair_id"],
                    "ground_truth": p_new["ground_truth"],
                    "v5_score": p_old["flaglens_score"],
                    "v5_level": p_old["flaglens_level"],
                    "v5_outcome": p_old["flaglens_outcome"],
                    "v6_score": p_new["flaglens_score"],
                    "v6_level": p_new["flaglens_level"],
                    "v6_outcome": p_new["flaglens_outcome"],
                }
            )

    payload = {
        "schema_version": "1.0",
        "generated_at": datetime.now(timezone.utc).astimezone().isoformat(timespec="seconds"),
        "historical_v5_held_out": historical_v5["splits"]["held_out"]["flaglens_medium_plus"],
        "v6_on_v5_diagnostic_dev": v6_on_v5_cases["splits"]["dev"]["flaglens_medium_plus"],
        "v6_on_v5_diagnostic_held_out": v6_on_v5_cases["splits"]["held_out"]["flaglens_medium_plus"],
        "changed_v5_cases": changed_v5_cases,
        "v6_blind_independent": {
            k: v for k, v in v6_blind.items() if k != "pair_predictions"
        },
        "v6_blind_pair_predictions": v6_blind["pair_predictions"],
    }

    if write_summary:
        V6_SUMMARY_PATH.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    return payload


def main() -> int:
    res = run_v6_evaluation(write_summary=True)
    print("=== Historical v5 Held-Out Baseline ===")
    print(res["historical_v5_held_out"])
    print("\n=== v6 on Previously Examined v5 Held-Out Cases (Diagnostic) ===")
    print(res["v6_on_v5_diagnostic_held_out"])
    print("\n=== Changed Cases (v5 -> v6) ===")
    for ch in res["changed_v5_cases"]:
        print(
            f"  {ch['project_id']}::{ch['pair_id']} | "
            f"v5={ch['v5_score']} {ch['v5_level']} ({ch['v5_outcome']}) -> "
            f"v6={ch['v6_score']} {ch['v6_level']} ({ch['v6_outcome']})"
        )
    print("\n=== v6 Fresh Blind Independent Evaluation (56 pairs) ===")
    print("FlagLens :", res["v6_blind_independent"]["flaglens_medium_plus"])
    print("Baseline :", res["v6_blind_independent"]["function_overlap_baseline"])
    print(f"Avg Latency: {res['v6_blind_independent']['avg_latency_ms']} ms")
    print(f"Wrote v6 summary to {V6_SUMMARY_PATH}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
