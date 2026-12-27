"""Verify Module 6 (Explainability Engine).

From the flaglens folder:

    python backend/test_explainability.py
"""

import json
import sys
import tempfile
from pathlib import Path

from app.dependencies.analyzer import build_graph
from app.discovery.scanner import discover_flags_with_diagnostics, get_discovery_bundle, parse_project
from app.explainability.explainer import (
    _build_explanation_item,
    format_report,
    generate_explanations,
    save_explanations,
)
from app.risk.detector import detect_risks, report_to_dict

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
    if "runtime verification was not executed" not in low.explanation.lower():
        print(f"Expected explicit unverified-runtime distinction on LOW finding:\n{low.explanation}")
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


def _explain_source(code: str) -> dict[str, str]:
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        (root / "app.py").write_text(code, encoding="utf-8")
        pp = parse_project(root)
        _usages, diag = discover_flags_with_diagnostics(root, parsed_project=pp)
        bundle = get_discovery_bundle(diag)
        g = build_graph(root, skip_syntax_errors=True, parsed_project=pp, discovery_bundle=bundle)
        rd = report_to_dict(
            detect_risks(
                root,
                skip_syntax_errors=True,
                warnings=diag.warnings,
                parsed_project=pp,
                discovery_bundle=bundle,
                precomputed_graph=g,
            )
        )
        return {
            item["pair_id"]: _build_explanation_item(item, None).explanation
            for item in rd["risks"]
        }


def check_clarity_edge_cases():
    # 1. Three-flag conditional must state pair alone is insufficient & static-only caveat
    three_exp = _explain_source(
        "def is_enabled(flag): return False\n"
        "def orchestrate():\n"
        "    if is_enabled('FLAG_A'):\n"
        "        if is_enabled('FLAG_B'):\n"
        "            if is_enabled('FLAG_C'):\n"
        "                raise RuntimeError('Boom')\n"
    )
    pair_ab = three_exp.get("FLAG_A+FLAG_B", "")
    assert "alone are not sufficient" in pair_ab and "FLAG_C=True" in pair_ab, pair_ab
    assert "runtime verification was not executed" in pair_ab.lower(), pair_ab

    # 2. OR-guarded shared state must state enabling one flag alone can satisfy the branch
    or_exp = _explain_source(
        "def is_enabled(flag): return False\n"
        "def process(cart):\n"
        "    if is_enabled('FLAG_X') or is_enabled('FLAG_Y'):\n"
        "        cart['total'] = 0\n"
        "    if is_enabled('FLAG_Y'):\n"
        "        cart['total'] += 10\n"
    )
    pair_xy = or_exp.get("FLAG_X+FLAG_Y", "")
    assert "enabling just one participating flag can independently satisfy" in pair_xy, pair_xy
    assert "OR-guarded branch" in pair_xy, pair_xy

    # 3. Celery async dispatch must appear in main explanation without claiming guaranteed order
    celery_exp = _explain_source(
        "from celery import shared_task\n"
        "from waffle.decorators import waffle_switch\n"
        "def is_enabled(flag): return False\n"
        "@shared_task\n"
        "def bg_task():\n"
        "    if is_enabled('BG_FLAG'):\n"
        "        return 1\n"
        "@waffle_switch('UI_SWITCH')\n"
        "def view_fn():\n"
        "    bg_task.delay()\n"
    )
    pair_celery = celery_exp.get("BG_FLAG+UI_SWITCH", "")
    assert "[ASYNC_DISPATCH]" in pair_celery, pair_celery
    assert "asynchronous Celery task dispatch" in pair_celery, pair_celery
    assert "not guaranteed" in pair_celery, pair_celery

    print("explainability edge cases (3-flag, OR guard, Celery async, LOW unverified): PASSED.")
    return True


def main():
    if check_explanations() and check_clarity_edge_cases():
        return 0
    return 1


if __name__ == "__main__":
    sys.exit(main())
