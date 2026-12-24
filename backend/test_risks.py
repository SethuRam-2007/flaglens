"""Verify Module 3 risk detection on sample_app and synthetic edge cases.

From the flaglens folder:

    python backend/test_risks.py
"""

import json
import sys
import tempfile
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import networkx as nx

from app.explainability.explainer import generate_explanations
from app.risk.detector import (
    _find_common_orchestrators,
    detect_risks,
    format_report,
    save_risks,
)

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


def check_reachability_optimization_regressions():
    from app.dependencies.analyzer import build_graph, save_graph

    # 1. Empty project -> 0 flags, 0 pairs, zero crashes
    with tempfile.TemporaryDirectory() as folder:
        empty_dir = Path(folder)
        (empty_dir / "empty.py").write_text("x = 1\n", encoding="utf-8")
        empty_report = detect_risks(empty_dir)
        assert empty_report.total_flags == 0 and empty_report.total_pairs_analyzed == 0

    # 2. One-flag project -> 1 flag, 0 pairs
    with tempfile.TemporaryDirectory() as folder:
        one_dir = Path(folder)
        (one_dir / "single.py").write_text(
            "def is_enabled(name):\n    return False\n\n"
            "def f():\n    if is_enabled('ONLY_ONE'):\n        return 1\n    return 0\n",
            encoding="utf-8",
        )
        one_report = detect_risks(one_dir)
        assert one_report.total_flags == 1 and one_report.total_pairs_analyzed == 0

    # 3. Shared orchestrators, multiple callers, transitive hops, repeated flags
    multi_caller_src = '''
def is_enabled(name):
    return False

def leaf_a(ctx):
    if is_enabled("FLAG_A"):
        ctx["token"] = "ok"

def leaf_b(ctx):
    if is_enabled("FLAG_B"):
        if not ctx.get("token"):
            raise RuntimeError("missing token")

def leaf_c(ctx):
    if is_enabled("FLAG_C"):
        ctx["audit"] = True

def mid_a(ctx):
    leaf_a(ctx)

def mid_b(ctx):
    leaf_b(ctx)

def mid_c(ctx):
    leaf_c(ctx)

def caller_alpha(ctx):
    mid_a(ctx)
    mid_b(ctx)
    mid_c(ctx)

def caller_beta(ctx):
    mid_b(ctx)
    mid_a(ctx)
    mid_c(ctx)
'''
    with tempfile.TemporaryDirectory() as folder:
        mc_dir = Path(folder)
        (mc_dir / "orch.py").write_text(multi_caller_src, encoding="utf-8")
        graph_path = save_graph(build_graph(mc_dir), mc_dir / "graph.json")
        with patch("app.risk.detector.nx.descendants", wraps=nx.descendants) as wrapped:
            report_mc = detect_risks(mc_dir, graph_path=graph_path)
            calls_per_invocation = wrapped.call_count
        # 3 pairs evaluated, 3 distinct transitive mid_* callees across multiple callers:
        # Memoized per detect_risks call so nx.descendants is not recomputed per pair.
        assert calls_per_invocation <= 12, f"Expected memoized descendants calls, got {calls_per_invocation}"
        pair_ab = _find_pair(report_mc, "FLAG_A", "FLAG_B")
        assert pair_ab is not None and pair_ab.risk_level in {"MEDIUM", "HIGH"}
        assert any("caller_alpha" in fn for fn in pair_ab.affected_functions)

        # Explicitly verify multiple callers are both discovered with distinct call orders
        loaded_graph = build_graph(mc_dir)
        mc_facts = {
            "function:orch.py:caller_alpha": SimpleNamespace(
                call_order=[(22, "function:orch.py:mid_a"), (23, "function:orch.py:mid_b")]
            ),
            "function:orch.py:caller_beta": SimpleNamespace(
                call_order=[(26, "function:orch.py:mid_b"), (27, "function:orch.py:mid_a")]
            ),
        }
        multi_orchs = _find_common_orchestrators(
            loaded_graph,
            "FLAG_A",
            "FLAG_B",
            {"function:orch.py:leaf_a"},
            {"function:orch.py:leaf_b"},
            mc_facts,
        )
        assert multi_orchs == [
            ("function:orch.py:caller_alpha", ("FLAG_A", "FLAG_B")),
            ("function:orch.py:caller_beta", ("FLAG_B", "FLAG_A")),
        ], f"Unexpected multi-caller order: {multi_orchs}"

        # Verify explanations still generate with evidence highlights
        risks_path = save_risks(report_mc, mc_dir / "risks.json")
        exp_report = generate_explanations(risks_path=risks_path, results_path=None, project_root=mc_dir)
        assert len(exp_report.explanations) == 3
        exp_ab = next(item for item in exp_report.explanations if item.pair_id == "FLAG_A+FLAG_B")
        assert exp_ab.explanation and exp_ab.evidence_highlights

    # 4. Recursive call graphs + cyclic dependencies
    cyclic_src = '''
def is_enabled(name):
    return False

def recur_node(depth, ctx):
    if depth <= 0:
        return
    if is_enabled("REC_A"):
        ctx["x"] = depth
    recur_node(depth - 1, ctx)

def cycle_one(n, ctx):
    if is_enabled("CYC_A"):
        ctx["step"] = "one"
    if n > 0:
        cycle_two(n - 1, ctx)

def cycle_two(n, ctx):
    if is_enabled("CYC_B"):
        if not ctx.get("step"):
            raise ValueError("step missing")
    if n > 0:
        cycle_one(n - 1, ctx)

def cycle_entry(ctx):
    recur_node(2, ctx)
    cycle_one(2, ctx)
'''
    with tempfile.TemporaryDirectory() as folder:
        cyc_dir = Path(folder)
        (cyc_dir / "cycles.py").write_text(cyclic_src, encoding="utf-8")
        cyc_report = detect_risks(cyc_dir)
        assert cyc_report.total_flags == 3 and cyc_report.total_pairs_analyzed == 3
        cyc_pair = _find_pair(cyc_report, "CYC_A", "CYC_B")
        assert cyc_pair is not None and "ValueError: step missing" in cyc_pair.reachable_exceptions

    # 5. Disconnected components
    disconnected_src = '''
def is_enabled(name):
    return False

def comp_one(a):
    if is_enabled("COMP_1"):
        return a + 1
    return a

def comp_two(b):
    if is_enabled("COMP_2"):
        return b * 2
    return b
'''
    with tempfile.TemporaryDirectory() as folder:
        disc_dir = Path(folder)
        (disc_dir / "disc.py").write_text(disconnected_src, encoding="utf-8")
        disc_report = detect_risks(disc_dir)
        disc_pair = _find_pair(disc_report, "COMP_1", "COMP_2")
        assert disc_pair is not None and disc_pair.risk_level == "LOW"
        assert disc_pair.affected_functions == [] or all("comp_" not in f for f in disc_pair.affected_functions) or disc_pair.risk_score == 0

    # 6. Module-level checks + class methods
    mixed_src = '''
def is_enabled(name):
    return False

if is_enabled("MOD_FLAG"):
    MODULE_MODE = "strict"

class WorkflowService:
    def prepare(self, state):
        if is_enabled("CLS_A"):
            state["ready"] = False

    def execute(self, state):
        if is_enabled("CLS_B"):
            if not state.get("ready"):
                raise KeyError("not ready")

    def run(self, state):
        self.prepare(state)
        self.execute(state)
'''
    with tempfile.TemporaryDirectory() as folder:
        mix_dir = Path(folder)
        (mix_dir / "mixed.py").write_text(mixed_src, encoding="utf-8")
        mix_report = detect_risks(mix_dir)
        assert mix_report.total_flags == 3
        cls_pair = _find_pair(mix_report, "CLS_A", "CLS_B")
        assert cls_pair is not None and cls_pair.risk_level in {"MEDIUM", "HIGH"}
        assert any("WorkflowService.run" in fn for fn in cls_pair.affected_functions)

    # 7. No stale cache across graph mutation between invocations
    g = nx.DiGraph()
    g.add_node("orch", kind="function", file="mod.py")
    g.add_node("mid_a", kind="function", file="mod.py")
    g.add_node("mid_b", kind="function", file="mod.py")
    g.add_node("leaf_a", kind="function", file="mod.py")
    g.add_node("leaf_b", kind="function", file="mod.py")
    g.add_edge("orch", "mid_a")
    g.add_edge("orch", "mid_b")
    g.add_edge("mid_a", "leaf_a")
    facts_map = {"orch": SimpleNamespace(call_order=[(10, "mid_a"), (20, "mid_b")])}

    before_mut = _find_common_orchestrators(g, "F_A", "F_B", {"leaf_a"}, {"leaf_b"}, facts_map)
    assert before_mut == [], f"Expected no orchestrator before edge mid_b->leaf_b, got {before_mut}"

    g.add_edge("mid_b", "leaf_b")
    after_mut = _find_common_orchestrators(g, "F_A", "F_B", {"leaf_a"}, {"leaf_b"}, facts_map)
    assert after_mut == [("orch", ("F_A", "F_B"))], f"Expected updated orchestrator after graph mutation, got {after_mut}"

    # 8. sample_app explanations remain unchanged
    with tempfile.TemporaryDirectory() as folder:
        tmp = Path(folder)
        sample_report = detect_risks(SAMPLE_APP, graph_path=GRAPH_JSON)
        risks_path = save_risks(sample_report, tmp / "risks.json")
        sample_exp = generate_explanations(risks_path=risks_path, results_path=None, project_root=SAMPLE_APP)
        high_exp = next(item for item in sample_exp.explanations if item.pair_id == "NEW_ORDER_FLOW+NEW_PAYMENT")
        assert high_exp.explanation and high_exp.evidence_highlights

    print("reachability optimization regressions: all edge cases passed.")
    return True


def check_celery_async_semantics_and_negative_cases() -> bool:
    """Ensure Celery async dispatches stay LOW risk without order/shared-state/HIGH risk."""
    # 1. User snippet + shared-state & exception inside task must NOT infer HIGH risk or order
    celery_src = '''
from celery import shared_task

def is_enabled(name):
    return False

@shared_task
def process_payment(order):
    if is_enabled("NEW_PAYMENT"):
        if not order.get("payment_token"):
            raise RuntimeError("Payment token missing")

def checkout(order):
    if is_enabled("NEW_CHECKOUT"):
        order["payment_token"] = None
        process_payment.delay(order)
'''
    with tempfile.TemporaryDirectory() as folder:
        src = Path(folder)
        (src / "app.py").write_text(celery_src, encoding="utf-8")
        report = detect_risks(src)
        pair = _find_pair(report, "NEW_CHECKOUT", "NEW_PAYMENT")
        assert pair is not None, report
        assert pair.risk_level == "LOW", pair
        assert pair.risk_score == 10, pair
        assert pair.should_generate_tests is False
        assert pair.shared_symbols == [], pair
        assert pair.reachable_exceptions == [], pair
        ev = pair.evidence[0]
        assert ev.signal_type == "SHARED_FUNCTION"
        assert ev.details.get("relationship") == "async_task_dispatch"
        assert ev.details.get("async_dispatch") is True
        assert ev.details.get("ordered_flags") is None
        assert ev.details.get("execution_order_guaranteed") is False

    # 2. User bare @shared_task snippet + common dispatcher via .delay() / .apply_async()
    common_disp_src = '''
def is_enabled(name):
    return False

@shared_task
def task_a():
    if is_enabled("ALPHA_TASK"):
        return 1

@shared_task
def task_b():
    if is_enabled("BETA_TASK"):
        return 2

def dispatch_both():
    task_a.delay()
    task_b.apply_async()
'''
    with tempfile.TemporaryDirectory() as folder:
        src = Path(folder)
        (src / "disp.py").write_text(common_disp_src, encoding="utf-8")
        disp_report = detect_risks(src)
        disp_pair = _find_pair(disp_report, "ALPHA_TASK", "BETA_TASK")
        assert disp_pair is not None and disp_pair.risk_level == "LOW" and disp_pair.risk_score == 10
        assert disp_pair.evidence[0].details.get("ordered_flags") is None

    # 3. Negated branch (`if not is_enabled`) and unrelated `@task` must not fabricate async dispatch
    neg_src = '''
from invoke import task

def is_enabled(name):
    return False

@task
def unverified_job():
    if is_enabled("JOB_FLAG"):
        return 1

def caller_neg():
    if not is_enabled("CALLER_FLAG"):
        unverified_job.delay()
'''
    with tempfile.TemporaryDirectory() as folder:
        src = Path(folder)
        (src / "neg.py").write_text(neg_src, encoding="utf-8")
        neg_report = detect_risks(src)
        neg_pair = _find_pair(neg_report, "CALLER_FLAG", "JOB_FLAG")
        assert neg_pair is not None
        assert neg_pair.risk_score == 0 and neg_pair.evidence == [], neg_pair

    print("celery async risk semantics & negative regressions: PASSED.")
    return True


def main():
    sample_ok = check_sample_app()
    synthetic_ok = check_synthetic_write_write_conflict()
    reachability_ok = check_reachability_optimization_regressions()
    celery_ok = check_celery_async_semantics_and_negative_cases()
    if sample_ok and synthetic_ok and reachability_ok and celery_ok:
        return 0
    return 1


if __name__ == "__main__":
    sys.exit(main())
