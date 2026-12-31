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
    _build_orchestrator_index,
    _find_common_orchestrators,
    detect_risks,
    format_report,
    report_to_dict,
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


def check_celery_async_reachability_hardening() -> bool:
    """Verify Celery async dispatch requires true dispatches_async reachability to direct flag checks."""
    with tempfile.TemporaryDirectory() as folder:
        src = Path(folder)
        (src / "helpers.py").write_text(
            "def is_enabled(name):\n"
            "    return False\n\n"
            "def shared_util(x):\n"
            "    return str(x).strip()\n\n"
            "def util_a(x):\n"
            "    return shared_util(x)\n\n"
            "def util_b(x):\n"
            "    return x\n\n"
            "def target_helper(order):\n"
            "    if is_enabled('CROSS_MOD_TARGET'):\n"
            "        return shared_util(order)\n"
            "    return None\n",
            encoding="utf-8",
        )
        (src / "tasks.py").write_text(
            "from celery import shared_task\n"
            "from invoke import task as invoke_task\n"
            "from helpers import is_enabled, shared_util, target_helper\n\n"
            "@shared_task\n"
            "def unrelated_thumb_task(img):\n"
            "    return shared_util(img)\n\n"
            "@shared_task\n"
            "def rebuild_task(doc):\n"
            "    return shared_util(doc)\n\n"
            "@shared_task\n"
            "def cross_mod_task(order):\n"
            "    return target_helper(order)\n\n"
            "@shared_task\n"
            "def multi_alpha_task():\n"
            "    if is_enabled('MULTI_ALPHA'):\n"
            "        return 1\n\n"
            "@shared_task\n"
            "def multi_beta_task():\n"
            "    if is_enabled('MULTI_BETA'):\n"
            "        return 2\n\n"
            "@invoke_task\n"
            "def non_celery_job():\n"
            "    if is_enabled('UNRESOLVED_JOB'):\n"
            "        return 3\n",
            encoding="utf-8",
        )
        (src / "views.py").write_text(
            views_src := (
                "from helpers import is_enabled, shared_util, util_a, util_b\n"
                "from tasks import (\n"
                "    unrelated_thumb_task,\n"
                "    rebuild_task,\n"
                "    cross_mod_task,\n"
                "    multi_alpha_task,\n"
                "    multi_beta_task,\n"
                "    non_celery_job,\n"
                ")\n\n"
                "def get_dynamic_task():\n"
                "    return unrelated_thumb_task\n\n"
                "def vote_view(doc):\n"
                "    if is_enabled('UTIL_CONSUMER_B'):\n"
                "        return shared_util(doc)\n\n"
                "def wiki_rebuild_trigger(doc):\n"
                "    if is_enabled('ASYNC_UTIL_A'):\n"
                "        rebuild_task.delay(doc)\n\n"
                "def inproduct_view(req):\n"
                "    if is_enabled('SYNC_ONLY_C'):\n"
                "        return util_b(req)\n\n"
                "def gallery_upload_view(req, img):\n"
                "    unrelated_thumb_task.delay(img)\n"
                "    util_a(req)\n"
                "    util_b(req)\n\n"
                "def cross_mod_caller(order):\n"
                "    if is_enabled('CROSS_MOD_SRC'):\n"
                "        unrelated_thumb_task.delay(order)\n"
                "        cross_mod_task.delay(order)\n\n"
                "def multi_dispatcher(img):\n"
                "    unrelated_thumb_task.delay(img)\n"
                "    multi_alpha_task.delay()\n"
                "    multi_beta_task.apply_async()\n\n"
                "def unresolved_dispatchers():\n"
                "    if is_enabled('UNRESOLVED_CALLER'):\n"
                "        non_celery_job.delay()\n"
                "        get_dynamic_task().delay(1)\n"
            ),
            encoding="utf-8",
        )
        views_lines = views_src.splitlines()
        cross_mod_line = next(i + 1 for i, ln in enumerate(views_lines) if "cross_mod_task.delay" in ln)
        multi_alpha_line = next(i + 1 for i, ln in enumerate(views_lines) if "multi_alpha_task.delay" in ln)

        report = detect_risks(src)

        # 1. Shared utility without async flag reachability (`wiki-rebuild-on-demand` + `hide-voting` pattern)
        p_shared_util = _find_pair(report, "ASYNC_UTIL_A", "UTIL_CONSUMER_B")
        assert p_shared_util is not None
        assert p_shared_util.risk_score == 0 and p_shared_util.evidence == [], p_shared_util

        # 2. Unrelated Celery dispatch in shared caller (`upload` + `hide-voting` + `inproduct-https` pattern)
        p_unrel_caller = _find_pair(report, "ASYNC_UTIL_A", "SYNC_ONLY_C")
        assert p_unrel_caller is not None
        assert p_unrel_caller.risk_score == 0 and p_unrel_caller.evidence == [], p_unrel_caller
        p_util_sync = _find_pair(report, "SYNC_ONLY_C", "UTIL_CONSUMER_B")
        assert p_util_sync is not None
        assert not any((ev.details or {}).get("async_dispatch") for ev in p_util_sync.evidence), p_util_sync

        # 3. Cross-module task dispatch reaching target flag check (`views.py` -> `tasks.py` -> `helpers.py`)
        #    Must ignore unrelated_thumb_task.delay() on line 43 and attribute exact dispatch line 44!
        p_cross = _find_pair(report, "CROSS_MOD_SRC", "CROSS_MOD_TARGET")
        assert p_cross is not None and p_cross.risk_level == "LOW" and p_cross.risk_score == 10, p_cross
        ev_cross = p_cross.evidence[0]
        assert ev_cross.file_path == "views.py" and ev_cross.function_name == "cross_mod_caller"
        assert ev_cross.line_number == cross_mod_line, ev_cross
        assert ev_cross.details.get("execution_order_guaranteed") is False
        assert "tasks.py:cross_mod_task" in ev_cross.summary
        assert not any("unrelated_thumb_task" in t for t in (ev_cross.details.get("targets") or [])), ev_cross

        # 4. Multiple task dispatches: unrelated_thumb_task excluded, line_number points to multi_alpha_task.delay()
        p_multi = _find_pair(report, "MULTI_ALPHA", "MULTI_BETA")
        assert p_multi is not None and p_multi.risk_level == "LOW" and p_multi.risk_score == 10, p_multi
        ev_multi = p_multi.evidence[0]
        assert ev_multi.function_name == "multi_dispatcher"
        assert ev_multi.line_number == multi_alpha_line, ev_multi
        targets = ev_multi.details.get("targets") or []
        assert any("multi_alpha_task" in t for t in targets)
        assert any("multi_beta_task" in t for t in targets)
        assert not any("unrelated_thumb_task" in t for t in targets), targets

        # 5. Ambiguous/unresolved/non-Celery task targets must never emit async evidence
        p_unres = _find_pair(report, "UNRESOLVED_CALLER", "UNRESOLVED_JOB")
        assert p_unres is not None
        assert p_unres.risk_score == 0 and p_unres.evidence == [], p_unres

    print("celery async reachability hardening regressions: PASSED.")
    return True


def check_multi_flag_guard_and_explainability() -> bool:
    """Verify multi-flag AND/OR/negated/exclusive guard tracking and release_orchestrator fixes."""
    # 1. Two-flag nested condition -> LOW (no self-conflict)
    two_flag_nested = '''
def is_enabled(name):
    return False

def apply_nested(state):
    if is_enabled("TWO_A"):
        if is_enabled("TWO_B"):
            state["v"] = 1
'''
    with tempfile.TemporaryDirectory() as folder:
        src = Path(folder)
        (src / "two.py").write_text(two_flag_nested, encoding="utf-8")
        r_two = detect_risks(src)
        p_two = _find_pair(r_two, "TWO_A", "TWO_B")
        assert p_two is not None and p_two.risk_level == "LOW" and p_two.score_breakdown["shared_state"] == 0

    # 2. Three-flag AND conditions (both nested if-blocks and flat boolean `and` + cross-fn omit)
    three_flag_and = '''
def is_enabled(name):
    return False

def nested_three(ctx):
    if is_enabled("FLAG_A"):
        if is_enabled("FLAG_B"):
            if is_enabled("FLAG_C"):
                raise RuntimeError("Three-flag AND conflict")
'''
    with tempfile.TemporaryDirectory() as folder:
        src = Path(folder)
        (src / "and3.py").write_text(three_flag_and, encoding="utf-8")
        r_and = detect_risks(src)
        risks_path = save_risks(r_and, src / "risks.json")
        exp_and = generate_explanations(risks_path=risks_path, results_path=None, project_root=src)
        exp_by_pair = {e.pair_id: e for e in exp_and.explanations}

        for fa, fb, missing in (
            ("FLAG_A", "FLAG_B", "FLAG_C"),
            ("FLAG_A", "FLAG_C", "FLAG_B"),
            ("FLAG_B", "FLAG_C", "FLAG_A"),
        ):
            p = _find_pair(r_and, fa, fb)
            assert p is not None and p.risk_level == "LOW", p
            assert p.should_generate_tests is False
            mfc = p.multi_flag_context
            assert mfc is not None and mfc["requires_third_flag"] is True, p
            assert mfc["condition_logic"] == "AND", mfc
            assert mfc["required_conditions"] == [{"FLAG_A": True, "FLAG_B": True, "FLAG_C": True}], mfc
            assert mfc["additional_required_flags"] == {missing: True}, mfc
            exp_item = exp_by_pair[p.pair_id]
            assert "conditional on a third flag" in exp_item.explanation
            assert "alone are not sufficient" in exp_item.explanation
            assert "confirmed" not in exp_item.explanation.lower()

    # Cross-function 3-flag AND (producer omits token, consumer requires B AND C to raise)
    cross_three_and = '''
def is_enabled(name):
    return False

def setup_tok(ctx):
    if is_enabled("OMIT_TOK"):
        ctx["alt"] = 1
    else:
        ctx["tok"] = "ok"

def use_tok(ctx):
    if is_enabled("REQ_B"):
        if is_enabled("REQ_C"):
            if not ctx.get("tok"):
                raise RuntimeError("Missing token")

def flow(ctx):
    setup_tok(ctx)
    use_tok(ctx)
'''
    with tempfile.TemporaryDirectory() as folder:
        src = Path(folder)
        (src / "cross3.py").write_text(cross_three_and, encoding="utf-8")
        r_c3 = detect_risks(src)
        for fa, fb in (("OMIT_TOK", "REQ_B"), ("OMIT_TOK", "REQ_C"), ("REQ_B", "REQ_C")):
            p = _find_pair(r_c3, fa, fb)
            assert p is not None and p.risk_level == "LOW", f"False escalation on {fa}+{fb}: {p}"
            assert p.should_generate_tests is False

    # 3. Three-flag OR condition (A or B triggers conflict with C independently; A vs B no conflict) + uncertain OR
    three_flag_or = '''
def is_enabled(name):
    return False

def setup_or(ctx):
    if is_enabled("OR_A") or is_enabled("OR_B"):
        ctx["note"] = "skipped"
    else:
        ctx["token"] = "tok_1"

def consume_or(ctx):
    if is_enabled("OR_C"):
        return ctx["token"]
    return "off"

def run_or(ctx):
    setup_or(ctx)
    return consume_or(ctx)
'''
    with tempfile.TemporaryDirectory() as folder:
        src = Path(folder)
        (src / "or3.py").write_text(three_flag_or, encoding="utf-8")
        r_or = detect_risks(src)
        for target in ("OR_A", "OR_B"):
            p_ac = _find_pair(r_or, target, "OR_C")
            assert p_ac is not None and p_ac.risk_score >= 35, f"OR branch {target}+OR_C missed: {p_ac}"
            assert p_ac.multi_flag_context is not None
            assert p_ac.multi_flag_context["condition_logic"] == "OR"
            assert p_ac.multi_flag_context["requires_third_flag"] is False
        p_ab = _find_pair(r_or, "OR_A", "OR_B")
        assert p_ab is not None and p_ab.risk_level == "LOW" and p_ab.score_breakdown["shared_state"] == 0

        risks_path = save_risks(r_or, src / "risks.json")
        exp_or = generate_explanations(risks_path=risks_path, results_path=None, project_root=src)
        exp_ac = next(e for e in exp_or.explanations if e.pair_id == "OR_A+OR_C")
        assert "OR logic" in exp_ac.explanation

    mixed_uncertain_or = '''
def is_enabled(name):
    return False

def run_mixed(ctx, override):
    if is_enabled("MIX_A") or override:
        if is_enabled("MIX_B"):
            ctx["x"] = 1
'''
    with tempfile.TemporaryDirectory() as folder:
        src = Path(folder)
        (src / "uncertain.py").write_text(mixed_uncertain_or, encoding="utf-8")
        r_unc = detect_risks(src)
        p_unc = _find_pair(r_unc, "MIX_A", "MIX_B")
        assert p_unc is not None and p_unc.risk_level == "LOW"
        assert p_unc.multi_flag_context is not None
        assert p_unc.multi_flag_context["condition_logic"] == "UNCERTAIN"
        risks_path = save_risks(r_unc, src / "risks.json")
        exp_unc = generate_explanations(risks_path=risks_path, results_path=None, project_root=src)
        assert "uncertain" in exp_unc.explanations[0].explanation.lower()

    # 4. Negated flag inside three-flag condition
    negated_three = '''
def is_enabled(name):
    return False

def handle_neg(ctx):
    if is_enabled("NEG_A"):
        if not is_enabled("NEG_B"):
            if is_enabled("NEG_C"):
                raise RuntimeError("Negated branch failure")
'''
    with tempfile.TemporaryDirectory() as folder:
        src = Path(folder)
        (src / "neg3.py").write_text(negated_three, encoding="utf-8")
        r_neg = detect_risks(src)
        assert _find_pair(r_neg, "NEG_A", "NEG_B").risk_level == "LOW"
        assert _find_pair(r_neg, "NEG_B", "NEG_C").risk_level == "LOW"
        p_neg_ac = _find_pair(r_neg, "NEG_A", "NEG_C")
        assert p_neg_ac is not None and p_neg_ac.risk_level == "LOW"
        assert p_neg_ac.multi_flag_context is not None
        assert p_neg_ac.multi_flag_context["required_conditions"] == [
            {"NEG_A": True, "NEG_B": False, "NEG_C": True}
        ], p_neg_ac.multi_flag_context
        assert p_neg_ac.multi_flag_context["additional_required_flags"] == {"NEG_B": False}

    # 5. Mutually exclusive branches (if A ... elif B: if C: ...)
    exclusive_three = '''
def is_enabled(name):
    return False

def route_excl(ctx):
    if is_enabled("EXCL_A"):
        ctx["mode"] = "a"
    elif is_enabled("EXCL_B"):
        if is_enabled("EXCL_C"):
            ctx["mode"] = "bc"
            raise RuntimeError("Mutually exclusive")
'''
    with tempfile.TemporaryDirectory() as folder:
        src = Path(folder)
        (src / "excl3.py").write_text(exclusive_three, encoding="utf-8")
        r_ex = detect_risks(src)
        assert _find_pair(r_ex, "EXCL_A", "EXCL_B").risk_level != "HIGH"
        assert _find_pair(r_ex, "EXCL_A", "EXCL_C").risk_level != "HIGH"
        assert _find_pair(r_ex, "EXCL_B", "EXCL_C").risk_level == "LOW"

    # 6. Existing held-out release_orchestrator 3-flag FP fix + 2-flag TP preservation
    ro_dir = PROJECT_ROOT / "benchmark" / "held_out" / "release_orchestrator"
    r_ro = detect_risks(ro_dir)
    with tempfile.TemporaryDirectory() as folder:
        risks_path = save_risks(r_ro, Path(folder) / "risks.json")
        exp_ro = generate_explanations(risks_path=risks_path, results_path=None, project_root=ro_dir)
        exp_map = {e.pair_id: e for e in exp_ro.explanations}

    tp_pair = _find_pair(r_ro, "DISABLE_SHADOW_BUCKET", "REQUIRE_SHADOW_DIFF")
    assert tp_pair is not None and tp_pair.risk_level == "HIGH" and tp_pair.risk_score == 90

    fp1 = _find_pair(r_ro, "AUTO_PROMOTE", "CANARY_SPLIT")
    assert fp1 is not None and fp1.risk_level == "LOW" and fp1.risk_score == 10, fp1
    assert fp1.multi_flag_context["requires_third_flag"] is True
    assert fp1.multi_flag_context["additional_required_flags"] == {"SKIP_HEALTH_PROBE": True}
    assert "conditional on a third flag" in exp_map[fp1.pair_id].explanation
    assert "alone are not sufficient" in exp_map[fp1.pair_id].explanation

    fp2 = _find_pair(r_ro, "AUTO_PROMOTE", "SKIP_HEALTH_PROBE")
    assert fp2 is not None and fp2.risk_level == "LOW" and fp2.risk_score == 10, fp2
    assert fp2.multi_flag_context["requires_third_flag"] is True
    assert fp2.multi_flag_context["additional_required_flags"] == {"CANARY_SPLIT": True}
    assert "conditional on a third flag" in exp_map[fp2.pair_id].explanation

    print("multi-flag guard tracking & release_orchestrator regressions: PASSED.")
    return True


def check_orm_and_cross_module_risks():
    """Verify Django ORM read/write/delete, ambiguity, cross-module ORM, and no auto-HIGH co-occurrence."""
    # 1. ORM read/write + write/write + flag-controlled delete + queryset + instance.save() across modules + no false HIGH
    with tempfile.TemporaryDirectory() as folder:
        src = Path(folder)
        (src / "shop").mkdir()
        (src / "shop" / "__init__.py").write_text("", encoding="utf-8")
        (src / "shop" / "models.py").write_text(
            "from django.db import models\n\n"
            "class Order(models.Model):\n"
            "    total = 0\n\n"
            "class AuditLog(models.Model):\n"
            "    note = ''\n",
            encoding="utf-8",
        )
        (src / "shop" / "writers.py").write_text(
            "from shop.models import AuditLog, Order\n"
            "from django_flags import is_enabled\n\n"
            "def purge_orders():\n"
            "    if is_enabled('ORM_DELETE'):\n"
            "        Order.objects.filter(expired=True).delete()\n"
            "        AuditLog.objects.create(note='deleted')\n\n"
            "def update_order(order_id):\n"
            "    if is_enabled('ORM_SAVE'):\n"
            "        order = Order.objects.get(id=order_id)\n"
            "        order.save()\n"
            "        AuditLog.objects.filter(active=True).update(note='updated')\n",
            encoding="utf-8",
        )
        (src / "shop" / "readers.py").write_text(
            "import shop.models as sm\n"
            "from django_flags import is_enabled\n\n"
            "def read_order(oid):\n"
            "    if is_enabled('ORM_READ'):\n"
            "        return sm.Order.objects.get(id=oid)\n\n"
            "def read_other_order(oid):\n"
            "    if is_enabled('ORM_READ_ONLY'):\n"
            "        qs = sm.Order.objects.filter(id=oid)\n"
            "        return qs.first()\n",
            encoding="utf-8",
        )
        (src / "shop" / "flow.py").write_text(
            "from shop.writers import purge_orders, update_order\n"
            "from shop.readers import read_order\n\n"
            "def run_pipeline(oid):\n"
            "    purge_orders()\n"
            "    update_order(oid)\n"
            "    read_order(oid)\n",
            encoding="utf-8",
        )

        report = detect_risks(src)
        with tempfile.TemporaryDirectory() as out_dir:
            risks_path = save_risks(report, Path(out_dir) / "risks.json")
            exp_report = generate_explanations(risks_path=risks_path, results_path=None, project_root=src)
            exp_map = {e.pair_id: e for e in exp_report.explanations}

        # ORM write/write + flag-controlled delete (shared orchestrator, TWO shared ORM models, no exception)
        p_ww = _find_pair(report, "ORM_DELETE", "ORM_SAVE")
        assert p_ww is not None
        assert p_ww.risk_level == "MEDIUM", p_ww  # Never auto-HIGH even with 2 ORM models!
        assert p_ww.risk_score < 70, p_ww
        assert "orm:Order" in p_ww.shared_symbols and "orm:AuditLog" in p_ww.shared_symbols
        patterns_ww = {ev.details.get("access_pattern") for ev in p_ww.evidence if ev.signal_type == "SHARED_STATE"}
        assert "ORM_WRITE_WRITE" in patterns_ww
        assert "Django ORM model state" in exp_map[p_ww.pair_id].explanation
        assert "transaction" in exp_map[p_ww.pair_id].explanation

        # ORM flag-controlled delete (WRITE) vs read (READ) across modules
        p_wr = _find_pair(report, "ORM_DELETE", "ORM_READ")
        assert p_wr is not None
        assert p_wr.risk_level == "MEDIUM", p_wr
        assert "orm:Order" in p_wr.shared_symbols
        patterns_wr = {ev.details.get("access_pattern") for ev in p_wr.evidence if ev.signal_type == "SHARED_STATE"}
        assert "ORM_WRITE_READ" in patterns_wr

        # ORM read-only + read-only must stay benign LOW with no shared_state conflict
        p_rr = _find_pair(report, "ORM_READ", "ORM_READ_ONLY")
        assert p_rr is not None and p_rr.risk_level == "LOW", p_rr
        assert p_rr.shared_symbols == []

    # 2. ORM model ambiguity / uncertain identity + queryset delete + external Django model import
    with tempfile.TemporaryDirectory() as folder:
        src = Path(folder)
        (src / "handlers.py").write_text(
            "from django.contrib.auth.models import User\n\n"
            "def is_enabled(name):\n    return False\n\n"
            "def f1(dynamic_obj, cache):\n"
            "    if is_enabled('DEL_FLAG'):\n"
            "        qs = User.objects.filter(expired=True)\n"
            "        qs.delete()\n"
            "        dynamic_obj.save()\n"
            "        cache.delete('session_key')\n\n"
            "def f2(model_cls):\n"
            "    if is_enabled('OTHER_FLAG'):\n"
            "        model_cls.objects.filter(active=False).delete()\n"
            "        return User.objects.get(id=1)\n",
            encoding="utf-8",
        )
        rep = detect_risks(src)
        pair = _find_pair(rep, "DEL_FLAG", "OTHER_FLAG")
        assert pair is not None
        assert "orm:User" in pair.shared_symbols
        assert pair.risk_level != "HIGH"
        assert pair.multi_flag_context is not None
        uncertain = pair.multi_flag_context.get("uncertain_conditions", [])
        assert any("'.save()'" in msg or (".save()" in msg and "'dynamic_obj'" in msg and "uncertain model identity" in msg) for msg in uncertain), uncertain
        assert any("model_cls" in msg and "uncertain model identity" in msg for msg in uncertain), uncertain
        assert not any("cache.delete" in msg for msg in uncertain), uncertain
        assert any(".save()" in w and "'dynamic_obj'" in w for w in rep.warnings), rep.warnings

        with tempfile.TemporaryDirectory() as out_dir:
            risks_path = save_risks(rep, Path(out_dir) / "risks.json")
            exp_rep = generate_explanations(risks_path=risks_path, results_path=None, project_root=src)
            exp_txt = exp_rep.explanations[0].explanation
            assert "Django ORM" in exp_txt
            assert "uncertain" in exp_txt.lower()
            assert "mixed boolean conditions" not in exp_txt

    # 3. Cross-module Waffle + Celery + ORM preservation check (no false HIGH)
    with tempfile.TemporaryDirectory() as folder:
        src = Path(folder)
        (src / "models.py").write_text(
            "from django.db import models\n"
            "class Ticket(models.Model):\n    pass\n",
            encoding="utf-8",
        )
        (src / "workers.py").write_text(
            "from celery import shared_task\n"
            "from waffle import switch_is_active\n"
            "from waffle.decorators import waffle_flag\n"
            "from models import Ticket\n\n"
            "@shared_task\n"
            "@waffle_flag('ASYNC_TICKET')\n"
            "def close_ticket(tid):\n"
            "    if switch_is_active('ARCHIVE_TICKET'):\n"
            "        Ticket.objects.filter(id=tid).delete()\n",
            encoding="utf-8",
        )
        (src / "views.py").write_text(
            "from waffle import switch_is_active\n"
            "import workers as w\n\n"
            "def submit_view():\n"
            "    if switch_is_active('WEB_CREATE'):\n"
            "        w.close_ticket.delay(1)\n",
            encoding="utf-8",
        )
        wrep = detect_risks(src)
        pair_async = _find_pair(wrep, "ARCHIVE_TICKET", "WEB_CREATE")
        assert pair_async is not None and pair_async.risk_level == "LOW", pair_async
        assert any(
            (ev.details or {}).get("async_dispatch") is True for ev in pair_async.evidence
        ), pair_async

    print("ORM read/write/delete, ambiguity, cross-module ORM, and Waffle/Celery preservation: PASSED.")
    return True


def check_orm_precision_and_hardening():
    # 1. Verified DRF serializer.save() is suppressed, while non-DRF serializer.save() and actual model.save() remain
    with tempfile.TemporaryDirectory() as folder:
        src = Path(folder)
        (src / "models.py").write_text(
            "from django.db import models\n"
            "class Order(models.Model):\n"
            "    def commit_self(self):\n"
            "        self.save()\n",
            encoding="utf-8",
        )
        (src / "views.py").write_text(
            "from rest_framework import serializers, viewsets\n"
            "from waffle import switch_is_active\n"
            "from models import Order\n\n"
            "class OrderSerializer(serializers.ModelSerializer):\n"
            "    pass\n\n"
            "class OrderViewSet(viewsets.ModelViewSet):\n"
            "    def perform_update(self, serializer):\n"
            "        if switch_is_active('DRF_AUDIT') and switch_is_active('DRF_SAVE'):\n"
            "            serializer.save()\n\n"
            "def model_save_flow():\n"
            "    if switch_is_active('MODEL_EDIT'):\n"
            "        obj = Order.objects.get(id=1)\n"
            "        obj.save()\n"
            "    if switch_is_active('MODEL_PURGE'):\n"
            "        Order.objects.filter(old=True).delete()\n\n"
            "def untyped_serializer_flow(serializer, extra):\n"
            "    if switch_is_active('AMBIG_A') or extra:\n"
            "        serializer.save()\n"
            "    if switch_is_active('AMBIG_B'):\n"
            "        extra_step = 1\n",
            encoding="utf-8",
        )
        rep = detect_risks(src)
        drf_pair = _find_pair(rep, "DRF_AUDIT", "DRF_SAVE")
        assert drf_pair is not None
        assert drf_pair.shared_symbols == []
        assert not (
            (drf_pair.multi_flag_context or {}).get("uncertain_conditions")
        ), drf_pair.multi_flag_context

        model_pair = _find_pair(rep, "MODEL_EDIT", "MODEL_PURGE")
        assert model_pair is not None
        assert "orm:Order" in model_pair.shared_symbols
        assert model_pair.risk_score >= 35

        ambig_pair = _find_pair(rep, "AMBIG_A", "AMBIG_B")
        assert ambig_pair is not None
        ambig_notes = (ambig_pair.multi_flag_context or {}).get("uncertain_conditions") or []
        assert any("ORM .save() on 'serializer'" in m for m in ambig_notes), ambig_notes
        assert any("Mixed OR" in m for m in ambig_notes), ambig_notes
        summary = (ambig_pair.multi_flag_context or {}).get("summary") or ""
        assert "mixed boolean" in summary.lower() and "orm model-identity uncertainty" in summary.lower(), summary

        # 2. Mixed boolean + ORM uncertainty explanation mentions both and avoids runtime conflict claims
        with tempfile.TemporaryDirectory() as out_dir:
            risks_path = Path(out_dir) / "risks.json"
            risks_path.write_text(json.dumps(rep.to_dict()), encoding="utf-8")
            exp_rep = generate_explanations(risks_path=risks_path, results_path=None, project_root=src)
            ambig_exp = next(e for e in exp_rep.explanations if e.pair_id == "AMBIG_A+AMBIG_B")
            txt_low = ambig_exp.explanation.lower()
            assert "boolean" in txt_low and "orm" in txt_low and "model identity" in txt_low, ambig_exp.explanation
            assert "confirmed runtime conflict" not in txt_low
            assert ambig_exp.risk_score == ambig_pair.risk_score

    # 3. Conservative get_user_model() direct + aliased + custom user uncertainty + shadowed negative case
    with tempfile.TemporaryDirectory() as folder:
        src = Path(folder)
        (src / "models.py").write_text(
            "from django.contrib.auth.models import AbstractUser\n"
            "class CustomUser(AbstractUser):\n"
            "    pass\n",
            encoding="utf-8",
        )
        (src / "tasks.py").write_text(
            "from django.contrib.auth import get_user_model\n"
            "from django.contrib.auth import get_user_model as current_user_model\n"
            "from waffle import switch_is_active\n"
            "from models import CustomUser\n\n"
            "def user_lifecycle(get_user_model_arg):\n"
            "    User = get_user_model()\n"
            "    Account = current_user_model()\n"
            "    if switch_is_active('USER_CLEANUP'):\n"
            "        User.objects.filter(expired=True).delete()\n"
            "    if switch_is_active('USER_AUDIT'):\n"
            "        Account.objects.filter(active=True)\n"
            "    if switch_is_active('CUSTOM_DIRECT'):\n"
            "        CustomUser.objects.filter(active=False).delete()\n\n"
            "def shadowed_helper(get_user_model):\n"
            "    ShadowUser = get_user_model()\n"
            "    if switch_is_active('SHADOW_A'):\n"
            "        ShadowUser.objects.filter(active=True).delete()\n"
            "    if switch_is_active('SHADOW_B'):\n"
            "        pass\n",
            encoding="utf-8",
        )
        rep = detect_risks(src)
        direct_alias_pair = _find_pair(rep, "USER_AUDIT", "USER_CLEANUP")
        assert direct_alias_pair is not None
        assert "orm:<AUTH_USER_MODEL>" in direct_alias_pair.shared_symbols
        notes = (direct_alias_pair.multi_flag_context or {}).get("uncertain_conditions") or []
        assert any("AUTH_USER_MODEL" in m for m in notes), notes

        # Must NOT fabricate cross-model identity between get_user_model() and CustomUser when AUTH_USER_MODEL isn't static
        cross_pair = _find_pair(rep, "CUSTOM_DIRECT", "USER_CLEANUP")
        assert cross_pair is not None
        assert cross_pair.shared_symbols == [], cross_pair.shared_symbols
        cross_notes = (cross_pair.multi_flag_context or {}).get("uncertain_conditions") or []
        assert any("AUTH_USER_MODEL" in m for m in cross_notes), cross_notes

        # Shadowed parameter get_user_model must NOT resolve to orm:<AUTH_USER_MODEL> or orm:ShadowUser
        shadow_pair = _find_pair(rep, "SHADOW_A", "SHADOW_B")
        assert shadow_pair is not None
        assert shadow_pair.shared_symbols == [], shadow_pair.shared_symbols
        shadow_notes = (shadow_pair.multi_flag_context or {}).get("uncertain_conditions") or []
        assert any("ShadowUser" in m and "uncertain model identity" in m for m in shadow_notes), shadow_notes

    # 4. When settings statically defines AUTH_USER_MODEL = "accounts.CustomUser", concrete identity resolves safely
    with tempfile.TemporaryDirectory() as folder:
        src = Path(folder)
        (src / "settings.py").write_text("AUTH_USER_MODEL = 'accounts.CustomUser'\n", encoding="utf-8")
        (src / "accounts").mkdir()
        (src / "accounts" / "__init__.py").write_text("", encoding="utf-8")
        (src / "accounts" / "models.py").write_text(
            "from django.contrib.auth.models import AbstractUser\n"
            "class CustomUser(AbstractUser):\n"
            "    pass\n",
            encoding="utf-8",
        )
        (src / "tasks.py").write_text(
            "from django.contrib.auth import get_user_model\n"
            "from waffle import switch_is_active\n"
            "from accounts.models import CustomUser\n\n"
            "def verified_flow():\n"
            "    User = get_user_model()\n"
            "    if switch_is_active('V_A'):\n"
            "        User.objects.filter(expired=True).delete()\n"
            "    if switch_is_active('V_B'):\n"
            "        CustomUser.objects.filter(active=True)\n",
            encoding="utf-8",
        )
        rep = detect_risks(src)
        verified_pair = _find_pair(rep, "V_A", "V_B")
        assert verified_pair is not None
        assert "orm:CustomUser" in verified_pair.shared_symbols
        notes = (verified_pair.multi_flag_context or {}).get("uncertain_conditions") or []
        assert not any("AUTH_USER_MODEL" in m for m in notes), notes

    print("DRF filtering, mixed uncertainty explanations, and get_user_model() regressions: PASSED.")
    return True


def check_single_hop_orm_return_propagation():
    """Verify conservative single-hop return propagation in risk detection and negative safety."""
    with tempfile.TemporaryDirectory() as folder:
        src = Path(folder)
        (src / "models.py").write_text(
            "from django.db import models\n"
            "class Order(models.Model):\n"
            "    pass\n"
            "class Invoice(models.Model):\n"
            "    pass\n"
            "class Build(models.Model):\n"
            "    pass\n",
            encoding="utf-8",
        )
        (src / "helpers.py").write_text(
            "from models import Order, Invoice, Build\n\n"
            "def get_orders():\n"
            "    return Order.objects.filter(active=True)\n\n"
            "def get_order():\n"
            "    return Order.objects.get(id=1)\n\n"
            "def get_local_order():\n"
            "    row = Order.objects.create(total=99)\n"
            "    return row\n\n"
            "def prepare_build(ok):\n"
            "    if not ok:\n"
            "        return (None, None)\n"
            "    build = Build.objects.create(status='pending')\n"
            "    return ('sig', build)\n\n"
            "def ambiguous_union(flag):\n"
            "    if flag:\n"
            "        return Order.objects.get(id=1)\n"
            "    return Invoice.objects.get(id=2)\n\n"
            "def middle_wrapper():\n"
            "    return get_order()\n",
            encoding="utf-8",
        )
        (src / "tasks.py").write_text(
            "from celery import shared_task\n"
            "from waffle import switch_is_active\n"
            "from waffle.decorators import waffle_flag\n"
            "from models import Build\n"
            "import helpers as hp\n\n"
            "@shared_task\n"
            "@waffle_flag('ASYNC_BUILD')\n"
            "def async_cleanup():\n"
            "    if switch_is_active('CLEAN_BUILD_DB'):\n"
            "        Build.objects.filter(old=True).delete()\n\n"
            "def workflow(get_order, flag):\n"
            "    from helpers import get_orders as fetch_qs\n"
            "    if switch_is_active('QS_DEL'):\n"
            "        qs = fetch_qs()\n"
            "        qs.delete()\n"
            "    if switch_is_active('INST_SAVE'):\n"
            "        inst = hp.get_order()\n"
            "        inst.save()\n"
            "    if switch_is_active('LOCAL_VAR_SAVE'):\n"
            "        loc = hp.get_local_order()\n"
            "        loc.save()\n"
            "    if switch_is_active('TUPLE_BUILD'):\n"
            "        _sig, bld = hp.prepare_build(flag)\n"
            "        bld.save()\n"
            "    if switch_is_active('BUILD_PURGE'):\n"
            "        Build.objects.filter(old=True).delete()\n"
            "    if switch_is_active('WEB_ASYNC'):\n"
            "        async_cleanup.delay()\n\n"
            "def neg_ambiguous(flag):\n"
            "    if switch_is_active('AMBIG_RET'):\n"
            "        amb = hp.ambiguous_union(flag)\n"
            "        amb.save()\n"
            "    if switch_is_active('AMBIG_OTHER'):\n"
            "        pass\n\n"
            "def neg_shadow(get_order):\n"
            "    if switch_is_active('SHADOW_RET'):\n"
            "        sh = get_order()\n"
            "        sh.save()\n"
            "    if switch_is_active('SHADOW_ORDER_W'):\n"
            "        hp.get_order().save()\n\n"
            "def neg_two_hop():\n"
            "    if switch_is_active('TWO_HOP'):\n"
            "        rec = hp.middle_wrapper()\n"
            "        rec.save()\n"
            "    if switch_is_active('TWO_HOP_ORDER_R'):\n"
            "        Order = hp.get_orders()\n",
            encoding="utf-8",
        )

        rep = detect_risks(src)

        # Positive 1-hop propagations share concrete orm:Order / orm:Build cleanly
        p_qs_inst = _find_pair(rep, "INST_SAVE", "QS_DEL")
        assert p_qs_inst is not None and "orm:Order" in p_qs_inst.shared_symbols, p_qs_inst

        p_qs_loc = _find_pair(rep, "LOCAL_VAR_SAVE", "QS_DEL")
        assert p_qs_loc is not None and "orm:Order" in p_qs_loc.shared_symbols, p_qs_loc

        p_build = _find_pair(rep, "BUILD_PURGE", "TUPLE_BUILD")
        assert p_build is not None and "orm:Build" in p_build.shared_symbols, p_build
        assert not (
            (p_build.multi_flag_context or {}).get("uncertain_conditions")
        ), p_build.multi_flag_context

        # Celery/Waffle preservation check alongside return propagation (async boundary stays LOW)
        p_async = _find_pair(rep, "CLEAN_BUILD_DB", "TUPLE_BUILD")
        assert p_async is not None and p_async.risk_level == "LOW", p_async
        assert any((ev.details or {}).get("async_dispatch") is True for ev in p_async.evidence)

        # Negative bounds: ambiguous union, shadowed callee, and 2-hop recursion remain uncertain
        p_ambig = _find_pair(rep, "AMBIG_OTHER", "AMBIG_RET")
        assert p_ambig is not None and p_ambig.shared_symbols == [], p_ambig
        assert any(
            "'amb'" in m and "uncertain model identity" in m
            for m in ((p_ambig.multi_flag_context or {}).get("uncertain_conditions") or [])
        ), p_ambig.multi_flag_context

        p_shadow = _find_pair(rep, "SHADOW_ORDER_W", "SHADOW_RET")
        assert p_shadow is not None and p_shadow.shared_symbols == [], p_shadow
        assert any(
            "'sh'" in m and "uncertain model identity" in m
            for m in ((p_shadow.multi_flag_context or {}).get("uncertain_conditions") or [])
        ), p_shadow.multi_flag_context

        p_two = _find_pair(rep, "INST_SAVE", "TWO_HOP")
        assert p_two is not None and "orm:Order" in p_two.shared_symbols, p_two
        assert not any(
            "'rec'" in m and "uncertain model identity" in m
            for m in ((p_two.multi_flag_context or {}).get("uncertain_conditions") or [])
        ), p_two.multi_flag_context

    print("single-hop ORM return propagation risk regressions: PASSED.")
    return True


def check_bounded_multi_hop_return_propagation():
    """Verify bounded multi-hop ORM & dict return propagation, branch consumption, cycles, and unconsumed negatives."""
    with tempfile.TemporaryDirectory() as folder:
        src = Path(folder)
        (src / "models.py").write_text(
            "from django.db import models\n"
            "class Order(models.Model):\n"
            "    pass\n",
            encoding="utf-8",
        )
        (src / "mod_a.py").write_text(
            "from models import Order\n\n"
            "CFG_A = {'token': 'ok'}\n\n"
            "def leaf_order():\n"
            "    return Order.objects.get(id=1)\n\n"
            "def pass_order(arg: Order):\n"
            "    return arg\n\n"
            "def set_cfg_token():\n"
            "    if is_enabled('DICT_FLAG_A'):\n"
            "        CFG_A['token'] = None\n\n"
            "def leaf_cfg():\n"
            "    return CFG_A\n\n"
            "def recur_order(n):\n"
            "    if n <= 0:\n"
            "        return Order.objects.get(id=1)\n"
            "    return recur_order(n - 1)\n\n"
            "def cyc_a(cond):\n"
            "    if cond:\n"
            "        return Order.objects.get(id=1)\n"
            "    return cyc_b(cond)\n\n"
            "def cyc_b(cond):\n"
            "    return cyc_a(cond)\n",
            encoding="utf-8",
        )
        (src / "mod_b.py").write_text(
            "import mod_a as ma\n\n"
            "def hop2_order():\n"
            "    res = ma.leaf_order()\n"
            "    return res\n\n"
            "def hop3_order():\n"
            "    return hop2_order()\n\n"
            "def hop4_order():\n"
            "    return hop3_order()\n\n"
            "def hop2_pass(arg):\n"
            "    x = ma.pass_order(arg)\n"
            "    return x\n\n"
            "def hop3_pass(arg):\n"
            "    return hop2_pass(arg)\n\n"
            "def hop2_cfg():\n"
            "    c = ma.leaf_cfg()\n"
            "    return c\n\n"
            "def hop3_cfg():\n"
            "    return hop2_cfg()\n\n"
            "def hop4_cfg():\n"
            "    return hop3_cfg()\n",
            encoding="utf-8",
        )
        (src / "views.py").write_text(
            "from models import Order\n"
            "import mod_a as ma\n"
            "import mod_b as mb\n\n"
            "def orm_flows(cb, arg):\n"
            "    if is_enabled('H1_SAVE'):\n"
            "        o1 = ma.leaf_order()\n"
            "        o1.save()\n"
            "    if is_enabled('H2_SAVE'):\n"
            "        o2 = mb.hop2_order()\n"
            "        o2.save()\n"
            "    if is_enabled('H3_SAVE'):\n"
            "        o3 = mb.hop3_order()\n"
            "        o3.save()\n"
            "    if is_enabled('H4_SAVE'):\n"
            "        o4 = mb.hop4_order()\n"
            "        o4.save()\n"
            "    if is_enabled('REC_SAVE'):\n"
            "        r = ma.recur_order(2)\n"
            "        r.save()\n"
            "    if is_enabled('CYC_SAVE'):\n"
            "        c = ma.cyc_a(True)\n"
            "        c.save()\n"
            "    if is_enabled('DYN_SAVE'):\n"
            "        d = cb()\n"
            "        d.save()\n"
            "    if is_enabled('ORM_PASS_UNUSED'):\n"
            "        _unused_ord = mb.hop3_pass(arg)\n"
            "        return\n\n"
            "def dict_flag_consumer():\n"
            "    cfg = mb.hop3_cfg()\n"
            "    if is_enabled('DICT_FLAG_B'):\n"
            "        if not cfg['token']:\n"
            "            raise RuntimeError('Missing token')\n\n"
            "def dict_unconsumed():\n"
            "    if is_enabled('DICT_UNCONSUMED'):\n"
            "        _unused = mb.hop3_cfg()\n"
            "        return 1\n\n"
            "def dict_over_limit():\n"
            "    cfg4 = mb.hop4_cfg()\n"
            "    if is_enabled('DICT_FLAG_H4'):\n"
            "        if not cfg4['token']:\n"
            "            raise RuntimeError('Missing token')\n",
            encoding="utf-8",
        )

        rep = detect_risks(src)

        # 1, 2, 3, 4: Cross-module 1-hop, 2-hop, and 3-hop ORM return propagation share orm:Order
        for f1, f2 in (("H1_SAVE", "H2_SAVE"), ("H2_SAVE", "H3_SAVE"), ("H1_SAVE", "H3_SAVE")):
            pair = _find_pair(rep, f1, f2)
            assert pair is not None and "orm:Order" in pair.shared_symbols, (f1, f2, pair)
            assert any((ev.details or {}).get("orm_operation") == "save" for ev in pair.evidence), pair
            assert not any(
                v in m
                for m in ((pair.multi_flag_context or {}).get("uncertain_conditions") or [])
                for v in ("'o1'", "'o2'", "'o3'")
            ), pair.multi_flag_context

        # Negative bounds: >3 hops (hop4), recursive, cyclic, and dynamic stay uncertain
        for neg_flag, var in (
            ("H4_SAVE", "'o4'"),
            ("REC_SAVE", "'r'"),
            ("CYC_SAVE", "'c'"),
            ("DYN_SAVE", "'d'"),
        ):
            p_neg = _find_pair(rep, "H1_SAVE", neg_flag)
            assert p_neg is not None, neg_flag
            assert any(
                var in m and "uncertain model identity" in m
                for m in ((p_neg.multi_flag_context or {}).get("uncertain_conditions") or [])
            ), (neg_flag, p_neg.multi_flag_context)
            assert not any(
                (ev.details or {}).get("access_pattern") == "ORM_WRITE_WRITE"
                and (ev.details or {}).get("orm_operation") == "save"
                and neg_flag in ev.summary
                for ev in p_neg.evidence
            ), p_neg.evidence

        # 8 & 9: Local assignment of 3-hop returned dict consumed inside another feature-flag branch
        p_dict = _find_pair(rep, "DICT_FLAG_A", "DICT_FLAG_B")
        assert p_dict is not None and p_dict.risk_level in {"MEDIUM", "HIGH"}, p_dict
        assert "token" in p_dict.shared_symbols, p_dict

        # Negative: returned dict or ORM passthrough not consumed -> no shared_state on 'token' or 'orm:Order'
        p_unused = _find_pair(rep, "DICT_FLAG_A", "DICT_UNCONSUMED")
        assert p_unused is not None and "token" not in p_unused.shared_symbols, p_unused
        assert p_unused.score_breakdown["shared_state"] == 0, p_unused

        p_orm_unused = _find_pair(rep, "H1_SAVE", "ORM_PASS_UNUSED")
        assert p_orm_unused is not None and "orm:Order" not in p_orm_unused.shared_symbols, p_orm_unused

        # Negative bound: 4-hop dict wrapper exceeds max_depth=3 so 'token' origin does not resolve to CFG_A
        p_h4_dict = _find_pair(rep, "DICT_FLAG_A", "DICT_FLAG_H4")
        assert p_h4_dict is not None and "token" not in p_h4_dict.shared_symbols, p_h4_dict

    print("bounded multi-hop return propagation risk regressions: PASSED.")
    return True


def check_django_reverse_relation_risks():
    """Verify conservative Django reverse relations in risk pairs, multi-flag explanations, and negative bounds."""
    with tempfile.TemporaryDirectory() as folder:
        src = Path(folder)
        (src / "models.py").write_text(
            "from django.contrib.auth import get_user_model\n"
            "from django.conf import settings\n"
            "from django.db import models\n\n"
            "class Project(models.Model):\n"
            "    def get_latest_version(self):\n"
            "        return self.versions.filter(active=True).first()\n\n"
            "class Version(models.Model):\n"
            "    project = models.ForeignKey(Project, on_delete=models.CASCADE, related_name='versions')\n\n"
            "class Task(models.Model):\n"
            "    project = models.ForeignKey(Project, on_delete=models.CASCADE)\n\n"
            "class Account(models.Model):\n"
            "    project = models.OneToOneField(Project, on_delete=models.CASCADE, related_name='account')\n\n"
            "class Tag(models.Model):\n"
            "    pass\n\n"
            "class Tagging(models.Model):\n"
            "    tags = models.ManyToManyField(Tag, related_name='taggings')\n\n"
            "class Profile(models.Model):\n"
            "    user = models.OneToOneField(settings.AUTH_USER_MODEL, on_delete=models.CASCADE)\n\n"
            "class Note(models.Model):\n"
            "    project = models.ForeignKey(Project, on_delete=models.CASCADE, related_name='entries')\n\n"
            "class Memo(models.Model):\n"
            "    project = models.ForeignKey(Project, on_delete=models.CASCADE, related_name='entries')\n\n"
            "class AuditLog(models.Model):\n"
            "    project = models.ForeignKey(Project, on_delete=models.CASCADE, related_name='+')\n",
            encoding="utf-8",
        )
        (src / "tasks.py").write_text(
            "from celery import shared_task\n"
            "from waffle import switch_is_active\n"
            "from models import Project\n\n"
            "@shared_task\n"
            "def purge_project_tasks():\n"
            "    if switch_is_active('REL_ASYNC_PURGE'):\n"
            "        p = Project.objects.get(id=1)\n"
            "        p.task_set.all().delete()\n",
            encoding="utf-8",
        )
        (src / "views.py").write_text(
            "from waffle import switch_is_active\n"
            "from django.contrib.auth import get_user_model\n"
            "from models import Project, Version, Task, Account, Profile, Note, Tag, Tagging\n"
            "from tasks import purge_project_tasks\n\n"
            "class CustomObj:\n"
            "    pass\n\n"
            "def flow_version(p_id):\n"
            "    p = Project.objects.get(id=p_id)\n"
            "    if switch_is_active('REL_VER_READ'):\n"
            "        v = p.versions.filter(active=True).first()\n"
            "    if switch_is_active('REL_VER_READ_2'):\n"
            "        v2 = p.versions.all().count()\n"
            "    if switch_is_active('REL_VER_WRITE'):\n"
            "        latest = p.get_latest_version()\n"
            "        latest.save()\n\n"
            "def flow_m2m():\n"
            "    tag = Tag.objects.first()\n"
            "    if switch_is_active('REL_M2M_READ'):\n"
            "        tag.taggings.filter(id=1).first()\n"
            "    if switch_is_active('REL_M2M_DEL'):\n"
            "        Tagging.objects.filter(id=1).delete()\n\n"
            "def flow_account(p_id):\n"
            "    p = Project.objects.get(id=p_id)\n"
            "    if switch_is_active('REL_O2O_SAVE'):\n"
            "        p.account.save()\n"
            "    if switch_is_active('REL_O2O_DEL'):\n"
            "        Account.objects.filter(project_id=p_id).delete()\n\n"
            "def flow_user_profile():\n"
            "    User = get_user_model()\n"
            "    user = User.objects.get(id=1)\n"
            "    if switch_is_active('REL_USER_PROF_SAVE'):\n"
            "        user.profile.save()\n"
            "    if switch_is_active('REL_USER_PROF_DEL'):\n"
            "        Profile.objects.filter(id=1).delete()\n\n"
            "def flow_task_trigger():\n"
            "    if switch_is_active('REL_TASK_TRIGGER'):\n"
            "        purge_project_tasks.delay()\n"
            "    if switch_is_active('REL_TASK_DIRECT'):\n"
            "        Task.objects.filter(id=1).update(done=True)\n\n"
            "def flow_negative(p_id):\n"
            "    p = Project.objects.get(id=p_id)\n"
            "    if switch_is_active('NEG_AMBIG'):\n"
            "        p.entries.delete()\n"
            "    if switch_is_active('NEG_NOTE_R'):\n"
            "        Note.objects.filter(id=1)\n"
            "    if switch_is_active('NEG_UNREL'):\n"
            "        obj = CustomObj()\n"
            "        obj.versions.filter(active=True)\n"
            "        obj.profile.save()\n",
            encoding="utf-8",
        )

        rep = detect_risks(src)

        p_ver = _find_pair(rep, "REL_VER_READ", "REL_VER_WRITE")
        assert p_ver is not None and "orm:Version" in p_ver.shared_symbols, p_ver
        assert p_ver.risk_level != "HIGH", p_ver
        ver_patterns = {ev.details.get("access_pattern") for ev in p_ver.evidence if ev.signal_type == "SHARED_STATE"}
        assert "ORM_WRITE_READ" in ver_patterns, p_ver.evidence
        assert not ((p_ver.multi_flag_context or {}).get("uncertain_conditions")), p_ver.multi_flag_context

        p_ver_rr = _find_pair(rep, "REL_VER_READ", "REL_VER_READ_2")
        assert p_ver_rr is not None and p_ver_rr.risk_level == "LOW" and p_ver_rr.shared_symbols == [], p_ver_rr

        p_m2m = _find_pair(rep, "REL_M2M_DEL", "REL_M2M_READ")
        assert p_m2m is not None and "orm:Tagging" in p_m2m.shared_symbols, p_m2m
        assert {ev.details.get("access_pattern") for ev in p_m2m.evidence if ev.signal_type == "SHARED_STATE"} == {"ORM_WRITE_READ"}

        p_o2o = _find_pair(rep, "REL_O2O_DEL", "REL_O2O_SAVE")
        assert p_o2o is not None and "orm:Account" in p_o2o.shared_symbols, p_o2o
        assert p_o2o.risk_level != "HIGH", p_o2o
        assert {ev.details.get("access_pattern") for ev in p_o2o.evidence if ev.signal_type == "SHARED_STATE"} == {"ORM_WRITE_WRITE"}
        assert not ((p_o2o.multi_flag_context or {}).get("uncertain_conditions")), p_o2o.multi_flag_context

        p_prof = _find_pair(rep, "REL_USER_PROF_DEL", "REL_USER_PROF_SAVE")
        assert p_prof is not None and "orm:Profile" in p_prof.shared_symbols, p_prof
        assert {ev.details.get("access_pattern") for ev in p_prof.evidence if ev.signal_type == "SHARED_STATE"} == {"ORM_WRITE_WRITE"}

        p_async = _find_pair(rep, "REL_ASYNC_PURGE", "REL_TASK_TRIGGER")
        assert p_async is not None and p_async.risk_level == "LOW", p_async
        assert any((ev.details or {}).get("async_dispatch") is True for ev in p_async.evidence), p_async

        p_amb = _find_pair(rep, "NEG_AMBIG", "NEG_NOTE_R")
        assert p_amb is not None and p_amb.shared_symbols == [], p_amb
        assert any(
            "ambiguous Django relation" in msg and "entries" in msg
            for msg in ((p_amb.multi_flag_context or {}).get("uncertain_conditions") or [])
        ), p_amb.multi_flag_context

        p_unrel = _find_pair(rep, "NEG_UNREL", "REL_VER_WRITE")
        assert p_unrel is not None and "orm:Version" not in p_unrel.shared_symbols, p_unrel

    print("Django reverse-relation risk & negative regressions: PASSED.")
    return True


def check_sequential_early_exit_and_caller_guarded_reasoning():
    """Verify sequential early-return/raise precedence and caller-guarded helper reasoning."""
    with tempfile.TemporaryDirectory() as folder:
        src = Path(folder)
        (src / "helpers.py").write_text(
            "from django.db import models\n"
            "from celery import shared_task\n\n"
            "def is_enabled(name):\n"
            "    return False\n\n"
            "class Account(models.Model):\n"
            "    pass\n\n"
            "def helper_write_mode(ctx):\n"
            "    ctx['mode'] = 'guarded_write'\n\n"
            "def shared_order_helper(order):\n"
            "    order['shared_tag'] = 'tagged'\n\n"
            "def delete_account_helper(acc: Account):\n"
            "    acc.delete()\n\n"
            "def helper_check_exc(ctx):\n"
            "    if not ctx.get('mode'):\n"
            "        raise RuntimeError('mode missing in helper')\n\n"
            "@shared_task\n"
            "def async_helper_task(ctx):\n"
            "    ctx['async_key'] = 'from_task'\n\n"
            "def get_dynamic_cb():\n"
            "    return shared_order_helper\n",
            encoding="utf-8",
        )
        (src / "flows.py").write_text(
            "from helpers import (\n"
            "    Account,\n"
            "    is_enabled,\n"
            "    helper_write_mode,\n"
            "    shared_order_helper,\n"
            "    delete_account_helper,\n"
            "    helper_check_exc,\n"
            "    async_helper_task,\n"
            "    get_dynamic_cb,\n"
            ")\n\n"
            "def flow_early_return_skip():\n"
            "    if is_enabled('SKIP_SYNC'):\n"
            "        return None\n"
            "    if is_enabled('NEW_PIPELINE'):\n"
            "        return 'isolated'\n\n"
            "def flow_early_raise_suppress(ctx):\n"
            "    if is_enabled('BLOCK_UNVERIFIED'):\n"
            "        raise PermissionError('blocked')\n"
            "    if is_enabled('ENFORCE_AUDIT'):\n"
            "        ctx['audit'] = True\n\n"
            "def flow_nested_and_polarity(ctx):\n"
            "    if is_enabled('OUTER_GATE'):\n"
            "        if is_enabled('INNER_SKIP'):\n"
            "            return\n"
            "        if is_enabled('INNER_LATER'):\n"
            "            ctx['inner'] = True\n"
            "    if is_enabled('AFTER_OUTER'):\n"
            "        ctx['outer_after'] = True\n\n"
            "def flow_neg_enable_gate(ctx):\n"
            "    if not is_enabled('ENABLE_STAGE'):\n"
            "        return\n"
            "    if is_enabled('STAGE_WORKER'):\n"
            "        ctx['stage'] = 1\n\n"
            "def flow_non_terminating(ctx):\n"
            "    if is_enabled('NON_TERM_A'):\n"
            "        ctx['nt_a'] = 1\n"
            "    if is_enabled('NON_TERM_B'):\n"
            "        ctx['nt_b'] = 2\n\n"
            "def indep_early():\n"
            "    if is_enabled('INDEP_EARLY_A'):\n"
            "        return\n\n"
            "def indep_later():\n"
            "    if is_enabled('INDEP_LATER_B'):\n"
            "        return\n\n"
            "def caller_guarded_cross_mod(ctx, order, acc: Account):\n"
            "    if is_enabled('CALLER_GUARD_A'):\n"
            "        helper_write_mode(ctx)\n"
            "        shared_order_helper(order)\n"
            "        delete_account_helper(acc)\n"
            "    if is_enabled('CALLER_READ_B'):\n"
            "        _m = ctx.get('mode')\n"
            "        _t = order.get('shared_tag')\n"
            "        delete_account_helper(acc)\n\n"
            "def caller_unguarded_pair(ctx, order):\n"
            "    shared_order_helper(order)\n"
            "    if is_enabled('UNGUARDED_B'):\n"
            "        ctx['b_only'] = 1\n"
            "    if is_enabled('UNGUARDED_C'):\n"
            "        ctx['c_only'] = 2\n\n"
            "def caller_dynamic(ctx):\n"
            "    if is_enabled('DYN_CALLER'):\n"
            "        cb = get_dynamic_cb()\n"
            "        cb(ctx)\n"
            "    if is_enabled('DYN_OTHER'):\n"
            "        return ctx.get('shared_tag')\n\n"
            "def caller_async_excl(ctx):\n"
            "    if is_enabled('ASYNC_TRIG'):\n"
            "        async_helper_task.delay(ctx)\n"
            "    if is_enabled('ASYNC_OTHER'):\n"
            "        return ctx.get('async_key')\n\n"
            "def multi_weak_writer(d):\n"
            "    d['k1'] = 'v1'\n"
            "    d['k2'] = 'v2'\n"
            "    d['k3'] = 'v3'\n"
            "    d['k4'] = 'v4'\n\n"
            "def multi_weak_reader(d):\n"
            "    return (d.get('k1'), d.get('k2'), d.get('k3'), d.get('k4'))\n\n"
            "def weak_orch(d):\n"
            "    if is_enabled('WEAK_SRC'):\n"
            "        multi_weak_writer(d)\n"
            "    if is_enabled('WEAK_DST'):\n"
            "        pass\n"
            "    multi_weak_reader(d)\n",
            encoding="utf-8",
        )

        rep = detect_risks(src)

        # 1. Early return suppressing later flag (`SKIP_SYNC` -> `NEW_PIPELINE`) stays LOW (uncertain_precedence, not false HIGH)
        p_skip = _find_pair(rep, "NEW_PIPELINE", "SKIP_SYNC")
        assert p_skip is not None and p_skip.risk_level == "LOW", p_skip
        prec_skip = [ev for ev in p_skip.evidence if ev.signal_type == "CONDITIONAL_PRECEDENCE"]
        assert len(prec_skip) == 1, p_skip.evidence
        assert prec_skip[0].details.get("precedence_kind") == "early_return", prec_skip[0].details
        assert prec_skip[0].details.get("earlier_flag") == "SKIP_SYNC"
        assert prec_skip[0].details.get("later_flag") == "NEW_PIPELINE"

        # 2. Early raise suppressing enforcement flag (`BLOCK_UNVERIFIED` -> `ENFORCE_AUDIT`) -> early_raise, MEDIUM (not HIGH)
        p_raise = _find_pair(rep, "BLOCK_UNVERIFIED", "ENFORCE_AUDIT")
        assert p_raise is not None and p_raise.risk_level == "MEDIUM", p_raise
        prec_raise = [ev for ev in p_raise.evidence if ev.signal_type == "CONDITIONAL_PRECEDENCE"]
        assert len(prec_raise) == 1 and prec_raise[0].details.get("precedence_kind") == "early_raise"

        # 3. Nested early return stays scoped to outer block (suppresses `INNER_LATER`, NOT `AFTER_OUTER`)
        p_nested_in = _find_pair(rep, "INNER_LATER", "INNER_SKIP")
        assert p_nested_in is not None and p_nested_in.risk_level == "LOW", p_nested_in
        prec_in = [ev for ev in p_nested_in.evidence if ev.signal_type == "CONDITIONAL_PRECEDENCE"]
        assert len(prec_in) == 1 and prec_in[0].details.get("outer_guards") == {"OUTER_GATE": True}, prec_in[0].details

        p_nested_out = _find_pair(rep, "AFTER_OUTER", "INNER_SKIP")
        assert p_nested_out is not None
        assert not any(ev.signal_type == "CONDITIONAL_PRECEDENCE" for ev in p_nested_out.evidence), p_nested_out.evidence

        # Negative enabling guard (`if not ENABLE_STAGE: return`) preserves polarity (no false suppression!)
        p_neg_gate = _find_pair(rep, "ENABLE_STAGE", "STAGE_WORKER")
        assert p_neg_gate is not None
        assert not any(ev.signal_type == "CONDITIONAL_PRECEDENCE" for ev in p_neg_gate.evidence), p_neg_gate.evidence

        # 4. Non-terminating branch emits no early-exit CONDITIONAL_PRECEDENCE
        p_nt = _find_pair(rep, "NON_TERM_A", "NON_TERM_B")
        assert p_nt is not None
        assert not any(ev.signal_type == "CONDITIONAL_PRECEDENCE" for ev in p_nt.evidence), p_nt.evidence

        # 5. Two flags in independent functions have 0 score and no evidence
        p_ind = _find_pair(rep, "INDEP_EARLY_A", "INDEP_LATER_B")
        assert p_ind is not None and p_ind.risk_score == 0 and p_ind.evidence == [], p_ind

        # 6 & 8. Cross-module caller-guarded helper write + ORM dual-caller deletion (no false HIGH on ORM)
        p_guard = _find_pair(rep, "CALLER_GUARD_A", "CALLER_READ_B")
        assert p_guard is not None
        assert "mode" in p_guard.shared_symbols or "shared_tag" in p_guard.shared_symbols or "orm:Account" in p_guard.shared_symbols, p_guard
        assert any(
            ev.signal_type == "SHARED_STATE" and ev.details.get("caller_guarded") is True
            for ev in p_guard.evidence
        ), p_guard.evidence
        assert "orm:Account" in p_guard.shared_symbols, p_guard

        # 7. Shared helper guard under CALLER_GUARD_A must NOT leak into UNGUARDED_B + UNGUARDED_C
        p_unguarded = _find_pair(rep, "UNGUARDED_B", "UNGUARDED_C")
        assert p_unguarded is not None and p_unguarded.shared_symbols == [], p_unguarded

        # 9. Dynamic / unresolved callback must not infer shared state
        p_dyn = _find_pair(rep, "DYN_CALLER", "DYN_OTHER")
        assert p_dyn is not None and p_dyn.shared_symbols == [], p_dyn

        # 10. Celery async dispatch excluded from caller-guarded in-process state propagation
        p_async = _find_pair(rep, "ASYNC_OTHER", "ASYNC_TRIG")
        assert p_async is not None and p_async.shared_symbols == [], p_async
        assert not any((ev.details or {}).get("caller_guarded") for ev in p_async.evidence), p_async

        # 10b. Multiple weak WRITE_READ_UNCONDITIONAL keys without exception/write-write never classify HIGH
        p_weak = _find_pair(rep, "WEAK_DST", "WEAK_SRC")
        assert p_weak is not None and p_weak.risk_level != "HIGH", p_weak

    print("sequential early-exit & caller-guarded helper regressions: PASSED.")
    return True


def check_dict_container_identity_and_provenance():
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        (root / "models.py").write_text(
            "from django.db import models\n"
            "\n"
            "class Account(models.Model):\n"
            "    active = models.BooleanField(default=True)\n",
            encoding="utf-8",
        )
        (root / "cfg.py").write_text(
            "SETTINGS = {'mode': 'legacy'}\n",
            encoding="utf-8",
        )
        (root / "alias_writer.py").write_text(
            "from cfg import SETTINGS as shared_settings\n"
            "\n"
            "def apply_alias_setting():\n"
            "    if is_enabled('ALIAS_WRITE'):\n"
            "        shared_settings['mode'] = 'v2'\n"
            "    if is_enabled('ALIAS_LOCAL_SHADOW'):\n"
            "        local_settings = {'mode': 'local'}\n"
            "        return local_settings['mode']\n"
            "    return None\n",
            encoding="utf-8",
        )
        (root / "alias_reader.py").write_text(
            "import cfg\n"
            "\n"
            "def read_alias_setting():\n"
            "    if is_enabled('ALIAS_READ'):\n"
            "        if cfg.SETTINGS.get('mode') == 'v2':\n"
            "            raise RuntimeError('Conflicting alias mode')\n",
            encoding="utf-8",
        )
        (root / "helpers.py").write_text(
            "from models import Account\n"
            "\n"
            "BOT_LOG = []\n"
            "\n"
            "def shared_bot():\n"
            "    BOT_LOG.append('bot')\n"
            "    return 'bot'\n"
            "\n"
            "def publish_account_deletion(account: Account):\n"
            "    BOT_LOG.append(account)\n"
            "    return account\n"
            "\n"
            "def delete_account_pipeline(account: Account):\n"
            "    publish_account_deletion(account)\n"
            "    account.delete()\n"
            "\n"
            "def mutate_shared_dict(ctx):\n"
            "    ctx['token'] = None\n"
            "\n"
            "def read_shared_dict(ctx):\n"
            "    if not ctx['token']:\n"
            "        raise RuntimeError('Missing shared token')\n",
            encoding="utf-8",
        )
        (root / "workflows.py").write_text(
            "from models import Account\n"
            "from helpers import (\n"
            "    shared_bot,\n"
            "    delete_account_pipeline,\n"
            "    mutate_shared_dict,\n"
            "    read_shared_dict,\n"
            ")\n"
            "\n"
            "# 1. Same dict object across functions\n"
            "def shared_orchestrator():\n"
            "    ctx = {'token': 'init'}\n"
            "    if is_enabled('SAME_DICT_WRITE'):\n"
            "        mutate_shared_dict(ctx)\n"
            "    if is_enabled('SAME_DICT_READ'):\n"
            "        read_shared_dict(ctx)\n"
            "\n"
            "# 2. Different dicts sharing key names across structurally connected paths\n"
            "def unrelated_classifier(question):\n"
            "    _bot = shared_bot()\n"
            "    if is_enabled('DICT_COLLISION_A'):\n"
            "        payload = {'product': 'firefox', 'action': 'tag'}\n"
            "        return {'spam_result': payload, 'action': 'keep'}\n"
            "    return {}\n"
            "\n"
            "def unrelated_view(ticket):\n"
            "    _bot = shared_bot()\n"
            "    if is_enabled('DICT_COLLISION_B'):\n"
            "        data = {'product': 'all'}\n"
            "        return ticket.get('action') or data.get('product')\n"
            "    return None\n"
            "\n"
            "# 3 & 4. Shared ORM model identity under guarded helpers vs unguarded invocation\n"
            "def cleanup_job(acc_id):\n"
            "    acc = Account.objects.get(id=acc_id)\n"
            "    if is_enabled('ORM_GUARD_A'):\n"
            "        delete_account_pipeline(acc)\n"
            "\n"
            "def webhook_job(acc_id):\n"
            "    acc = Account.objects.get(id=acc_id)\n"
            "    if is_enabled('ORM_GUARD_B'):\n"
            "        delete_account_pipeline(acc)\n"
            "\n"
            "def unguarded_caller(acc_id):\n"
            "    acc = Account.objects.get(id=acc_id)\n"
            "    if is_enabled('ORM_UNGUARDED'):\n"
            "        return acc\n"
            "    delete_account_pipeline(acc)\n"
            "    return acc\n",
            encoding="utf-8",
        )

        report = detect_risks(root)
        risks_path = root / "risks.json"
        save_risks(report, risks_path)
        expl_report = generate_explanations(risks_path, project_root=root).to_dict()
        expl_by_pair = {e["pair_id"]: e for e in expl_report["explanations"]}

        # 1. Same dict object across functions -> HIGH with confirmed shared state
        p_same = _find_pair(report, "SAME_DICT_WRITE", "SAME_DICT_READ")
        assert p_same is not None and p_same.risk_level in {"MEDIUM", "HIGH"}, p_same
        assert "token" in p_same.shared_symbols, p_same

        # 2. Different dicts sharing keys -> LOW, preserves SHARED_FUNCTION, adds low-confidence note
        p_diff = _find_pair(report, "DICT_COLLISION_A", "DICT_COLLISION_B")
        assert p_diff is not None and p_diff.risk_level == "LOW", p_diff
        assert p_diff.shared_symbols == [], p_diff
        assert any(ev.signal_type == "SHARED_FUNCTION" for ev in p_diff.evidence), p_diff
        assert not any(ev.signal_type == "SHARED_STATE" for ev in p_diff.evidence), p_diff
        notes = (p_diff.multi_flag_context or {}).get("uncertain_conditions") or []
        assert any("container identity" in n and "product" in n for n in notes), p_diff.multi_flag_context
        diff_expl = expl_by_pair[p_diff.pair_id]["explanation"]
        assert "shared dictionary object" in diff_expl.lower(), diff_expl

        # 3 & 4. Guarded ORM helpers preserve MEDIUM; unguarded caller stays LOW vs ORM_GUARD_A?
        p_orm = _find_pair(report, "ORM_GUARD_A", "ORM_GUARD_B")
        assert p_orm is not None and p_orm.risk_level == "MEDIUM", p_orm
        assert "orm:Account" in p_orm.shared_symbols, p_orm

        p_ung = _find_pair(report, "ORM_GUARD_A", "ORM_UNGUARDED")
        assert p_ung is not None and p_ung.risk_level == "LOW", p_ung
        assert not any(
            (ev.details or {}).get("access_pattern") in {"ORM_WRITE_WRITE", "ORM_WRITE_READ"}
            for ev in p_ung.evidence
        ), p_ung.evidence

        # 5. Cross-module module-var dict aliasing connects, shadowed local dict does not
        p_alias = _find_pair(report, "ALIAS_WRITE", "ALIAS_READ")
        assert p_alias is not None and p_alias.risk_level in {"MEDIUM", "HIGH"}, p_alias
        assert "mode" in p_alias.shared_symbols, p_alias

        p_shadow = _find_pair(report, "ALIAS_LOCAL_SHADOW", "ALIAS_READ")
        assert p_shadow is not None and p_shadow.risk_level == "LOW", p_shadow
        assert p_shadow.shared_symbols == [], p_shadow

    print("dictionary container identity & provenance regressions: PASSED.")
    return True


def check_orm_false_attribution_and_orchestrator_precision():
    """Verify mutually exclusive if/elif prologue suppression and accurate orchestrator attribution."""
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        (root / "models.py").write_text(
            "from django.db import models\n"
            "\n"
            "class Question(models.Model):\n"
            "    is_spam = models.BooleanField(default=False)\n"
            "\n"
            "    def mark_as_spam(self):\n"
            "        self.is_spam = True\n"
            "        self.save()\n"
            "\n"
            "class Ticket(models.Model):\n"
            "    status = models.CharField(max_length=20)\n",
            encoding="utf-8",
        )
        (root / "bot.py").write_text(
            "def get_sumo_bot():\n"
            "    return 'sumo_bot'\n"
            "\n"
            "def flag_question(question, by_user=None):\n"
            "    return question.id\n",
            encoding="utf-8",
        )
        (root / "handlers.py").write_text(
            "from models import Question\n"
            "from bot import get_sumo_bot\n"
            "\n"
            "def process_classification_result(question: Question):\n"
            "    _bot = get_sumo_bot()\n"
            "    question.mark_as_spam()\n",
            encoding="utf-8",
        )
        (root / "tasks.py").write_text(
            "from models import Question\n"
            "from bot import get_sumo_bot, flag_question\n"
            "from handlers import process_classification_result\n"
            "\n"
            "def question_classifier(question_id):\n"
            "    question = Question.objects.get(id=question_id)\n"
            "    if is_enabled('PRIMARY_CLASSIFIER'):\n"
            "        process_classification_result(question)\n"
            "    elif is_enabled('FALLBACK_AUTOFLAG'):\n"
            "        flag_question(question, by_user=get_sumo_bot())\n"
            "\n"
            "def moderation_queue():\n"
            "    if not is_enabled('PRIMARY_CLASSIFIER'):\n"
            "        return\n"
            "    question = Question.objects.get(id=1)\n"
            "    process_classification_result(question)\n"
            "\n"
            "def unrelated_ticket_handler(ticket):\n"
            "    _bot = get_sumo_bot()\n"
            "    return ticket\n"
            "\n"
            "# Positive independent if-branch orchestrator\n"
            "def run_first():\n"
            "    if is_enabled('ORCH_A'):\n"
            "        return 1\n"
            "    return 0\n"
            "\n"
            "def run_second():\n"
            "    if is_enabled('ORCH_B'):\n"
            "        return 2\n"
            "    return 0\n"
            "\n"
            "def real_orchestrator():\n"
            "    run_first()\n"
            "    run_second()\n",
            encoding="utf-8",
        )

        report = detect_risks(root)

        # Negative 1 & 2: Mutually exclusive if/elif prologue QuerySet get must not trigger
        # ORM_WRITE_READ_UNCONDITIONAL, and unrelated get_sumo_bot() caller must not be a shared_orchestrator.
        p_mut = _find_pair(report, "PRIMARY_CLASSIFIER", "FALLBACK_AUTOFLAG")
        assert p_mut is not None and p_mut.risk_level == "LOW", p_mut
        assert p_mut.shared_symbols == [], p_mut
        assert not any(ev.signal_type == "SHARED_STATE" for ev in p_mut.evidence), p_mut.evidence
        assert not any(
            ev.function_name == "unrelated_ticket_handler"
            and (ev.details or {}).get("relationship") == "shared_orchestrator"
            for ev in p_mut.evidence
        ), p_mut.evidence
        assert any(ev.signal_type == "CONDITIONAL_PRECEDENCE" for ev in p_mut.evidence), p_mut.evidence

        # Positive: genuine orchestrator still recognized cleanly
        p_orch = _find_pair(report, "ORCH_A", "ORCH_B")
        assert p_orch is not None
        assert any(
            ev.function_name == "real_orchestrator"
            and (ev.details or {}).get("relationship") == "shared_orchestrator"
            for ev in p_orch.evidence
        ), p_orch.evidence

    print("ORM false attribution & orchestrator precision regressions: PASSED.")
    return True


def check_mutually_exclusive_branch_precision():
    """Verify mutually exclusive branches avoid spurious risk points while preserving true conflicts."""
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        (root / "models.py").write_text(
            "from django.db import models\n"
            "\n"
            "class Question(models.Model):\n"
            "    is_spam = models.BooleanField(default=False)\n"
            "\n"
            "    def mark_as_spam(self):\n"
            "        self.is_spam = True\n"
            "        self.save()\n",
            encoding="utf-8",
        )
        (root / "helpers.py").write_text(
            "SHARED_STATE = {'rate': 1}\n"
            "SEP_STATE = {'mode': 'old'}\n"
            "\n"
            "def leaf_a():\n"
            "    return 'a'\n"
            "\n"
            "def leaf_b():\n"
            "    return 'b'\n"
            "\n"
            "def sumo_bot():\n"
            "    SHARED_STATE.get('rate')\n"
            "    return 'bot'\n"
            "\n"
            "def flag_q(question, by_user=None):\n"
            "    return question.id\n"
            "\n"
            "def classify_q(question):\n"
            "    _ = sumo_bot()\n"
            "    question.mark_as_spam()\n",
            encoding="utf-8",
        )
        (root / "flows.py").write_text(
            "from models import Question\n"
            "from helpers import SHARED_STATE, SEP_STATE, leaf_a, leaf_b, sumo_bot, flag_q, classify_q\n"
            "\n"
            "# 1. Simple if/elif exclusivity\n"
            "def simple_elif():\n"
            "    if is_enabled('SIMP_A'):\n"
            "        return leaf_a()\n"
            "    elif is_enabled('SIMP_B'):\n"
            "        return leaf_b()\n"
            "    return None\n"
            "\n"
            "# 2. Nested if/elif exclusivity\n"
            "def nested_elif():\n"
            "    if is_enabled('GATE_OUTER'):\n"
            "        if is_enabled('NEST_A'):\n"
            "            return leaf_a()\n"
            "        elif is_enabled('NEST_B'):\n"
            "            return leaf_b()\n"
            "    return None\n"
            "\n"
            "# 3. If/else with negated flag\n"
            "def negated_else():\n"
            "    if not is_enabled('NEG_A'):\n"
            "        if is_enabled('NEG_B'):\n"
            "            return leaf_b()\n"
            "    else:\n"
            "        return leaf_a()\n"
            "    return None\n"
            "\n"
            "# 4. Same function with independent flag interactions elsewhere\n"
            "def mixed_same_and_elsewhere():\n"
            "    if is_enabled('MIX_A'):\n"
            "        leaf_a()\n"
            "    elif is_enabled('MIX_B'):\n"
            "        leaf_b()\n"
            "\n"
            "def mixed_independent():\n"
            "    if is_enabled('MIX_A'):\n"
            "        leaf_a()\n"
            "    if is_enabled('MIX_B'):\n"
            "        leaf_b()\n"
            "\n"
            "# 5. Shared state outside exclusive branches\n"
            "def shared_outside():\n"
            "    if is_enabled('OUT_A'):\n"
            "        leaf_a()\n"
            "    elif is_enabled('OUT_B'):\n"
            "        leaf_b()\n"
            "    if is_enabled('OUT_A'):\n"
            "        SHARED_STATE['rate'] = None\n"
            "    if is_enabled('OUT_B'):\n"
            "        if not SHARED_STATE['rate']:\n"
            "            raise ValueError('rate missing')\n"
            "\n"
            "# 6. Separate function invocations (must NOT assume global exclusivity)\n"
            "def sep_task_one():\n"
            "    if is_enabled('SEP_A'):\n"
            "        SEP_STATE['mode'] = None\n"
            "    elif is_enabled('SEP_B'):\n"
            "        return SEP_STATE.get('mode')\n"
            "\n"
            "def sep_task_two():\n"
            "    if is_enabled('SEP_B'):\n"
            "        if not SEP_STATE['mode']:\n"
            "            raise RuntimeError('sep mode missing')\n"
            "\n"
            "# 7. Early-return precedence (benign vs harmful enforcement suppression)\n"
            "def benign_early_ret():\n"
            "    if is_enabled('EARLY_SKIP'):\n"
            "        return leaf_a()\n"
            "    if is_enabled('EARLY_NEXT'):\n"
            "        return leaf_b()\n"
            "    return None\n"
            "\n"
            "def harmful_early_ret():\n"
            "    if is_enabled('BYPASS_FAST'):\n"
            "        return leaf_a()\n"
            "    if is_enabled('ENFORCE_REVIEW'):\n"
            "        return leaf_b()\n"
            "    return None\n"
            "\n"
            "# 8. Multi-flag conditions\n"
            "def multi_flag_branches():\n"
            "    if is_enabled('MULTI_A') and is_enabled('MULTI_B'):\n"
            "        leaf_a()\n"
            "    elif is_enabled('MULTI_C'):\n"
            "        leaf_b()\n"
            "\n"
            "def multi_flag_exclusive():\n"
            "    if is_enabled('TRI_A') and is_enabled('TRI_B'):\n"
            "        leaf_a()\n"
            "    if not is_enabled('TRI_A'):\n"
            "        if is_enabled('TRI_C'):\n"
            "            leaf_b()\n"
            "\n"
            "# 10. Kitsune-like question_classifier pattern\n"
            "def kitsune_like_classifier(qid):\n"
            "    q = Question.objects.get(id=qid)\n"
            "    if is_enabled('KC_PRIMARY'):\n"
            "        classify_q(q)\n"
            "    elif is_enabled('KC_FALLBACK'):\n"
            "        flag_q(q, by_user=sumo_bot())\n"
            "\n"
            "def kitsune_like_queue(q: Question):\n"
            "    if not is_enabled('KC_PRIMARY'):\n"
            "        return\n"
            "    classify_q(q)\n",
            encoding="utf-8",
        )

        report = detect_risks(root)
        risks_path = root / "risks.json"
        save_risks(report, risks_path)
        expl_by_pair = {
            e["pair_id"]: e
            for e in generate_explanations(risks_path, project_root=root).to_dict()["explanations"]
        }

        # 1. Simple if/elif
        p1 = _find_pair(report, "SIMP_A", "SIMP_B")
        assert p1 is not None and p1.risk_level == "LOW", p1
        assert p1.score_breakdown["conditional_path"] == 0, p1.score_breakdown
        assert any(ev.signal_type == "SHARED_FUNCTION" for ev in p1.evidence), p1.evidence
        assert any(
            ev.signal_type == "CONDITIONAL_PRECEDENCE"
            and (ev.details or {}).get("precedence_kind") == "if_elif"
            for ev in p1.evidence
        ), p1.evidence
        assert "mutually exclusive" in expl_by_pair[p1.pair_id]["explanation"].lower()
        assert "cannot execute together" in expl_by_pair[p1.pair_id]["explanation"].lower()

        # 2. Nested if/elif
        p2 = _find_pair(report, "NEST_A", "NEST_B")
        assert p2 is not None and p2.risk_level == "LOW", p2
        assert p2.score_breakdown["conditional_path"] == 0, p2.score_breakdown
        assert any(
            ev.signal_type == "CONDITIONAL_PRECEDENCE"
            and (ev.details or {}).get("outer_guards") == {"GATE_OUTER": True}
            for ev in p2.evidence
        ), p2.evidence

        # 3. If/else with negated flag
        p3 = _find_pair(report, "NEG_A", "NEG_B")
        assert p3 is not None and p3.risk_level == "LOW", p3
        assert p3.score_breakdown["conditional_path"] == 0, p3.score_breakdown
        assert p3.shared_symbols == [], p3
        assert any(
            ev.signal_type == "CONDITIONAL_PRECEDENCE"
            and (ev.details or {}).get("precedence_kind") == "if_else"
            for ev in p3.evidence
        ), p3.evidence

        # 4. Same function + independent interaction elsewhere
        p4 = _find_pair(report, "MIX_A", "MIX_B")
        assert p4 is not None and p4.score_breakdown["conditional_path"] == 10, p4

        # 5. Shared state outside exclusive branches preserved
        p5 = _find_pair(report, "OUT_A", "OUT_B")
        assert p5 is not None and p5.risk_level == "HIGH", p5
        assert "rate" in p5.shared_symbols, p5

        # 6. Separate function invocations preserve cross-task conflict
        p6 = _find_pair(report, "SEP_A", "SEP_B")
        assert p6 is not None and p6.risk_level in {"MEDIUM", "HIGH"}, p6
        assert "mode" in p6.shared_symbols, p6

        # 7. Benign early return stays LOW without intra-fn conditional points; harmful stays MEDIUM
        p7a = _find_pair(report, "EARLY_SKIP", "EARLY_NEXT")
        assert p7a is not None and p7a.risk_level == "LOW", p7a
        assert p7a.score_breakdown["conditional_path"] == 0, p7a
        assert any(ev.signal_type == "CONDITIONAL_PRECEDENCE" for ev in p7a.evidence), p7a.evidence

        p7b = _find_pair(report, "BYPASS_FAST", "ENFORCE_REVIEW")
        assert p7b is not None and p7b.risk_level == "MEDIUM", p7b

        # 8. Multi-flag: (MULTI_A and MULTI_B) vs MULTI_C can run together when MULTI_B=False,
        # while (TRI_A) vs (not TRI_A and TRI_C) is mutually exclusive
        p8_and = _find_pair(report, "MULTI_A", "MULTI_B")
        assert p8_and is not None and p8_and.score_breakdown["conditional_path"] == 10, p8_and
        p8_or = _find_pair(report, "MULTI_A", "MULTI_C")
        assert p8_or is not None and p8_or.score_breakdown["conditional_path"] == 10, p8_or
        p8_excl = _find_pair(report, "TRI_A", "TRI_C")
        assert p8_excl is not None and p8_excl.score_breakdown["conditional_path"] == 0, p8_excl

        # 10. Kitsune-like pattern
        p10 = _find_pair(report, "KC_PRIMARY", "KC_FALLBACK")
        assert p10 is not None and p10.risk_level == "LOW", p10
        assert p10.risk_score == 15, p10
        assert p10.shared_symbols == [], p10
        assert p10.score_breakdown == {
            "shared_function": 15,
            "shared_state": 0,
            "conditional_path": 0,
            "exception_path": 0,
        }, p10.score_breakdown
        assert "mutually exclusive" in expl_by_pair[p10.pair_id]["explanation"].lower()

    print("mutually exclusive branch precision regressions: PASSED.")
    return True


def check_pure_utility_dependency_precision():
    """Verify demonstrably pure utilities do not inflate SHARED_FUNCTION while preserving real interactions."""
    from app.dependencies.analyzer import build_graph

    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        (root / "utils_mod.py").write_text(
            "def normalize_label(value):\n"
            "    return str(value).strip()\n"
            "\n"
            "def wrap_pure(value):\n"
            "    return normalize_label(value)\n",
            encoding="utf-8",
        )
        (root / "helpers.py").write_text(
            "MUTABLE_LOG = []\n"
            "\n"
            "def format_response(data):\n"
            "    return str(data)\n"
            "\n"
            "def mutable_helper(ctx, item):\n"
            "    MUTABLE_LOG.append(item)\n"
            "    ctx['item'] = item\n"
            "\n"
            "def guard_or_fail(val):\n"
            "    if not val:\n"
            "        raise ValueError('empty value')\n"
            "    return val\n"
            "\n"
            "def dynamic_dispatch(cb, val):\n"
            "    return cb(val)\n"
            "\n"
            "def write_cfg(cfg):\n"
            "    cfg['token'] = None\n"
            "\n"
            "def read_cfg(cfg):\n"
            "    if not cfg['token']:\n"
            "        raise RuntimeError('token missing')\n",
            encoding="utf-8",
        )
        (root / "tasks.py").write_text(
            "from celery import shared_task\n"
            "from utils_mod import normalize_label, wrap_pure\n"
            "import utils_mod as um\n"
            "from helpers import (\n"
            "    format_response,\n"
            "    mutable_helper,\n"
            "    guard_or_fail,\n"
            "    dynamic_dispatch,\n"
            "    write_cfg,\n"
            "    read_cfg,\n"
            ")\n"
            "\n"
            "# 1. Shared pure helper only\n"
            "def process_payment():\n"
            "    if is_enabled('PURE_PAY'):\n"
            "        return format_response('payment')\n"
            "    return ''\n"
            "\n"
            "def process_search():\n"
            "    if is_enabled('PURE_SEARCH'):\n"
            "        return format_response('search')\n"
            "    return ''\n"
            "\n"
            "# 2. Shared mutable helper\n"
            "def mut_a(ctx):\n"
            "    if is_enabled('MUT_A'):\n"
            "        mutable_helper(ctx, 'a')\n"
            "\n"
            "def mut_b(ctx):\n"
            "    if is_enabled('MUT_B'):\n"
            "        mutable_helper(ctx, 'b')\n"
            "\n"
            "# 3. Shared helper with exceptions\n"
            "def exc_a():\n"
            "    if is_enabled('EXC_A'):\n"
            "        return guard_or_fail('ok')\n"
            "    return ''\n"
            "\n"
            "def exc_b():\n"
            "    if is_enabled('EXC_B'):\n"
            "        return guard_or_fail('')\n"
            "    return ''\n"
            "\n"
            "# 4. Cross-module pure helper (direct + transitive)\n"
            "def cm_a():\n"
            "    if is_enabled('CM_PURE_A'):\n"
            "        return normalize_label('alpha')\n"
            "    return ''\n"
            "\n"
            "def cm_b():\n"
            "    if is_enabled('CM_PURE_B'):\n"
            "        return wrap_pure('beta') + um.normalize_label('gamma')\n"
            "    return ''\n"
            "\n"
            "# 5. Unknown/dynamic helper\n"
            "def dyn_a(cb):\n"
            "    if is_enabled('DYN_A'):\n"
            "        return dynamic_dispatch(cb, 1)\n"
            "\n"
            "def dyn_b(cb):\n"
            "    if is_enabled('DYN_B'):\n"
            "        return dynamic_dispatch(cb, 2)\n"
            "\n"
            "# 6. Caller-guarded state mutation alongside pure helper\n"
            "def cg_pipeline():\n"
            "    cfg = {'token': 'ok'}\n"
            "    if is_enabled('CG_WRITE'):\n"
            "        format_response('w')\n"
            "        write_cfg(cfg)\n"
            "    if is_enabled('CG_READ'):\n"
            "        format_response('r')\n"
            "        read_cfg(cfg)\n"
            "\n"
            "# Meaningful shared orchestrator wrapping pure helpers' callers\n"
            "def pay_search_orchestrator():\n"
            "    process_payment()\n"
            "    process_search()\n"
            "\n"
            "# 7. Celery async dispatch alongside pure helper\n"
            "@shared_task\n"
            "def celery_worker_task():\n"
            "    if is_enabled('CEL_WORKER'):\n"
            "        return format_response('worker')\n"
            "\n"
            "def celery_trigger():\n"
            "    if is_enabled('CEL_TRIGGER'):\n"
            "        format_response('trigger')\n"
            "        celery_worker_task.delay()\n",
            encoding="utf-8",
        )

        graph = build_graph(root)
        # Preserve graph call edges to pure helper
        assert graph.has_edge("function:tasks.py:process_payment", "function:helpers.py:format_response")
        assert graph.has_edge("function:tasks.py:process_search", "function:helpers.py:format_response")
        assert graph.has_edge("function:tasks.py:cm_a", "function:utils_mod.py:normalize_label")

        report = detect_risks(root, precomputed_graph=graph)

        # 1. Pure-only overlap: orchestrator above keeps +10, format_response itself gives 0;
        # wait: verify directly via separate root without orchestrator AND here check format_response absent!
        p_pure = _find_pair(report, "PURE_PAY", "PURE_SEARCH")
        assert p_pure is not None and p_pure.risk_level == "LOW", p_pure
        assert not any(
            ev.function_name == "format_response" and ev.signal_type == "SHARED_FUNCTION"
            for ev in p_pure.evidence
        ), p_pure.evidence
        assert "format_response" not in p_pure.affected_functions, p_pure.affected_functions
        # Meaningful shared orchestrator preserved!
        assert any(
            ev.function_name == "pay_search_orchestrator"
            and (ev.details or {}).get("relationship") == "shared_orchestrator"
            for ev in p_pure.evidence
        ), p_pure.evidence

        # 2. Shared mutable helper preserved
        p_mut = _find_pair(report, "MUT_A", "MUT_B")
        assert p_mut is not None and p_mut.score_breakdown["shared_function"] >= 10, p_mut
        assert any(ev.function_name == "mutable_helper" for ev in p_mut.evidence), p_mut.evidence

        # 3. Shared helper with exceptions preserved (disqualified by raise, not treated as pure)
        p_exc = _find_pair(report, "EXC_A", "EXC_B")
        assert p_exc is not None and p_exc.score_breakdown["shared_function"] >= 10, p_exc
        assert any(ev.function_name == "guard_or_fail" for ev in p_exc.evidence), p_exc.evidence

        # 4. Cross-module pure helper yields 0 risk score & no SHARED_FUNCTION evidence
        p_cm = _find_pair(report, "CM_PURE_A", "CM_PURE_B")
        assert p_cm is not None and p_cm.risk_score == 0 and p_cm.evidence == [], p_cm

        # 5. Unknown/dynamic helper preserved
        p_dyn = _find_pair(report, "DYN_A", "DYN_B")
        assert p_dyn is not None and p_dyn.score_breakdown["shared_function"] >= 10, p_dyn
        assert any(ev.function_name == "dynamic_dispatch" for ev in p_dyn.evidence), p_dyn.evidence

        # 6. Caller-guarded state mutation preserved (HIGH/MEDIUM), format_response excluded
        p_cg = _find_pair(report, "CG_WRITE", "CG_READ")
        assert p_cg is not None and p_cg.risk_level in {"MEDIUM", "HIGH"}, p_cg
        assert "token" in p_cg.shared_symbols, p_cg

        # 7. Celery async dispatch still detected even when both touch format_response
        p_cel = _find_pair(report, "CEL_TRIGGER", "CEL_WORKER")
        assert p_cel is not None and p_cel.risk_level == "LOW", p_cel
        assert any(
            ev.signal_type == "SHARED_FUNCTION"
            and (ev.details or {}).get("relationship") == "async_task_dispatch"
            and (ev.details or {}).get("async_dispatch") is True
            for ev in p_cel.evidence
        ), p_cel.evidence

    # Minimal standalone 2-flag snippet with zero orchestrators scores 0
    with tempfile.TemporaryDirectory() as td:
        sroot = Path(td)
        (sroot / "app.py").write_text(
            "def format_response(data):\n"
            "    return str(data)\n"
            "\n"
            "def process_payment():\n"
            "    if is_enabled('NEW_PAYMENT'):\n"
            "        format_response('payment')\n"
            "\n"
            "def process_search():\n"
            "    if is_enabled('NEW_SEARCH'):\n"
            "        format_response('search')\n",
            encoding="utf-8",
        )
        sg = build_graph(sroot)
        assert sg.has_edge("function:app.py:process_payment", "function:app.py:format_response")
        assert sg.has_edge("function:app.py:process_search", "function:app.py:format_response")
        srep = detect_risks(sroot, precomputed_graph=sg)
        spair = _find_pair(srep, "NEW_PAYMENT", "NEW_SEARCH")
        assert spair is not None and spair.risk_score == 0 and spair.score_breakdown["shared_function"] == 0, spair

    print("pure utility dependency precision regressions: PASSED.")
    return True


def check_django_manager_and_inheritance_precision():
    """Verify Django custom managers, MRO inheritance, overrides, dynamic/unresolved fallbacks, and multi-hop ORM."""
    with tempfile.TemporaryDirectory() as folder:
        src = Path(folder)
        (src / "managers.py").write_text(
            "from django.db import models\n\n"
            "SHARED_SIDE_LOG = []\n\n"
            "def dyn_mgr():\n"
            "    return object()\n\n"
            "class BaseOrderManager(models.Manager):\n"
            "    def active(self):\n"
            "        return self.filter(active=True)\n\n"
            "    def cleanup_stale(self):\n"
            "        return self.filter(stale=True).delete()\n\n"
            "    def mode_action(self):\n"
            "        return self.filter(old=True).delete()\n\n"
            "class ChildOrderManager(BaseOrderManager):\n"
            "    def mode_action(self):\n"
            "        return self.filter(fresh=True)\n\n"
            "    def audit_side_effect(self):\n"
            "        SHARED_SIDE_LOG.append('mgr')\n"
            "        if len(SHARED_SIDE_LOG) > 0:\n"
            "            raise RuntimeError('mgr audit')\n",
            encoding="utf-8",
        )
        (src / "base_models.py").write_text(
            "from django.db import models\n"
            "from managers import ChildOrderManager\n\n"
            "class Account(models.Model):\n"
            "    pass\n\n"
            "class AbstractStampedOrder(models.Model):\n"
            "    account = models.ForeignKey(Account, on_delete=models.CASCADE, related_name='orders')\n"
            "    objects = ChildOrderManager()\n\n"
            "    class Meta:\n"
            "        abstract = True\n",
            encoding="utf-8",
        )
        (src / "app_models.py").write_text(
            "from django.db import models\n"
            "from external_lib import ExternalBase\n"
            "from managers import dyn_mgr\n"
            "from base_models import Account, AbstractStampedOrder\n\n"
            "class Order(AbstractStampedOrder):\n"
            "    pass\n\n"
            "class DynOrder(models.Model):\n"
            "    objects = dyn_mgr()\n\n"
            "class BaseHandler:\n"
            "    def execute(self, cfg):\n"
            "        cfg['mode'] = None\n\n"
            "    def base_only(self, cfg):\n"
            "        cfg['base_key'] = None\n\n"
            "class LeftMixin(BaseHandler):\n"
            "    def execute(self, cfg):\n"
            "        cfg['left_key'] = None\n\n"
            "class RightMixin(BaseHandler):\n"
            "    def execute(self, cfg):\n"
            "        cfg['right_key'] = 'safe'\n\n"
            "    def right_only(self, cfg):\n"
            "        if not cfg['left_key']:\n"
            "            raise RuntimeError('left_key missing')\n\n"
            "class DiamondHandler(LeftMixin, RightMixin):\n"
            "    pass\n\n"
            "class ChildOverride(BaseHandler):\n"
            "    def execute(self, cfg):\n"
            "        cfg['child_safe'] = 'ok'\n\n"
            "class UnresolvedSub(ExternalBase, BaseHandler):\n"
            "    pass\n",
            encoding="utf-8",
        )
        (src / "flows.py").write_text(
            "from base_models import Account\n"
            "from app_models import (\n"
            "    Order, DynOrder,\n"
            "    DiamondHandler, ChildOverride, UnresolvedSub,\n"
            ")\n\n"
            "MRO_CFG = {'mode': 'x', 'left_key': 'ok', 'right_key': 'ok', 'base_key': 'ok'}\n\n"
            "def _h1():\n"
            "    return Order.objects.active()\n\n"
            "def _h2():\n"
            "    return _h1()\n\n"
            "def orm_and_mro_flows(acc: Account):\n"
            "    if is_enabled('MGR_PURGE'):\n"
            "        Order.objects.cleanup_stale()\n"
            "    if is_enabled('MGR_QS_DEL'):\n"
            "        qs = _h2()\n"
            "        qs.delete()\n"
            "    if is_enabled('MGR_OVERRIDE'):\n"
            "        Order.objects.mode_action()\n"
            "    if is_enabled('REV_REL_DEL'):\n"
            "        acc.orders.filter(archived=True).delete()\n"
            "    if is_enabled('MGR_DYNAMIC'):\n"
            "        DynOrder.objects.custom_op()\n"
            "    if is_enabled('MGR_SIDE_A'):\n"
            "        Order.objects.audit_side_effect()\n"
            "    if is_enabled('MGR_SIDE_B'):\n"
            "        Order.objects.audit_side_effect()\n"
            "    if is_enabled('DIA_LEFT'):\n"
            "        DiamondHandler().execute(MRO_CFG)\n"
            "    if is_enabled('DIA_RIGHT'):\n"
            "        DiamondHandler().right_only(MRO_CFG)\n"
            "    if is_enabled('OVR_CHILD'):\n"
            "        ChildOverride().execute(MRO_CFG)\n"
            "    if is_enabled('OVR_READ'):\n"
            "        if not MRO_CFG['mode']:\n"
            "            raise RuntimeError('mode missing')\n"
            "    if is_enabled('UNRES_BASE'):\n"
            "        UnresolvedSub().base_only(MRO_CFG)\n",
            encoding="utf-8",
        )

        rep = detect_risks(src)

        # 1, 2, 3, 7, 11: Custom manager purge + inherited QuerySet 2-hop delete share orm:Order
        p_mgr = _find_pair(rep, "MGR_PURGE", "MGR_QS_DEL")
        assert p_mgr is not None and "orm:Order" in p_mgr.shared_symbols, p_mgr
        assert any(
            ev.signal_type == "SHARED_STATE"
            and (ev.details or {}).get("access_pattern") == "ORM_WRITE_WRITE"
            for ev in p_mgr.evidence
        ), p_mgr.evidence

        # 6: Overridden manager method mode_action() is READ, NOT BaseOrderManager's WRITE delete
        p_ovr_mgr = _find_pair(rep, "MGR_OVERRIDE", "MGR_QS_DEL")
        assert p_ovr_mgr is not None and "orm:Order" in p_ovr_mgr.shared_symbols, p_ovr_mgr
        assert any(
            (ev.details or {}).get("access_pattern") == "ORM_WRITE_READ"
            for ev in p_ovr_mgr.evidence
        ), p_ovr_mgr.evidence

        # 8: Inherited cross-module reverse relation Account.orders -> orm:Order
        p_rev = _find_pair(rep, "MGR_PURGE", "REV_REL_DEL")
        assert p_rev is not None and "orm:Order" in p_rev.shared_symbols, p_rev

        # 9: Dynamic manager method emits uncertainty & does not claim orm:DynOrder
        p_dyn = _find_pair(rep, "MGR_PURGE", "MGR_DYNAMIC")
        assert p_dyn is not None and "orm:DynOrder" not in p_dyn.shared_symbols, p_dyn
        assert any(
            "custom_op" in m and "dynamic manager" in m
            for m in ((p_dyn.multi_flag_context or {}).get("uncertain_conditions") or [])
        ), p_dyn.multi_flag_context

        # Negative safety: custom manager method with non-ORM side effects is NOT treated as pure
        p_side = _find_pair(rep, "MGR_SIDE_A", "MGR_SIDE_B")
        assert p_side is not None and p_side.score_breakdown["shared_function"] >= 10, p_side
        assert "audit_side_effect" in " ".join(p_side.affected_functions), p_side

        # 5: Multiple inheritance MRO resolves LeftMixin.execute (not BaseHandler/RightMixin)
        p_dia = _find_pair(rep, "DIA_LEFT", "OVR_READ")
        assert p_dia is not None and "mode" not in p_dia.shared_symbols, p_dia

        p_dia_r = _find_pair(rep, "DIA_LEFT", "DIA_RIGHT")
        assert p_dia_r is not None and p_dia_r.risk_level in {"MEDIUM", "HIGH"}, p_dia_r
        assert "left_key" in p_dia_r.shared_symbols, p_dia_r
        assert any("LeftMixin.execute" in f or "RightMixin.right_only" in f for f in p_dia_r.affected_functions), p_dia_r

        # 4 & 6: Single inheritance override ChildOverride.execute shadows BaseHandler.execute
        p_ovr = _find_pair(rep, "OVR_CHILD", "OVR_READ")
        assert p_ovr is not None and "mode" not in p_ovr.shared_symbols, p_ovr

        # 10: Unresolved external base does NOT invent call edge to BaseHandler.base_only
        p_unres = _find_pair(rep, "MGR_PURGE", "UNRES_BASE")
        assert p_unres is not None
        assert "BaseHandler.base_only" not in p_unres.affected_functions, p_unres

    print("Django manager and inheritance precision regressions: PASSED.")
    return True


def check_orchestrator_optimization_and_parity():
    from app.dependencies.analyzer import build_dependency_context, build_graph
    from app.discovery.scanner import discover_flags_with_bundle, parse_project
    import app.risk.detector as det_mod

    with tempfile.TemporaryDirectory() as tmpdir:
        src = Path(tmpdir)
        (src / "flags.py").write_text(
            "def is_enabled(name):\n"
            "    return True\n",
            encoding="utf-8",
        )
        (src / "tasks.py").write_text(
            "from celery import shared_task\n"
            "from flags import is_enabled\n\n"
            "@shared_task\n"
            "def async_worker():\n"
            "    if is_enabled('CELERY_B'):\n"
            "        return 1\n"
            "    return 0\n",
            encoding="utf-8",
        )
        (src / "flows.py").write_text(
            "from flags import is_enabled\n"
            "from tasks import async_worker\n\n"
            "def step_alpha(state):\n"
            "    if is_enabled('ORCH_A'):\n"
            "        state['x'] = 1\n\n"
            "def step_beta(state):\n"
            "    if is_enabled('ORCH_B'):\n"
            "        return state['x']\n"
            "    return 0\n\n"
            "def mid_layer(state):\n"
            "    step_alpha(state)\n\n"
            "def genuine_pipeline(state):\n"
            "    mid_layer(state)\n"
            "    step_beta(state)\n\n"
            "def mutually_exclusive_fn():\n"
            "    if is_enabled('EXCL_A'):\n"
            "        return 1\n"
            "    elif is_enabled('EXCL_B'):\n"
            "        return 2\n"
            "    return 0\n\n"
            "def nested_three_flag():\n"
            "    if is_enabled('M1'):\n"
            "        if is_enabled('M2'):\n"
            "            if is_enabled('M3'):\n"
            "                raise RuntimeError('3-flag fault')\n\n"
            "def celery_caller():\n"
            "    if is_enabled('CELERY_A'):\n"
            "        async_worker.delay()\n",
            encoding="utf-8",
        )
        # Extra unrelated functions to verify candidate pruning
        (src / "noise.py").write_text(
            "\n".join(f"def helper_{i}(x):\n    return x + {i}\n" for i in range(30)),
            encoding="utf-8",
        )

        parsed = parse_project(src)
        bundle = discover_flags_with_bundle(src, parsed_project=parsed)
        dep_ctx = build_dependency_context(src, parsed_project=parsed)
        graph = build_graph(
            src,
            parsed_project=parsed,
            discovery_bundle=bundle,
            dependency_context=dep_ctx,
        )

        # Indexed (optimized) vs unindexed fallback must return exact same orchestrators
        flag_order = list(bundle.flag_order)
        known_flags = set(bundle.known_flags)
        facts = det_mod._analyze_functions(
            parsed.parsed_files,
            graph,
            known_flags,
            det_mod._collect_flag_aliases(parsed.parsed_files, known_flags),
            discovery_bundle=bundle,
            dependency_context=dep_ctx,
        )
        infra_ids = det_mod._index_infrastructure_functions(graph)
        direct_fns, reach_fns = det_mod._compute_flag_reachability(
            graph, flag_order, facts, infra_fn_ids=infra_ids
        )
        has_async = any(a.get("relation") == "dispatches_async" for _, _, a in graph.edges(data=True))
        sync_g = (
            nx.subgraph_view(
                graph,
                filter_edge=lambda u, v: graph[u][v].get("relation") != "dispatches_async",
            )
            if has_async
            else graph
        )
        orch_index = _build_orchestrator_index(
            sync_g,
            flag_order,
            direct_fns,
            reach_fns,
            facts,
            infra_fn_ids=infra_ids,
        )

        for fa, fb in [("ORCH_A", "ORCH_B"), ("EXCL_A", "EXCL_B"), ("CELERY_A", "CELERY_B"), ("M1", "M2")]:
            indexed = _find_common_orchestrators(
                sync_g,
                fa,
                fb,
                reach_fns[fa],
                reach_fns[fb],
                facts,
                flag_direct_fns=direct_fns,
                orchestrator_index=orch_index,
            )
            unindexed = _find_common_orchestrators(
                sync_g,
                fa,
                fb,
                reach_fns[fa],
                reach_fns[fb],
                facts,
                flag_direct_fns=direct_fns,
                orchestrator_index=None,
            )
            assert indexed == unindexed, f"Mismatch for {fa}+{fb}: {indexed} != {unindexed}"

        # Pruned candidate count must skip unrelated 30 helper_* functions
        assert orch_index.candidate_checks < 20, f"Unexpectedly high candidate checks: {orch_index.candidate_checks}"

        rep = detect_risks(
            src,
            parsed_project=parsed,
            discovery_bundle=bundle,
            precomputed_graph=graph,
            dependency_context=dep_ctx,
        )
        p_orch = _find_pair(rep, "ORCH_A", "ORCH_B")
        assert p_orch is not None
        assert any(
            ev.signal_type == "SHARED_FUNCTION"
            and (ev.details or {}).get("relationship") == "shared_orchestrator"
            and ev.function_name == "genuine_pipeline"
            for ev in p_orch.evidence
        ), p_orch.evidence

        # Infrastructure function flags.py:is_enabled never promoted as orchestrator
        assert all(ev.file_path != "flags.py" for r in rep.risks for ev in r.evidence)

        # Mutually exclusive pair has no shared_orchestrator
        p_excl = _find_pair(rep, "EXCL_A", "EXCL_B")
        assert p_excl is not None
        assert not any(
            (ev.details or {}).get("relationship") == "shared_orchestrator"
            for ev in p_excl.evidence
        ), p_excl.evidence

        # Multi-flag 3-flag guard preserved
        p_multi = _find_pair(rep, "M1", "M2")
        assert p_multi is not None
        assert p_multi.multi_flag_context and p_multi.multi_flag_context.get("requires_third_flag") is True

        # Celery async edge remains distinct from sync orchestrator traversal
        p_cel = _find_pair(rep, "CELERY_A", "CELERY_B")
        assert p_cel is not None and p_cel.risk_level == "LOW"
        assert any((ev.details or {}).get("async_dispatch") is True for ev in p_cel.evidence), p_cel.evidence

        # Full report parity with and without dependency_context
        rep_standalone = report_to_dict(detect_risks(src))
        rep_reused = report_to_dict(rep)
        rep_reused["generated_at"] = rep_standalone["generated_at"]
        assert rep_reused == rep_standalone

    # Verify sample_app parity with explicit DependencyContext
    sa_standalone = report_to_dict(detect_risks(SAMPLE_APP, graph_path=GRAPH_JSON))
    sa_parsed = parse_project(SAMPLE_APP)
    sa_bundle = discover_flags_with_bundle(SAMPLE_APP, parsed_project=sa_parsed)
    sa_ctx = build_dependency_context(SAMPLE_APP, parsed_project=sa_parsed)
    sa_graph = build_graph(
        SAMPLE_APP,
        parsed_project=sa_parsed,
        discovery_bundle=sa_bundle,
        dependency_context=sa_ctx,
    )
    sa_reused = report_to_dict(
        detect_risks(
            SAMPLE_APP,
            graph_path=GRAPH_JSON,
            parsed_project=sa_parsed,
            discovery_bundle=sa_bundle,
            precomputed_graph=sa_graph,
            dependency_context=sa_ctx,
        )
    )
    sa_reused["generated_at"] = sa_standalone["generated_at"]
    assert sa_reused == sa_standalone

    print("Orchestrator optimization and parity regressions: PASSED.")
    return True


def check_dict_update_and_predicate_wrapper_risks():
    """Verify literal dict.update() mutations and statically resolved boolean predicate wrappers."""
    with tempfile.TemporaryDirectory() as folder:
        src = Path(folder)
        (src / "models.py").write_text(
            "from django.db import models\n"
            "class Entry(models.Model):\n"
            "    status = models.CharField(max_length=20)\n",
            encoding="utf-8",
        )
        (src / "cfg.py").write_text(
            "class FakeUpdater:\n"
            "    def update(self, data):\n"
            "        return data\n\n"
            "SESSION_CTX = {'tax_rate': 0.1, 'fee': 2}\n"
            "FAKE_UPDATER = FakeUpdater()\n",
            encoding="utf-8",
        )
        (src / "pred_helpers.py").write_text(
            "def is_remote_enabled():\n"
            "    return is_enabled('REMOTE_WRAPPER')\n\n"
            "def is_chain_enabled():\n"
            "    return is_remote_enabled()\n\n"
            "def is_excl_a():\n"
            "    return is_enabled('EXCL_WRAP_A')\n\n"
            "def is_excl_b():\n"
            "    return is_enabled('EXCL_WRAP_B')\n\n"
            "def recur_wrapper(n):\n"
            "    return recur_wrapper(n - 1)\n\n"
            "def cyc_wrap_1():\n"
            "    return cyc_wrap_2()\n\n"
            "def cyc_wrap_2():\n"
            "    return cyc_wrap_1()\n\n"
            "def mixed_wrapper(x):\n"
            "    return is_enabled('MIXED_FLAG') and x > 0\n",
            encoding="utf-8",
        )
        (src / "flows.py").write_text(
            "import cfg\n"
            "import pred_helpers\n"
            "from cfg import SESSION_CTX as alias_ctx, FakeUpdater\n"
            "from models import Entry\n"
            "from pred_helpers import (\n"
            "    is_remote_enabled as alias_remote,\n"
            "    is_chain_enabled,\n"
            "    is_excl_a,\n"
            "    is_excl_b,\n"
            "    recur_wrapper,\n"
            "    cyc_wrap_1,\n"
            "    mixed_wrapper,\n"
            ")\n\n"
            "# 1 & 2. Stage 1 C01c literal dict.update + alias + param propagation\n"
            "def mutate_param_dict(d):\n"
            "    d.update({'tax_rate': 0.0})\n\n"
            "def update_writer():\n"
            "    if is_enabled('DICT_UPD_WRITE'):\n"
            "        cfg.SESSION_CTX.update({'tax_rate': 0.0})\n\n"
            "def update_alias_param_writer():\n"
            "    if is_enabled('DICT_ALIAS_WRITE'):\n"
            "        mutate_param_dict(alias_ctx)\n\n"
            "def update_reader():\n"
            "    if is_enabled('DICT_UPD_READ'):\n"
            "        if not alias_ctx.get('tax_rate'):\n"
            "            raise ValueError('Zero tax rate')\n\n"
            "# 3 & 4. Negative: dynamic dict key & non-dict/ORM .update()\n"
            "def update_dynamic_key(dyn_k):\n"
            "    if is_enabled('DYN_KEY_WRITE'):\n"
            "        alias_ctx.update({dyn_k: 0})\n\n"
            "def mutate_fake(obj):\n"
            "    obj.update({'fee': 0})\n\n"
            "def update_non_dict_and_orm():\n"
            "    if is_enabled('NON_DICT_UPD'):\n"
            "        cfg.FAKE_UPDATER.update({'fee': 0})\n"
            "        mutate_fake(FakeUpdater())\n"
            "        Entry.objects.filter(status='a').update(status='b')\n\n"
            "def read_fee_and_status():\n"
            "    if is_enabled('FEE_READ'):\n"
            "        if not alias_ctx['fee']:\n"
            "            raise ValueError('Fee missing')\n"
            "    if is_enabled('STATUS_READ'):\n"
            "        local_d = {'status': 'a'}\n"
            "        return local_d['status']\n"
            "    return None\n\n"
            "# 5. Direct predicate wrapper (Stage 1 C10c) & cross-function caller guard\n"
            "def is_beta_helper():\n"
            "    return is_enabled('PRED_HELPER_B')\n\n"
            "def predicate_helper_flow(state):\n"
            "    if is_enabled('PRED_DIRECT_A'):\n"
            "        state['flag_val'] = None\n"
            "    if is_beta_helper():\n"
            "        if not state.get('flag_val'):\n"
            "            raise RuntimeError('Missing flag_val')\n\n"
            "def _guarded_callee(d):\n"
            "    if not d.get('remote_key'):\n"
            "        raise RuntimeError('Missing remote_key')\n\n"
            "def cross_mod_and_chain():\n"
            "    shared = {'remote_key': 'ok'}\n"
            "    if is_enabled('REMOTE_WRITER'):\n"
            "        shared['remote_key'] = None\n"
            "    if alias_remote():\n"
            "        _guarded_callee(shared)\n"
            "    if pred_helpers.is_chain_enabled():\n"
            "        _guarded_callee(shared)\n\n"
            "# 6. Negated wrapper\n"
            "def negated_wrapper_flow():\n"
            "    box = {'neg_key': None}\n"
            "    if is_enabled('NEG_WRAP_CONSUME'):\n"
            "        if not box['neg_key']:\n"
            "            raise RuntimeError('Missing neg_key')\n"
            "    if not is_beta_helper():\n"
            "        box['neg_key'] = 'populated'\n\n"
            "# 7 & 8. Recursive, cyclic, dynamic callback, shadowed, mixed non-flag wrappers\n"
            "def negative_wrappers(cb, is_beta_helper):\n"
            "    x = {'neg_shared': 'ok'}\n"
            "    if is_enabled('SAFE_SRC'):\n"
            "        x['neg_shared'] = None\n"
            "    if cb():\n"
            "        _ = x['neg_shared']\n"
            "    if is_beta_helper():\n"
            "        _ = x['neg_shared']\n"
            "    if recur_wrapper(2):\n"
            "        _ = x['neg_shared']\n"
            "    if cyc_wrap_1():\n"
            "        _ = x['neg_shared']\n"
            "    if mixed_wrapper(1):\n"
            "        _ = x['neg_shared']\n\n"
            "# 9. Branch exclusivity preserved across predicate wrappers\n"
            "def exclusive_wrappers():\n"
            "    local = {'v': 1}\n"
            "    if is_excl_a():\n"
            "        local['a'] = 1\n"
            "        return local['a']\n"
            "    elif is_excl_b():\n"
            "        local['b'] = 2\n"
            "        return local['b']\n"
            "    return 0\n",
            encoding="utf-8",
        )

        rep = detect_risks(src)

        # 1 & 2: C01c literal dict.update + alias/param dict.update
        p_upd = _find_pair(rep, "DICT_UPD_WRITE", "DICT_UPD_READ")
        assert p_upd is not None and p_upd.risk_level in {"MEDIUM", "HIGH"}, p_upd
        assert "tax_rate" in p_upd.shared_symbols, p_upd
        assert "ValueError: Zero tax rate" in p_upd.reachable_exceptions, p_upd

        p_alias = _find_pair(rep, "DICT_ALIAS_WRITE", "DICT_UPD_READ")
        assert p_alias is not None and p_alias.risk_level in {"MEDIUM", "HIGH"}, p_alias
        assert "tax_rate" in p_alias.shared_symbols, p_alias

        # 3 & 4: Negative dynamic dict key + non-dict/ORM .update()
        p_dyn = _find_pair(rep, "DYN_KEY_WRITE", "DICT_UPD_READ")
        assert p_dyn is not None and "tax_rate" not in p_dyn.shared_symbols, p_dyn
        assert p_dyn.score_breakdown["shared_state"] == 0, p_dyn

        p_fake = _find_pair(rep, "NON_DICT_UPD", "FEE_READ")
        assert p_fake is not None and "fee" not in p_fake.shared_symbols, p_fake
        assert p_fake.score_breakdown["shared_state"] == 0, p_fake

        p_orm = _find_pair(rep, "NON_DICT_UPD", "STATUS_READ")
        assert p_orm is not None and "status" not in p_orm.shared_symbols, p_orm
        assert p_orm.score_breakdown["shared_state"] == 0, p_orm

        # 5: Direct predicate wrapper C10c + cross-module alias/chain caller guard propagation
        p_pred = _find_pair(rep, "PRED_DIRECT_A", "PRED_HELPER_B")
        assert p_pred is not None and p_pred.risk_level in {"MEDIUM", "HIGH"}, p_pred
        assert "flag_val" in p_pred.shared_symbols, p_pred
        assert "RuntimeError: Missing flag_val" in p_pred.reachable_exceptions, p_pred

        p_rem = _find_pair(rep, "REMOTE_WRITER", "REMOTE_WRAPPER")
        assert p_rem is not None and p_rem.risk_level in {"MEDIUM", "HIGH"}, p_rem
        assert "remote_key" in p_rem.shared_symbols, p_rem
        assert "RuntimeError: Missing remote_key" in p_rem.reachable_exceptions, p_rem

        # 6: Negated wrapper (`if not is_beta_helper():` populates box['neg_key'] only when flag OFF)
        p_neg = _find_pair(rep, "PRED_HELPER_B", "NEG_WRAP_CONSUME")
        assert p_neg is not None and p_neg.risk_level in {"MEDIUM", "HIGH"}, p_neg
        assert "neg_key" in p_neg.shared_symbols, p_neg
        assert "RuntimeError: Missing neg_key" in p_neg.reachable_exceptions, p_neg

        # 7 & 8: Shadowed param `is_beta_helper`, dynamic cb, recursive, cyclic, mixed wrappers do NOT resolve
        for other_flag in ("PRED_HELPER_B", "MIXED_FLAG"):
            p_unc = _find_pair(rep, "SAFE_SRC", other_flag)
            assert p_unc is not None and "neg_shared" not in p_unc.shared_symbols, (other_flag, p_unc)
            assert p_unc.score_breakdown["shared_state"] == 0, (other_flag, p_unc)

        # 9: Mutually exclusive if/elif wrappers suppress intra_function CONDITIONAL_PATH +10
        p_excl = _find_pair(rep, "EXCL_WRAP_A", "EXCL_WRAP_B")
        assert p_excl is not None, p_excl
        assert not any(
            ev.signal_type == "CONDITIONAL_PATH" and (ev.details or {}).get("branch_scope") == "intra_function"
            for ev in p_excl.evidence
        ), p_excl.evidence

        # 10: Existing sample_app behavior unchanged
        sa_rep = detect_risks(SAMPLE_APP, graph_path=GRAPH_JSON)
        assert sa_rep.summary == {"high": 1, "medium": 0, "low": 5, "test_candidates": 1}, sa_rep.summary
        p_sa = _find_pair(sa_rep, "NEW_PAYMENT", "NEW_ORDER_FLOW")
        assert p_sa is not None and p_sa.risk_score == 90 and p_sa.risk_level == "HIGH", p_sa

    print("dict.update & predicate wrapper risk regressions: PASSED.")
    return True


def main():
    sample_ok = check_sample_app()
    synthetic_ok = check_synthetic_write_write_conflict()
    reachability_ok = check_reachability_optimization_regressions()
    celery_ok = check_celery_async_semantics_and_negative_cases()
    celery_hardening_ok = check_celery_async_reachability_hardening()
    ctrl_caller_ok = check_sequential_early_exit_and_caller_guarded_reasoning()
    dict_prov_ok = check_dict_container_identity_and_provenance()
    orm_false_attr_ok = check_orm_false_attribution_and_orchestrator_precision()
    mut_excl_ok = check_mutually_exclusive_branch_precision()
    pure_util_ok = check_pure_utility_dependency_precision()
    multi_ok = check_multi_flag_guard_and_explainability()
    orm_ok = check_orm_and_cross_module_risks()
    precision_ok = check_orm_precision_and_hardening()
    ret_prop_ok = check_single_hop_orm_return_propagation()
    multi_hop_ret_ok = check_bounded_multi_hop_return_propagation()
    rev_rel_ok = check_django_reverse_relation_risks()
    mgr_mro_ok = check_django_manager_and_inheritance_precision()
    orch_opt_ok = check_orchestrator_optimization_and_parity()
    dict_upd_wrap_ok = check_dict_update_and_predicate_wrapper_risks()
    if (
        sample_ok
        and synthetic_ok
        and reachability_ok
        and celery_ok
        and celery_hardening_ok
        and ctrl_caller_ok
        and dict_prov_ok
        and orm_false_attr_ok
        and mut_excl_ok
        and pure_util_ok
        and multi_ok
        and orm_ok
        and precision_ok
        and ret_prop_ok
        and multi_hop_ret_ok
        and rev_rel_ok
        and mgr_mro_ok
        and orch_opt_ok
        and dict_upd_wrap_ok
    ):
        return 0
    return 1


if __name__ == "__main__":
    sys.exit(main())
