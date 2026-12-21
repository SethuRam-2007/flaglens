"""Regression tests for FlagLens module-level (<module>) and unresolved-scope risk handling.

Covers:
1. Two independent module-level flags (LOW risk, no crash)
2. Two interacting module-level flags (shared state omission + exception -> HIGH; if/elif precedence -> MEDIUM)
3. Module-level flag interacting with a function-level flag via top-level call / shared state
4. Class-based flags preserved alongside module scopes
5. Existing sample_app behavior unchanged (4 flags, 24 nodes, 34 edges, 90 HIGH / 10 LOW)
6. Branch-aware doc_processor detection preserved (90 HIGH, false positive stays LOW)
7. Missing or unresolved graph scope information handled cleanly with limitation/warning instead of KeyError

From the flaglens folder:

    python backend/test_v8_module_scope.py
"""

from pathlib import Path
import sys
import tempfile

import networkx as nx

BACKEND_DIR = Path(__file__).resolve().parent
PROJECT_ROOT = BACKEND_DIR.parent
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from app.dependencies.analyzer import build_graph, save_graph  # noqa: E402
from app.risk.detector import detect_risks  # noqa: E402

SAMPLE_APP = PROJECT_ROOT / "sample_app"
DOC_PROCESSOR = PROJECT_ROOT / "test_fixtures" / "doc_processor"


def _write_files(root: Path, files: dict[str, str]) -> None:
    for rel, content in files.items():
        target = root / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(content, encoding="utf-8")


def _pair_map(report) -> dict[str, object]:
    return {item.pair_id: item for item in report.risks}


def check_independent_module_level_flags() -> None:
    with tempfile.TemporaryDirectory() as tmpdir:
        src = Path(tmpdir)
        _write_files(
            src,
            {
                "script.py": (
                    "def is_enabled(name):\n"
                    "    return False\n\n"
                    'if is_enabled("ALPHA"):\n'
                    '    print("alpha")\n\n'
                    'if is_enabled("BETA"):\n'
                    '    print("beta")\n'
                )
            },
        )
        graph = build_graph(src)
        assert "function:script.py:<module>" in graph
        report = detect_risks(src)
        pairs = _pair_map(report)
        assert "ALPHA+BETA" in pairs
        pair = pairs["ALPHA+BETA"]
        assert pair.risk_level == "LOW", f"Expected LOW, got {pair}"
        assert "<module>" in pair.affected_functions
        assert any("Module-level (<module>)" in item for item in report.limitations)


def check_interacting_module_level_flags() -> None:
    with tempfile.TemporaryDirectory() as tmpdir:
        src = Path(tmpdir)
        _write_files(
            src,
            {
                "pipeline_script.py": (
                    "def is_enabled(name):\n"
                    "    return False\n\n"
                    "session = {}\n"
                    'if is_enabled("SKIP_TOKEN"):\n'
                    '    session["mode"] = "guest"\n'
                    "else:\n"
                    '    session["token"] = "tok_123"\n\n'
                    'if is_enabled("STRICT_AUTH"):\n'
                    '    if not session["token"]:\n'
                    '        raise RuntimeError("Missing auth token")\n\n'
                    'if is_enabled("FAST_CACHE"):\n'
                    '    session["decision"] = "cached"\n'
                    'elif is_enabled("AUDIT_REVIEW"):\n'
                    '    session["decision"] = "manual"\n'
                )
            },
        )
        report = detect_risks(src)
        pairs = _pair_map(report)

        auth_pair = pairs["SKIP_TOKEN+STRICT_AUTH"]
        assert auth_pair.risk_level == "HIGH", f"Expected HIGH for module conflict, got {auth_pair}"
        assert "token" in auth_pair.shared_symbols
        assert any("Missing auth token" in msg for msg in auth_pair.reachable_exceptions)

        prec_pair = pairs["AUDIT_REVIEW+FAST_CACHE"]
        assert prec_pair.risk_level in {"MEDIUM", "HIGH"}, f"Expected precedence risk, got {prec_pair}"
        assert any(ev.signal_type == "CONDITIONAL_PRECEDENCE" for ev in prec_pair.evidence)


def check_module_and_function_level_interaction() -> None:
    with tempfile.TemporaryDirectory() as tmpdir:
        src = Path(tmpdir)
        _write_files(
            src,
            {
                "flow.py": (
                    "def is_enabled(name):\n"
                    "    return False\n\n"
                    "def finalize(ctx):\n"
                    '    tok = ctx.get("token")\n'
                    '    if is_enabled("ENFORCE_CHECK"):\n'
                    "        if not tok:\n"
                    '            raise ValueError("Token required")\n'
                    "    return tok\n\n"
                    'ctx = {"token": None}\n'
                    'if is_enabled("OMIT_MOD_TOKEN"):\n'
                    '    ctx["status"] = "pending"\n'
                    "else:\n"
                    '    ctx["token"] = "ok"\n'
                    "finalize(ctx)\n"
                )
            },
        )
        graph = build_graph(src)
        assert graph.has_edge("function:flow.py:<module>", "function:flow.py:finalize")
        report = detect_risks(src)
        pairs = _pair_map(report)
        pair = pairs["ENFORCE_CHECK+OMIT_MOD_TOKEN"]
        assert pair.risk_level == "HIGH", f"Expected HIGH module->function interaction, got {pair}"
        assert "token" in pair.shared_symbols
        assert any("Token required" in msg for msg in pair.reachable_exceptions)


def check_class_based_flags_preserved() -> None:
    with tempfile.TemporaryDirectory() as tmpdir:
        src = Path(tmpdir)
        _write_files(
            src,
            {
                "service.py": (
                    "def is_enabled(name):\n"
                    "    return False\n\n"
                    "class OrderService:\n"
                    "    def __init__(self):\n"
                    "        self.receipt_id = None\n\n"
                    "    def build(self):\n"
                    '        if is_enabled("DEFER_RECEIPT"):\n'
                    "            return\n"
                    '        self.receipt_id = "rcpt_1"\n\n'
                    "    def publish(self):\n"
                    '        if is_enabled("REQUIRE_RECEIPT"):\n'
                    "            if not self.receipt_id:\n"
                    '                raise RuntimeError("Receipt required")\n\n'
                    "    def execute(self):\n"
                    "        self.build()\n"
                    "        self.publish()\n\n"
                    'if is_enabled("BANNER_ONLY"):\n'
                    '    banner = "promo"\n'
                )
            },
        )
        report = detect_risks(src)
        pairs = _pair_map(report)
        assert pairs["DEFER_RECEIPT+REQUIRE_RECEIPT"].risk_level == "HIGH"
        assert pairs["BANNER_ONLY+DEFER_RECEIPT"].risk_level == "LOW"
        assert pairs["BANNER_ONLY+REQUIRE_RECEIPT"].risk_level == "LOW"


def check_sample_app_and_branch_aware_preserved() -> None:
    sample_graph = build_graph(SAMPLE_APP)
    assert sample_graph.number_of_nodes() == 24
    assert sample_graph.number_of_edges() == 34

    sample_report = detect_risks(SAMPLE_APP)
    sample_pairs = _pair_map(sample_report)
    assert sample_pairs["NEW_ORDER_FLOW+NEW_PAYMENT"].risk_score == 90
    assert sample_pairs["NEW_ORDER_FLOW+NEW_PAYMENT"].risk_level == "HIGH"
    assert sample_pairs["DISCOUNT_ENGINE+INVENTORY_SYNC"].risk_score == 10
    assert sample_pairs["DISCOUNT_ENGINE+INVENTORY_SYNC"].risk_level == "LOW"

    doc_report = detect_risks(DOC_PROCESSOR)
    doc_pairs = _pair_map(doc_report)
    assert doc_pairs["OCR_FAST_PATH+STRICT_PII_REDACTION"].risk_score == 90
    assert doc_pairs["OCR_FAST_PATH+STRICT_PII_REDACTION"].risk_level == "HIGH"
    assert doc_pairs["COMPRESS_ARCHIVE+OCR_FAST_PATH"].risk_level == "LOW"


def check_unresolved_scope_handled_without_crash_or_fabricated_evidence() -> None:
    with tempfile.TemporaryDirectory() as tmpdir:
        tmp = Path(tmpdir)
        src = tmp / "app"
        _write_files(
            src,
            {
                "flags_mod.py": (
                    "def is_enabled(name):\n"
                    "    return False\n"
                ),
            },
        )
        # Build a graph referencing an unresolved/missing AST scope shared by two flags
        graph = nx.DiGraph()
        graph.add_node("flag:FLAG_X", kind="flag", label="FLAG_X")
        graph.add_node("flag:FLAG_Y", kind="flag", label="FLAG_Y")
        graph.add_node(
            "function:missing.py:ghost_fn",
            kind="function",
            label="ghost_fn",
            file="missing.py",
        )
        graph.add_edge("flag:FLAG_X", "function:missing.py:ghost_fn", relation="checks")
        graph.add_edge("flag:FLAG_Y", "function:missing.py:ghost_fn", relation="checks")
        graph.graph["flag_order"] = ["FLAG_X", "FLAG_Y"]
        graph.graph["shared_variables"] = []
        graph_path = save_graph(graph, tmp / "graph.json")

        report = detect_risks(src, graph_path=graph_path)
        assert len(report.risks) == 1
        pair = report.risks[0]
        assert pair.risk_score == 0
        assert pair.evidence == []
        assert any("function:missing.py:ghost_fn" in w for w in report.warnings), report.warnings
        assert any("lacked matching AST definitions" in item for item in report.limitations), report.limitations


def main() -> int:
    check_independent_module_level_flags()
    check_interacting_module_level_flags()
    check_module_and_function_level_interaction()
    check_class_based_flags_preserved()
    check_sample_app_and_branch_aware_preserved()
    check_unresolved_scope_handled_without_crash_or_fabricated_evidence()
    print("v8 module-level scope and unresolved-scope regression tests: PASSED.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
