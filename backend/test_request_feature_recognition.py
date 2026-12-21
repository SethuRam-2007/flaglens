"""Regression tests for conservative static recognition of `request.feature(...)`.

Covers:
1. One request.feature(...) call (with line number, graph node/edge, risk summary)
2. Multiple distinct flags across functions/files
3. Repeated flag checks (deduplicated within scope, preserved across scopes)
4. Conditional branches (if/not, branch-aware shared state/exception, if/elif precedence, safe pair)
5. Class methods (self.request.feature(...) with qualified Class.method names)
6. Module-level checks (<module> scope with request.feature(...))
7. Existing is_enabled(...) behavior preserved (sample_app and mixed projects)
8. Unrelated <obj>.feature(...) methods ignored conservatively
9. Dynamic flag names and non-literal expressions ignored (plus unsupported-pattern diagnostics)

From the flaglens folder:

    python backend/test_request_feature_recognition.py
"""

from pathlib import Path
import sys
import tempfile

BACKEND_DIR = Path(__file__).resolve().parent
PROJECT_ROOT = BACKEND_DIR.parent
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from app.dependencies.analyzer import build_graph  # noqa: E402
from app.discovery.scanner import (  # noqa: E402
    discover_flags,
    discover_flags_with_diagnostics,
    extract_request_feature_flag,
)
from app.risk.detector import detect_risks  # noqa: E402

SAMPLE_APP = PROJECT_ROOT / "sample_app"


def _write_files(root: Path, files: dict[str, str]) -> None:
    for rel, content in files.items():
        target = root / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(content, encoding="utf-8")


def _pair_map(report) -> dict[str, object]:
    return {item.pair_id: item for item in report.risks}


def check_single_request_feature() -> None:
    with tempfile.TemporaryDirectory() as tmpdir:
        src = Path(tmpdir)
        _write_files(
            src,
            {
                "views.py": (
                    "def checkout(request):\n"
                    '    if request.feature("new_checkout"):\n'
                    "        return 'new'\n"
                    "    return 'old'\n"
                )
            },
        )
        usages, diag = discover_flags_with_diagnostics(src)
        assert len(usages) == 1, f"Expected 1 usage, got {usages}"
        u = usages[0]
        assert u.flag_name == "new_checkout"
        assert u.file_name == "views.py"
        assert u.function_name == "checkout"
        assert u.line_number == 2
        assert diag.unsupported_patterns == []

        graph = build_graph(src)
        assert "flag:new_checkout" in graph
        assert graph.has_edge("flag:new_checkout", "function:views.py:checkout")

        report = detect_risks(src)
        assert report.total_flags == 1
        assert report.total_pairs_analyzed == 0


def check_multiple_distinct_flags() -> None:
    with tempfile.TemporaryDirectory() as tmpdir:
        src = Path(tmpdir)
        _write_files(
            src,
            {
                "client.py": (
                    "def show_client(request):\n"
                    '    return {"cachebuster": request.feature("embed_cachebuster")}\n'
                ),
                "groups.py": (
                    "def edit_group(request):\n"
                    '    if request.feature("group_moderation"):\n'
                    "        return 'mod'\n"
                    '    if request.feature("pre_moderation"):\n'
                    "        return 'pre'\n"
                    "    return 'open'\n"
                ),
            },
        )
        usages = discover_flags(src)
        names = [u.flag_name for u in usages]
        assert sorted(names) == ["embed_cachebuster", "group_moderation", "pre_moderation"], names

        graph = build_graph(src)
        for name in names:
            assert f"flag:{name}" in graph

        report = detect_risks(src)
        assert report.total_flags == 3
        assert report.total_pairs_analyzed == 3


def check_repeated_flag_checks() -> None:
    with tempfile.TemporaryDirectory() as tmpdir:
        src = Path(tmpdir)
        _write_files(
            src,
            {
                "orders.py": (
                    "def validate(request):\n"
                    '    if request.feature("new_checkout"):\n'
                    "        pass\n"
                    '    if not request.feature("new_checkout"):\n'
                    "        pass\n\n"
                    "def submit(request):\n"
                    '    return request.feature("new_checkout")\n'
                )
            },
        )
        usages = discover_flags(src)
        assert [(u.flag_name, u.function_name) for u in usages] == [
            ("new_checkout", "submit"),
            ("new_checkout", "validate"),
        ], usages

        report = detect_risks(src)
        assert report.total_flags == 1
        assert report.total_pairs_analyzed == 0


def check_conditional_branches() -> None:
    with tempfile.TemporaryDirectory() as tmpdir:
        src = Path(tmpdir)
        _write_files(
            src,
            {
                "flow.py": (
                    "def prepare_order(request, order):\n"
                    '    if request.feature("flag_a"):\n'
                    '        order["status"] = "new"\n'
                    "    else:\n"
                    '        order["payment_token"] = "tok_123"\n\n'
                    "def charge_order(request, order):\n"
                    '    if request.feature("flag_b"):\n'
                    '        if not order.get("payment_token"):\n'
                    '            raise RuntimeError("Missing payment_token")\n'
                    '        return order["payment_token"]\n'
                    '    return "legacy"\n\n'
                    "def process(request, order):\n"
                    "    prepare_order(request, order)\n"
                    "    return charge_order(request, order)\n\n"
                    "def review_route(request):\n"
                    '    if request.feature("use_cache"):\n'
                    '        return "cached"\n'
                    '    elif request.feature("force_audit"):\n'
                    '        return "audit"\n'
                    '    return "default"\n\n'
                    "def safe_independent(request, cfg):\n"
                    '    if request.feature("safe_x"):\n'
                    '        cfg["x_only"] = 1\n'
                    '    if request.feature("safe_y"):\n'
                    '        cfg["y_only"] = 2\n'
                )
            },
        )
        report = detect_risks(src)
        pairs = _pair_map(report)

        ab = pairs["flag_a+flag_b"]
        assert ab.risk_level == "HIGH", ab
        assert ab.risk_score >= 70, ab
        assert "payment_token" in ab.shared_symbols

        precedence = pairs["force_audit+use_cache"]
        sig_types = {ev.signal_type for ev in precedence.evidence}
        assert "CONDITIONAL_PRECEDENCE" in sig_types, sig_types

        safe_xy = pairs["safe_x+safe_y"]
        assert safe_xy.risk_level == "LOW", safe_xy


def check_class_methods() -> None:
    with tempfile.TemporaryDirectory() as tmpdir:
        src = Path(tmpdir)
        _write_files(
            src,
            {
                "views.py": (
                    "class GroupController:\n"
                    "    def __init__(self, request):\n"
                    "        self.request = request\n"
                    "        self.token = None\n\n"
                    "    def update(self):\n"
                    '        if self.request.feature("group_moderation"):\n'
                    '            self.mode = "moderated"\n'
                    "        else:\n"
                    '            self.token = "t_ok"\n\n'
                    "    def publish(self):\n"
                    '        if self.request.feature("group_type"):\n'
                    "            if not self.token:\n"
                    '                raise ValueError("Missing token")\n'
                    "            return self.token\n"
                    "        return None\n\n"
                    "    def run(self):\n"
                    "        self.update()\n"
                    "        return self.publish()\n"
                )
            },
        )
        usages = discover_flags(src)
        found = {(u.flag_name, u.function_name) for u in usages}
        assert found == {
            ("group_moderation", "GroupController.update"),
            ("group_type", "GroupController.publish"),
        }, found

        graph = build_graph(src)
        assert graph.has_edge("flag:group_moderation", "function:views.py:GroupController.update")
        assert graph.has_edge("flag:group_type", "function:views.py:GroupController.publish")

        report = detect_risks(src)
        pair = _pair_map(report)["group_moderation+group_type"]
        assert pair.risk_level == "HIGH", pair
        assert any("token" in sym for sym in pair.shared_symbols)


def check_module_level_checks() -> None:
    with tempfile.TemporaryDirectory() as tmpdir:
        src = Path(tmpdir)
        _write_files(
            src,
            {
                "top.py": (
                    "request = object()\n"
                    'if request.feature("mod_alpha"):\n'
                    "    alpha_enabled = True\n"
                    'if request.feature("mod_beta"):\n'
                    "    beta_enabled = True\n"
                )
            },
        )
        usages = discover_flags(src)
        assert {(u.flag_name, u.function_name) for u in usages} == {
            ("mod_alpha", "<module>"),
            ("mod_beta", "<module>"),
        }, usages

        graph = build_graph(src)
        assert "function:top.py:<module>" in graph
        assert graph.has_edge("flag:mod_alpha", "function:top.py:<module>")
        assert graph.has_edge("flag:mod_beta", "function:top.py:<module>")

        report = detect_risks(src)
        pair = _pair_map(report)["mod_alpha+mod_beta"]
        assert pair.risk_level == "LOW", pair


def check_existing_is_enabled_and_mixed_usage() -> None:
    sample_usages = discover_flags(SAMPLE_APP)
    assert [u.flag_name for u in sample_usages] == [
        "NEW_PAYMENT",
        "NEW_ORDER_FLOW",
        "DISCOUNT_ENGINE",
        "INVENTORY_SYNC",
    ]
    sample_report = detect_risks(SAMPLE_APP)
    sample_pairs = _pair_map(sample_report)
    assert sample_pairs["NEW_ORDER_FLOW+NEW_PAYMENT"].risk_score == 90
    assert sample_pairs["DISCOUNT_ENGINE+INVENTORY_SYNC"].risk_level == "LOW"

    with tempfile.TemporaryDirectory() as tmpdir:
        src = Path(tmpdir)
        _write_files(
            src,
            {
                "mixed.py": (
                    'LEGACY_FLAG = "LEGACY_FLAG"\n'
                    "def run(request):\n"
                    "    a = is_enabled(LEGACY_FLAG)\n"
                    '    b = request.feature("new_checkout")\n'
                    "    return a and b\n"
                )
            },
        )
        usages = discover_flags(src)
        assert sorted(u.flag_name for u in usages) == ["LEGACY_FLAG", "new_checkout"], usages


def check_unrelated_feature_methods_ignored() -> None:
    with tempfile.TemporaryDirectory() as tmpdir:
        src = Path(tmpdir)
        _write_files(
            src,
            {
                "unrelated.py": (
                    "def test_things(pyramid_request, req, model, geom, project, waffle):\n"
                    '    a = pyramid_request.feature("foo")\n'
                    '    b = req.feature("bar")\n'
                    '    c = model.feature("age")\n'
                    '    d = geom.feature("polygon")\n'
                    '    e = feature("standalone")\n'
                    '    f = waffle.switch_is_active("waffle_flag")\n'
                    '    g = project.has_feature("proj_flag")\n'
                    '    h = cls.request.feature("cls_req")\n'
                    '    i = request.features("plural_not_feature")\n'
                    "    return (a, b, c, d, e, f, g, h, i)\n"
                )
            },
        )
        usages, diag = discover_flags_with_diagnostics(src)
        assert usages == [], f"Unexpected flags from unrelated .feature calls: {usages}"
        assert diag.unsupported_patterns == [], diag.unsupported_patterns


def check_dynamic_flag_names_ignored() -> None:
    with tempfile.TemporaryDirectory() as tmpdir:
        src = Path(tmpdir)
        _write_files(
            src,
            {
                "dynamic.py": (
                    "class View:\n"
                    "    def check(self, request, name, provider):\n"
                    "        a = request.feature(name)\n"
                    '        b = request.feature(f"log_in_with_{provider}")\n'
                    "        c = request.feature(self.feature)\n"
                    "        d = self.request.feature(get_flag_name())\n"
                    '        e = request.feature("")\n'
                    '        f = request.feature("   ")\n'
                    '        g = request.feature("extra_arg", True)\n'
                    "        h = request.feature()\n"
                    "        return (a, b, c, d, e, f, g, h)\n"
                )
            },
        )
        usages, diag = discover_flags_with_diagnostics(src)
        assert usages == [], f"Unexpected flags from dynamic request.feature calls: {usages}"
        patterns = {p["pattern"] for p in diag.unsupported_patterns}
        assert "request.feature(<dynamic>)" in patterns, diag.unsupported_patterns
        assert extract_request_feature_flag(__import__("ast").parse("request.feature(name)").body[0].value) is None


def main() -> int:
    check_single_request_feature()
    check_multiple_distinct_flags()
    check_repeated_flag_checks()
    check_conditional_branches()
    check_class_methods()
    check_module_level_checks()
    check_existing_is_enabled_and_mixed_usage()
    check_unrelated_feature_methods_ignored()
    check_dynamic_flag_names_ignored()
    print("request.feature(...) static recognition regression tests: all 9 checks passed.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
