"""Regression tests for conservative static Django Waffle recognition.

Covers:
1. Waffle switches (`waffle.switch_is_active("...")`)
2. Waffle samples (`waffle.sample_is_active("...")`)
3. Waffle flags (`waffle.flag_is_active(request, "...")` and `flag_name=` / `read_only=`)
4. Direct imports (`from waffle import switch_is_active, sample_is_active, flag_is_active`)
5. Import aliases (`import waffle as wf`, `from waffle import ... as ...`)
6. Multiple flags and hyphenated flag names
7. Conditional branches (`if/not`, state omission + exception -> HIGH, `if/elif` precedence, safe LOW)
8. Class methods (`ClassName.method`)
9. Module-level checks (`<module>`)
10. Dynamic names reported in `unsupported_patterns` without inventing flags
11. Unrelated functions / local or mocked `waffle` helpers ignored cleanly
12. Existing `request.feature(...)` and `is_enabled(...)` behavior preserved

From the flaglens folder:

    python backend/test_waffle_recognition.py
"""

from pathlib import Path
import sys
import tempfile

BACKEND_DIR = Path(__file__).resolve().parent
PROJECT_ROOT = BACKEND_DIR.parent
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from app.dependencies.analyzer import build_graph  # noqa: E402
from app.discovery.scanner import discover_flags, discover_flags_with_diagnostics  # noqa: E402
from app.risk.detector import detect_risks  # noqa: E402

SAMPLE_APP = PROJECT_ROOT / "sample_app"


def _write_files(root: Path, files: dict[str, str]) -> None:
    for rel, content in files.items():
        target = root / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(content, encoding="utf-8")


def _pair_map(report) -> dict[str, object]:
    return {item.pair_id: item for item in report.risks}


def check_switches_samples_and_flags() -> None:
    with tempfile.TemporaryDirectory() as tmpdir:
        src = Path(tmpdir)
        _write_files(
            src,
            {
                "views.py": (
                    "import waffle\n\n"
                    "def handle(request):\n"
                    '    a = waffle.switch_is_active("zendesk-chat")\n'
                    '    b = waffle.sample_is_active("inproduct-https")\n'
                    '    c = waffle.flag_is_active(request, "dark-mode")\n'
                    '    d = waffle.flag_is_active(request, "beta-ui", read_only=True)\n'
                    '    e = waffle.flag_is_active(request, flag_name="kw-flag")\n'
                    "    return (a, b, c, d, e)\n"
                )
            },
        )
        usages, diag = discover_flags_with_diagnostics(src)
        assert sorted(u.flag_name for u in usages) == [
            "beta-ui",
            "dark-mode",
            "inproduct-https",
            "kw-flag",
            "zendesk-chat",
        ], usages
        assert all(u.file_name == "views.py" and u.function_name == "handle" for u in usages)
        assert diag.unsupported_patterns == []

        graph = build_graph(src)
        for name in ["zendesk-chat", "inproduct-https", "dark-mode", "beta-ui", "kw-flag"]:
            assert f"flag:{name}" in graph
            assert graph.has_edge(f"flag:{name}", "function:views.py:handle")

        report = detect_risks(src)
        assert report.total_flags == 5
        assert report.total_pairs_analyzed == 10


def check_direct_and_aliased_imports() -> None:
    with tempfile.TemporaryDirectory() as tmpdir:
        src = Path(tmpdir)
        _write_files(
            src,
            {
                "direct.py": (
                    "from waffle import switch_is_active, sample_is_active, flag_is_active\n\n"
                    "def run(request):\n"
                    '    if switch_is_active("direct-switch"):\n'
                    '        return sample_is_active("direct-sample")\n'
                    '    return flag_is_active(request, "direct-flag")\n'
                ),
                "aliased.py": (
                    "import waffle as wf\n"
                    "from waffle import (\n"
                    "    switch_is_active as sw_on,\n"
                    "    sample_is_active as smp_on,\n"
                    "    flag_is_active as flg_on,\n"
                    ")\n\n"
                    "def check(request):\n"
                    '    return (\n'
                    '        wf.switch_is_active("alias-mod-switch"),\n'
                    '        sw_on("alias-fn-switch"),\n'
                    '        smp_on("alias-fn-sample"),\n'
                    '        flg_on(request, "alias-fn-flag"),\n'
                    "    )\n"
                ),
            },
        )
        usages = discover_flags(src)
        found = {(u.flag_name, u.file_name, u.function_name) for u in usages}
        assert found == {
            ("direct-switch", "direct.py", "run"),
            ("direct-sample", "direct.py", "run"),
            ("direct-flag", "direct.py", "run"),
            ("alias-mod-switch", "aliased.py", "check"),
            ("alias-fn-switch", "aliased.py", "check"),
            ("alias-fn-sample", "aliased.py", "check"),
            ("alias-fn-flag", "aliased.py", "check"),
        }, found


def check_conditional_branches_and_hyphenated_names() -> None:
    with tempfile.TemporaryDirectory() as tmpdir:
        src = Path(tmpdir)
        _write_files(
            src,
            {
                "pipeline.py": (
                    "import waffle\n\n"
                    "def stage_one(ctx):\n"
                    '    if not waffle.switch_is_active("enable-new-auth"):\n'
                    '        ctx["auth_token"] = "tok"\n\n'
                    "def stage_two(request, ctx):\n"
                    '    if waffle.flag_is_active(request, "strict-token-check"):\n'
                    '        if not ctx.get("auth_token"):\n'
                    '            raise RuntimeError("Missing auth_token")\n'
                    '        return ctx["auth_token"]\n'
                    '    return "ok"\n\n'
                    "def run_flow(request, ctx):\n"
                    "    stage_one(ctx)\n"
                    "    return stage_two(request, ctx)\n\n"
                    "def route_llm(text):\n"
                    '    if waffle.switch_is_active("auto-question-classifier"):\n'
                    '        return "classify"\n'
                    '    elif waffle.switch_is_active("flagit-spam-autoflag"):\n'
                    '        return "audit"\n'
                    '    return "none"\n\n'
                    "def independent_safe(cfg):\n"
                    '    if waffle.switch_is_active("safe-alpha"):\n'
                    '        cfg["alpha_only"] = 1\n'
                    '    if waffle.sample_is_active("safe-beta"):\n'
                    '        cfg["beta_only"] = 2\n'
                )
            },
        )
        report = detect_risks(src)
        pairs = _pair_map(report)

        high_pair = pairs["enable-new-auth+strict-token-check"]
        assert high_pair.risk_level == "HIGH", high_pair
        assert high_pair.risk_score >= 70, high_pair
        assert "auth_token" in high_pair.shared_symbols

        precedence = pairs["auto-question-classifier+flagit-spam-autoflag"]
        assert "CONDITIONAL_PRECEDENCE" in {e.signal_type for e in precedence.evidence}, precedence

        safe_pair = pairs["safe-alpha+safe-beta"]
        assert safe_pair.risk_level == "LOW", safe_pair


def check_class_methods_and_module_scope() -> None:
    with tempfile.TemporaryDirectory() as tmpdir:
        src = Path(tmpdir)
        _write_files(
            src,
            {
                "service.py": (
                    "import waffle\n"
                    "from waffle import flag_is_active\n\n"
                    "class AccountController:\n"
                    "    def __init__(self, request):\n"
                    "        self.request = request\n"
                    "        self.profile = None\n\n"
                    "    def prepare(self):\n"
                    '        if waffle.switch_is_active("cleanup-expired-users"):\n'
                    '            self.status = "pruned"\n'
                    "        else:\n"
                    '            self.profile = {"ok": True}\n\n'
                    "    def render(self):\n"
                    '        if flag_is_active(self.request, "profile-strict-view"):\n'
                    "            if not self.profile:\n"
                    '                raise ValueError("Missing profile")\n'
                    "            return self.profile\n"
                    "        return {}\n\n"
                    "    def execute(self):\n"
                    "        self.prepare()\n"
                    "        return self.render()\n"
                ),
                "mod_flags.py": (
                    "import waffle\n\n"
                    'if waffle.switch_is_active("mod-switch-a"):\n'
                    "    MOD_A = True\n"
                    'if waffle.sample_is_active("mod-sample-b"):\n'
                    "    MOD_B = True\n"
                ),
            },
        )
        usages = discover_flags(src)
        found = {(u.flag_name, u.file_name, u.function_name) for u in usages}
        assert {
            ("cleanup-expired-users", "service.py", "AccountController.prepare"),
            ("profile-strict-view", "service.py", "AccountController.render"),
            ("mod-switch-a", "mod_flags.py", "<module>"),
            ("mod-sample-b", "mod_flags.py", "<module>"),
        } == found, found

        report = detect_risks(src)
        pairs = _pair_map(report)
        cls_pair = pairs["cleanup-expired-users+profile-strict-view"]
        assert cls_pair.risk_level == "HIGH", cls_pair
        assert pairs["mod-sample-b+mod-switch-a"].risk_level == "LOW"


def check_dynamic_names_reported_as_unsupported() -> None:
    with tempfile.TemporaryDirectory() as tmpdir:
        src = Path(tmpdir)
        _write_files(
            src,
            {
                "dyn.py": (
                    "import waffle\n"
                    "from waffle import switch_is_active\n\n"
                    'DARK_MODE_FLAG = "dark-mode"\n\n'
                    "def run(request, name):\n"
                    "    a = waffle.switch_is_active(name)\n"
                    '    b = waffle.sample_is_active(f"rollout-{name}")\n'
                    "    c = waffle.flag_is_active(request, DARK_MODE_FLAG)\n"
                    "    d = switch_is_active(name)\n"
                    '    e = waffle.switch_is_active("")\n'
                    '    f = waffle.flag_is_active("missing-request-arg")\n'
                    "    return (a, b, c, d, e, f)\n"
                )
            },
        )
        usages, diag = discover_flags_with_diagnostics(src)
        assert usages == [], f"Dynamic/invalid Waffle args should not invent flags: {usages}"
        patterns = {p["pattern"] for p in diag.unsupported_patterns}
        assert patterns == {
            "waffle.switch_is_active(<dynamic>)",
            "waffle.sample_is_active(<dynamic>)",
            "waffle.flag_is_active(<dynamic>)",
        }, patterns


def check_unrelated_functions_ignored() -> None:
    with tempfile.TemporaryDirectory() as tmpdir:
        src = Path(tmpdir)
        _write_files(
            src,
            {
                "unimported.py": (
                    "def check(request, other):\n"
                    '    a = switch_is_active("not-waffle")\n'
                    '    b = sample_is_active("not-waffle")\n'
                    '    c = flag_is_active(request, "not-waffle")\n'
                    '    d = other.switch_is_active("not-waffle")\n'
                    '    e = waffle.switch_is_active("not-imported")\n'
                    "    return (a, b, c, d, e)\n"
                ),
                "local_shadow.py": (
                    "import custom.waffle as waffle\n"
                    "from .waffle import switch_is_active as local_sw\n"
                    "from pkg.waffle import sample_is_active\n\n"
                    "def run():\n"
                    '    return waffle.switch_is_active("local-a"), local_sw("local-b"), sample_is_active("local-c")\n'
                ),
                "mock_param.py": (
                    "from waffle import switch_is_active\n\n"
                    "def test_mock(self, switch_is_active, waffle):\n"
                    '    switch_is_active("mocked-flag")\n'
                    '    waffle.sample_is_active("mocked-sample")\n'
                ),
            },
        )
        usages, diag = discover_flags_with_diagnostics(src)
        assert usages == [], f"Unexpected flags from unrelated Waffle lookalikes: {usages}"
        assert diag.unsupported_patterns == [], diag.unsupported_patterns


def check_existing_request_feature_and_is_enabled_preserved() -> None:
    sample_usages = discover_flags(SAMPLE_APP)
    assert [u.flag_name for u in sample_usages] == [
        "NEW_PAYMENT",
        "NEW_ORDER_FLOW",
        "DISCOUNT_ENGINE",
        "INVENTORY_SYNC",
    ]
    sample_report = detect_risks(SAMPLE_APP)
    assert _pair_map(sample_report)["NEW_ORDER_FLOW+NEW_PAYMENT"].risk_score == 90

    with tempfile.TemporaryDirectory() as tmpdir:
        src = Path(tmpdir)
        _write_files(
            src,
            {
                "mixed.py": (
                    "import waffle\n\n"
                    'LEGACY = "LEGACY"\n'
                    "def handle(request):\n"
                    "    return (\n"
                    "        is_enabled(LEGACY),\n"
                    '        request.feature("pyramid-flag"),\n'
                    '        waffle.switch_is_active("waffle-switch"),\n'
                    "    )\n"
                )
            },
        )
        usages = discover_flags(src)
        assert sorted(u.flag_name for u in usages) == [
            "LEGACY",
            "pyramid-flag",
            "waffle-switch",
        ], usages


def check_waffle_decorators_and_negative_cases() -> None:
    with tempfile.TemporaryDirectory() as tmpdir:
        src = Path(tmpdir)
        _write_files(
            src,
            {
                "views.py": (
                    "import waffle.decorators\n"
                    "import waffle.decorators as wd\n"
                    "from waffle import decorators as wdec\n"
                    "from waffle.decorators import waffle_flag, waffle_switch as ws\n\n"
                    '@waffle.decorators.waffle_switch("banner-beta")\n'
                    '@waffle_flag("new-checkout", redirect_to="/")\n'
                    "def checkout_view(request):\n"
                    "    return True\n\n"
                    '@ws(switch_name="alias-switch")\n'
                    "def aliased_view(request):\n"
                    "    return False\n\n"
                    "class OrderView:\n"
                    '    @wd.waffle_switch("class-switch")\n'
                    '    @wdec.waffle_flag(flag_name="class-flag")\n'
                    "    def post(self, request):\n"
                    "        return None\n"
                ),
                "dynamic_dec.py": (
                    "from waffle.decorators import waffle_flag, waffle_switch\n\n"
                    'FLAG_VAR = "dyn-flag"\n\n'
                    "@waffle_switch(FLAG_VAR)\n"
                    "@waffle_flag(get_name())\n"
                    "def dyn_view(request):\n"
                    "    return None\n"
                ),
                "unrelated_dec.py": (
                    "from custom_pkg.decorators import waffle_switch\n"
                    "from .decorators import waffle_flag\n\n"
                    "def local_dec(name):\n"
                    "    return lambda fn: fn\n\n"
                    '@waffle_switch("ignored-custom")\n'
                    '@waffle_flag("ignored-relative")\n'
                    '@local_dec("ignored-local")\n'
                    "def plain_view(request):\n"
                    "    return None\n"
                ),
                "unimported_dec.py": (
                    '@waffle_switch("ignored-unimported")\n'
                    '@waffle_flag("ignored-unimported-flag")\n'
                    "def raw_view(request):\n"
                    "    return None\n"
                ),
            },
        )
        usages, diag = discover_flags_with_diagnostics(src)
        by_flag = {u.flag_name: (u.file_name, u.function_name) for u in usages}
        assert by_flag == {
            "banner-beta": ("views.py", "checkout_view"),
            "new-checkout": ("views.py", "checkout_view"),
            "alias-switch": ("views.py", "aliased_view"),
            "class-switch": ("views.py", "OrderView.post"),
            "class-flag": ("views.py", "OrderView.post"),
        }, by_flag

        dyn_patterns = {p["pattern"] for p in diag.unsupported_patterns}
        assert dyn_patterns == {
            "waffle.waffle_switch(<dynamic>)",
            "waffle.waffle_flag(<dynamic>)",
        }, dyn_patterns

        graph = build_graph(src)
        assert graph.has_edge("flag:banner-beta", "function:views.py:checkout_view")
        assert graph.has_edge("flag:class-switch", "function:views.py:OrderView.post")

        report = detect_risks(src)
        banner_checkout = _pair_map(report)["banner-beta+new-checkout"]
        assert banner_checkout.risk_level == "LOW"
        assert "checkout_view" in banner_checkout.affected_functions


def main() -> int:
    check_switches_samples_and_flags()
    check_direct_and_aliased_imports()
    check_conditional_branches_and_hyphenated_names()
    check_class_methods_and_module_scope()
    check_dynamic_names_reported_as_unsupported()
    check_unrelated_functions_ignored()
    check_existing_request_feature_and_is_enabled_preserved()
    check_waffle_decorators_and_negative_cases()
    print("Django Waffle static recognition regression tests: all 8 test groups passed.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
