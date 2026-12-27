"""Show that flag discovery works on sample_app.

From the flaglens folder:

    python backend/test_discovery.py

The script prints the report, checks the four real flag checks, and checks
that comments and ordinary strings are ignored.
"""

import sys
import tempfile
from pathlib import Path
from unittest.mock import patch

from app.dependencies.analyzer import build_graph
from app.discovery.scanner import discover_flags, discover_flags_with_diagnostics, format_report
from app.risk.detector import detect_risks

SAMPLE_APP = Path(__file__).resolve().parents[1] / "sample_app"

# The only real checks in the demo store. Other mentions are comments,
# docstrings, labels, or the flag definitions themselves.
EXPECTED = [
    ("NEW_PAYMENT", "payment.py", "charge"),
    ("NEW_ORDER_FLOW", "orders.py", "place_order"),
    ("DISCOUNT_ENGINE", "discount.py", "apply_discount"),
    ("INVENTORY_SYNC", "inventory.py", "sync_inventory"),
]


def _as_tuples(usages):
    return [(item.flag_name, item.file_name, item.function_name) for item in usages]


def check_sample_app():
    usages = discover_flags(SAMPLE_APP)
    print(format_report(usages))
    print()
    found = _as_tuples(usages)
    if found != EXPECTED:
        print("sample_app did not match the expected flag checks.")
        print(f"Expected: {EXPECTED}")
        print(f"Found:    {found}")
        return False
    print("sample_app: found the four real flag checks.")
    return True


def check_comments_and_strings_are_ignored():
    """A tiny fake project where the same names appear in several ways."""
    source = '''
NEW_PAYMENT = "NEW_PAYMENT"
NEW_ORDER_FLOW = "NEW_ORDER_FLOW"
DISCOUNT_ENGINE = "DISCOUNT_ENGINE"
INVENTORY_SYNC = "INVENTORY_SYNC"

# NEW_PAYMENT is mentioned in this comment and must be ignored.
MESSAGE = "NEW_ORDER_FLOW is only a string here"

def checkout():
    """Docstring mentions DISCOUNT_ENGINE but is not a flag check."""
    note = "INVENTORY_SYNC"
    if is_enabled(NEW_PAYMENT):
        return note

def charge():
    # A string passed into is_enabled is a real check.
    return is_enabled("NEW_ORDER_FLOW")

def label_only():
    return "NEW_PAYMENT"
'''
    with tempfile.TemporaryDirectory() as folder:
        decoy = Path(folder) / "decoy.py"
        decoy.write_text(source, encoding="utf-8")
        found = _as_tuples(discover_flags(folder))

    expected = [
        ("NEW_PAYMENT", "decoy.py", "checkout"),
        ("NEW_ORDER_FLOW", "decoy.py", "charge"),
    ]
    if found != expected:
        print("Comments or plain strings were treated as flag checks.")
        print(f"Expected: {expected}")
        print(f"Found:    {found}")
        return False
    print("comments and plain strings: ignored.")
    print("is_enabled(NEW_PAYMENT) and is_enabled(\"NEW_ORDER_FLOW\"): found.")
    return True


def check_unreadable_python_files_skipped_with_warning() -> bool:
    print()
    print("=== File-access error handling ===")
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        valid_file = root / "valid_feature.py"
        valid_file.write_text(
            "def run(ctx):\n"
            "    if is_enabled('ALPHA_FLAG') and is_enabled('BETA_FLAG'):\n"
            "        ctx['ok'] = True\n",
            encoding="utf-8",
        )
        # Directory whose name ends with .py (mirrors .cookiecutter/includes/conf/gunicorn-dev.conf.py).
        (root / "dir_as_py.py").mkdir()

        usages, diagnostics = discover_flags_with_diagnostics(root)
        discovered_names = {u.flag_name for u in usages}
        if discovered_names != {"ALPHA_FLAG", "BETA_FLAG"}:
            print(f"FAIL: unexpected flags with .py directory present: {sorted(discovered_names)}")
            return False
        if not diagnostics.unreadable_files or not any(
            "unreadable Python path" in w for w in diagnostics.warnings
        ):
            print(f"FAIL: expected warning for .py directory, got warnings={diagnostics.warnings}")
            return False

        # Valid file alongside simulated PermissionError and OSError files.
        perm_file = root / "locked_perm.py"
        perm_file.write_text("if is_enabled('HIDDEN_PERM'):\n    pass\n", encoding="utf-8")
        oserr_file = root / "broken_os.py"
        oserr_file.write_text("if is_enabled('HIDDEN_OS'):\n    pass\n", encoding="utf-8")

        orig_read_text = Path.read_text

        def fake_read_text(self: Path, *args, **kwargs):
            if self.name == "locked_perm.py":
                raise PermissionError(13, "Permission denied", str(self))
            if self.name == "broken_os.py":
                raise OSError(5, "Input/output error", str(self))
            return orig_read_text(self, *args, **kwargs)

        with patch.object(Path, "read_text", fake_read_text):
            usages2, diag2 = discover_flags_with_diagnostics(root)
            graph = build_graph(root, skip_syntax_errors=True)
            risk_report = detect_risks(root, skip_syntax_errors=True)

        if {u.flag_name for u in usages2} != {"ALPHA_FLAG", "BETA_FLAG"}:
            print(f"FAIL: expected only valid flags after skipping unreadable files, got {usages2}")
            return False
        skipped_files = {item["file_name"] for item in diag2.unreadable_files}
        if not {"dir_as_py.py", "locked_perm.py", "broken_os.py"}.issubset(skipped_files):
            print(f"FAIL: missing unreadable entries: {diag2.unreadable_files}")
            return False
        node_labels = {attrs.get("label") for _, attrs in graph.nodes(data=True)}
        if "ALPHA_FLAG" not in node_labels or "BETA_FLAG" not in node_labels:
            print(f"FAIL: dependency graph missing valid flags when unreadable files skipped: {node_labels}")
            return False
        if len(risk_report.risks) != 1:
            print(f"FAIL: expected 1 risk pair from valid file, got {risk_report.risks}")
            return False

        # Unrelated programming errors must not be silently swallowed.
        def unexpected_bug_read_text(self: Path, *args, **kwargs):
            if self.name == "locked_perm.py":
                raise RuntimeError("unexpected programming error")
            return orig_read_text(self, *args, **kwargs)

        with patch.object(Path, "read_text", unexpected_bug_read_text):
            try:
                discover_flags_with_diagnostics(root)
                print("FAIL: RuntimeError was unexpectedly suppressed")
                return False
            except RuntimeError:
                pass

    print("unreadable .py paths (dir, PermissionError, OSError): skipped with warnings.")
    print("valid sibling flags, graph, risks preserved; unrelated RuntimeError propagated.")
    return True


def check_parsed_project_reuse_and_strict_mode():
    """Verify single-parse context strict/safe behavior and root validation."""
    from app.dependencies.analyzer import build_graph, collect_unsupported_constructs
    from app.discovery.scanner import (
        discover_flags,
        discover_flags_with_bundle,
        discover_flags_with_diagnostics,
        parse_project,
        validate_parsed_project_root,
    )
    from app.risk.detector import detect_risks

    with tempfile.TemporaryDirectory() as tmpdir:
        base = Path(tmpdir)
        proj_a = base / "proj_a"
        proj_b = base / "proj_b"
        proj_a.mkdir()
        proj_b.mkdir()

        (proj_a / "valid.py").write_text(
            "FLAG_A = 'FLAG_A'\n"
            "FLAG_B = 'FLAG_B'\n"
            "def apply(state):\n"
            "    if is_enabled(FLAG_A):\n"
            "        state['x'] = 1\n"
            "    if is_enabled(FLAG_B):\n"
            "        state['x'] = 2\n",
            encoding="utf-8",
        )
        (proj_a / "broken.py").write_text("def oops(:\n    pass\n", encoding="utf-8")
        (proj_b / "other.py").write_text(
            "FLAG_OTHER = 'FLAG_OTHER'\n"
            "def f():\n    return is_enabled(FLAG_OTHER)\n",
            encoding="utf-8",
        )

        parsed_a = parse_project(proj_a)
        assert len(parsed_a.parsed_files) == 1
        assert len(parsed_a.syntax_errors) == 1
        assert parsed_a.strict_error is not None

        # Strict callers fail when parsed_project recorded a SyntaxError
        for fn in (
            lambda: discover_flags(proj_a, parsed_project=parsed_a),
            lambda: build_graph(proj_a, skip_syntax_errors=False, parsed_project=parsed_a),
            lambda: detect_risks(proj_a, skip_syntax_errors=False, parsed_project=parsed_a),
        ):
            try:
                fn()
                print("FAIL: expected SyntaxError in strict mode with cached ParsedProject")
                return False
            except SyntaxError:
                pass

        # Safe callers reuse parsed_a without error
        bundle_a = discover_flags_with_bundle(proj_a, parsed_project=parsed_a, skip_syntax_errors=True)
        usages_a, diag_a = discover_flags_with_diagnostics(proj_a, parsed_project=parsed_a)
        assert len(usages_a) == len(bundle_a.usages) == 2
        assert len(diag_a.syntax_errors) == 1
        constructs_a = collect_unsupported_constructs(proj_a, parsed_project=parsed_a)
        assert isinstance(constructs_a, list)
        graph_a = build_graph(
            proj_a, skip_syntax_errors=True, parsed_project=parsed_a, discovery_bundle=bundle_a
        )
        report_a = detect_risks(
            proj_a,
            skip_syntax_errors=True,
            parsed_project=parsed_a,
            discovery_bundle=bundle_a,
            precomputed_graph=graph_a,
        )
        assert report_a.total_pairs_analyzed == 1

        # Cross-project root mismatch must be rejected immediately
        for bad_call in (
            lambda: validate_parsed_project_root(parsed_a, proj_b),
            lambda: build_graph(proj_b, skip_syntax_errors=True, parsed_project=parsed_a),
            lambda: detect_risks(proj_b, skip_syntax_errors=True, discovery_bundle=bundle_a),
        ):
            try:
                bad_call()
                print("FAIL: expected ValueError on ParsedProject root mismatch")
                return False
            except ValueError:
                pass

    print("parsed project strict/safe reuse & root containment checks: PASSED.")
    return True


def check_dynamic_is_enabled_diagnostics():
    """Verify unresolved is_enabled(<dynamic>) emits diagnostics without inventing flags."""
    with tempfile.TemporaryDirectory() as tmpdir:
        root = Path(tmpdir)
        (root / "app.py").write_text(
            "KNOWN_CONST = 'KNOWN_CONST'\n"
            "alias_var = KNOWN_CONST\n"
            "def is_enabled(flag):\n"
            "    return False\n"
            "def resolve_cases(flag_name, env, helper_obj):\n"
            "    if is_enabled('LITERAL_FLAG'):\n"
            "        pass\n"
            "    if is_enabled(KNOWN_CONST):\n"
            "        pass\n"
            "    if is_enabled(alias_var):\n"
            "        pass\n"
            "    if helper_obj.is_enabled():\n"
            "        pass\n"
            "    if is_enabled(flag_name):\n"
            "        return 1\n"
            "    if is_enabled(f'FLAG_{env}'):\n"
            "        return 2\n"
            "    return 0\n",
            encoding="utf-8",
        )
        usages, diagnostics = discover_flags_with_diagnostics(root)
        discovered_names = {u.flag_name for u in usages}
        if discovered_names != {"LITERAL_FLAG", "KNOWN_CONST"}:
            print(f"FAIL: expected only static flags, got {sorted(discovered_names)}")
            return False

        dyn_entries = [
            p for p in diagnostics.unsupported_patterns if p.get("pattern") == "is_enabled(<dynamic>)"
        ]
        dyn_lines = sorted(p.get("line_number") for p in dyn_entries)
        if dyn_lines != [14, 16]:
            print(f"FAIL: expected dynamic is_enabled diagnostics at lines [14, 16], got {dyn_entries}")
            return False
        if not all(p.get("file_name") == "app.py" for p in dyn_entries):
            print(f"FAIL: missing file_name on dynamic diagnostics: {dyn_entries}")
            return False
        if not any("unsupported or dynamic feature-flag" in w for w in diagnostics.warnings):
            print(f"FAIL: expected unsupported-pattern summary warning, got {diagnostics.warnings}")
            return False

        graph = build_graph(root, skip_syntax_errors=True)
        flag_nodes = [
            attrs["label"] for _nid, attrs in graph.nodes(data=True) if attrs.get("kind") == "flag"
        ]
        if set(flag_nodes) != {"LITERAL_FLAG", "KNOWN_CONST"}:
            print(f"FAIL: dynamic calls leaked into graph flags: {flag_nodes}")
            return False
        report = detect_risks(root, skip_syntax_errors=True, warnings=diagnostics.warnings)
        for pair in report.risks:
            if "flag_name" in pair.flags or any("FLAG_" in f for f in pair.flags):
                print(f"FAIL: dynamic argument turned into risk pair: {pair}")
                return False

    print("dynamic is_enabled(<dynamic>) diagnostics (positive & negative): PASSED.")
    return True


def main():
    sample_ok = check_sample_app()
    ignore_ok = check_comments_and_strings_are_ignored()
    file_access_ok = check_unreadable_python_files_skipped_with_warning()
    reuse_ok = check_parsed_project_reuse_and_strict_mode()
    dynamic_ok = check_dynamic_is_enabled_diagnostics()
    if sample_ok and ignore_ok and file_access_ok and reuse_ok and dynamic_ok:
        return 0
    return 1


if __name__ == "__main__":
    sys.exit(main())
