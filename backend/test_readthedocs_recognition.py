"""Regression tests for conservative static Read the Docs `has_feature(Feature.X)` recognition.

Covers:
1. Basic Feature enum / model constant calls (`project.has_feature(Feature.X)`)
2. Multiple distinct features
3. Repeated checks (deduplicated within scope, preserved across scopes)
4. Import aliases and relative imports preserving canonical `Feature.<MEMBER>` identity
5. Conditional branches (`if/not`, state omission + exception HIGH, `if/elif` precedence, safe LOW)
6. Class methods (`self.project.has_feature(...)` and `Project.self.has_feature(...)`)
7. Module-level checks (`<module>`)
8. Dynamic feature references and unverified members reported in `unsupported_patterns`
9. Unrelated `has_feature(...)` methods ignored cleanly
10. Existing `is_enabled(...)`, `request.feature(...)`, and Django Waffle recognition preserved

From the flaglens folder:

    python backend/test_readthedocs_recognition.py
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


_FEATURE_MODELS = (
    "from enum import Enum, auto\n\n"
    "class Feature:\n"
    '    USE_BUILD_ISOLATED = "use_build_isolated"\n'
    '    KEEP_BUILD_ISOLATED_INSTANCE = "keep_build_isolated_instance"\n'
    '    BUILD_FULL_CLEAN = "build_full_clean"\n'
    '    TERMINATE_INSTANCE_ON_BUILD_FINISH = "terminate_instance_on_build_finish"\n'
    '    SKIP_SYNC_VERSIONS = "skip_sync_versions"\n'
    '    ALLOW_DIRECT_ARTIFACTS_UPLOAD = "allow_direct_artifacts_upload"\n'
    '    BUILD_NO_ACKS_LATE = "build_no_acks_late"\n'
    "    FEATURES = ((USE_BUILD_ISOLATED, 'Isolated'),)\n\n"
    "class Project:\n"
    "    def has_feature(self, feature_id):\n"
    "        return False\n\n"
    "    def allows_direct(self):\n"
    "        return self.has_feature(Feature.ALLOW_DIRECT_ARTIFACTS_UPLOAD)\n"
)


def check_basic_and_multiple_features() -> None:
    with tempfile.TemporaryDirectory() as tmpdir:
        src = Path(tmpdir)
        _write_files(
            src,
            {
                "readthedocs/__init__.py": "",
                "readthedocs/projects/__init__.py": "",
                "readthedocs/projects/models.py": _FEATURE_MODELS,
                "readthedocs/core/views.py": (
                    "from readthedocs.projects.models import Feature\n\n"
                    "def trigger(project, build, parent_project):\n"
                    "    a = project.has_feature(Feature.USE_BUILD_ISOLATED)\n"
                    "    b = build.project.has_feature(Feature.KEEP_BUILD_ISOLATED_INSTANCE)\n"
                    "    c = parent_project.has_feature(Feature.SKIP_SYNC_VERSIONS)\n"
                    "    return (a, b, c)\n"
                ),
            },
        )
        usages, diag = discover_flags_with_diagnostics(src)
        found = {(u.flag_name, u.file_name, u.function_name) for u in usages}
        assert found == {
            ("Feature.ALLOW_DIRECT_ARTIFACTS_UPLOAD", "readthedocs/projects/models.py", "Project.allows_direct"),
            ("Feature.USE_BUILD_ISOLATED", "readthedocs/core/views.py", "trigger"),
            ("Feature.KEEP_BUILD_ISOLATED_INSTANCE", "readthedocs/core/views.py", "trigger"),
            ("Feature.SKIP_SYNC_VERSIONS", "readthedocs/core/views.py", "trigger"),
        }, found
        assert diag.unsupported_patterns == []

        graph = build_graph(src)
        assert graph.has_edge("flag:Feature.USE_BUILD_ISOLATED", "function:readthedocs/core/views.py:trigger")
        report = detect_risks(src)
        assert report.total_flags == 4
        assert report.total_pairs_analyzed == 6


def check_repeated_and_aliased_identity() -> None:
    with tempfile.TemporaryDirectory() as tmpdir:
        src = Path(tmpdir)
        _write_files(
            src,
            {
                "readthedocs/__init__.py": "",
                "readthedocs/projects/__init__.py": "",
                "readthedocs/projects/models.py": _FEATURE_MODELS,
                "readthedocs/projects/tasks/__init__.py": "",
                "readthedocs/projects/tasks/mixins.py": (
                    "from ..models import Feature as RTDFeature\n"
                    "import readthedocs.projects.models as rtd_models\n"
                    "import readthedocs.projects.models\n\n"
                    "def prepare(project):\n"
                    "    x = project.has_feature(RTDFeature.USE_BUILD_ISOLATED)\n"
                    "    y = project.has_feature(rtd_models.Feature.USE_BUILD_ISOLATED)\n"
                    "    return x or y\n\n"
                    "def finish(project):\n"
                    "    return project.has_feature(readthedocs.projects.models.Feature.USE_BUILD_ISOLATED)\n"
                ),
            },
        )
        usages = discover_flags(src)
        assert [(u.flag_name, u.function_name) for u in usages] == [
            ("Feature.ALLOW_DIRECT_ARTIFACTS_UPLOAD", "Project.allows_direct"),
            ("Feature.USE_BUILD_ISOLATED", "finish"),
            ("Feature.USE_BUILD_ISOLATED", "prepare"),
        ], usages
        report = detect_risks(src)
        assert report.total_flags == 2
        assert report.total_pairs_analyzed == 1


def check_conditional_branches_and_class_methods() -> None:
    with tempfile.TemporaryDirectory() as tmpdir:
        src = Path(tmpdir)
        _write_files(
            src,
            {
                "rtd_models.py": _FEATURE_MODELS,
                "pipeline.py": (
                    "from rtd_models import Feature\n\n"
                    "class BuildTask:\n"
                    "    def __init__(self, data):\n"
                    "        self.data = data\n"
                    "        self.project = data\n"
                    "        self.workspace_token = None\n\n"
                    "    def prepare(self):\n"
                    "        if not self.data.project.has_feature(Feature.BUILD_FULL_CLEAN):\n"
                    '            self.workspace_token = "cached"\n\n'
                    "    def execute(self):\n"
                    "        if self.project.has_feature(Feature.TERMINATE_INSTANCE_ON_BUILD_FINISH):\n"
                    "            if not self.workspace_token:\n"
                    '                raise RuntimeError("Missing workspace_token")\n'
                    "            return self.workspace_token\n"
                    '        return "ok"\n\n'
                    "    def run(self):\n"
                    "        self.prepare()\n"
                    "        return self.execute()\n\n"
                    "def dispatch(project):\n"
                    "    if project.has_feature(Feature.SKIP_SYNC_VERSIONS):\n"
                    '        return "skip"\n'
                    "    elif project.has_feature(Feature.USE_BUILD_ISOLATED):\n"
                    '        return "isolated"\n'
                    '    return "default"\n\n'
                    "def independent_safe(project, cfg):\n"
                    "    if project.has_feature(Feature.BUILD_NO_ACKS_LATE):\n"
                    '        cfg["acks"] = False\n'
                    "    if project.has_feature(Feature.KEEP_BUILD_ISOLATED_INSTANCE):\n"
                    '        cfg["keep"] = True\n'
                ),
            },
        )
        report = detect_risks(src)
        pairs = _pair_map(report)

        high_pair = pairs["Feature.BUILD_FULL_CLEAN+Feature.TERMINATE_INSTANCE_ON_BUILD_FINISH"]
        assert high_pair.risk_level == "HIGH", high_pair
        assert high_pair.risk_score >= 70, high_pair

        prec = pairs["Feature.SKIP_SYNC_VERSIONS+Feature.USE_BUILD_ISOLATED"]
        assert "CONDITIONAL_PRECEDENCE" in {e.signal_type for e in prec.evidence}, prec

        safe_pair = pairs["Feature.BUILD_NO_ACKS_LATE+Feature.KEEP_BUILD_ISOLATED_INSTANCE"]
        assert safe_pair.risk_level == "LOW", safe_pair


def check_module_level_checks() -> None:
    with tempfile.TemporaryDirectory() as tmpdir:
        src = Path(tmpdir)
        _write_files(
            src,
            {
                "models.py": _FEATURE_MODELS,
                "boot.py": (
                    "from models import Feature\n\n"
                    "project = object()\n"
                    "if project.has_feature(Feature.USE_BUILD_ISOLATED):\n"
                    "    ISOLATED = True\n"
                    "if project.has_feature(Feature.SKIP_SYNC_VERSIONS):\n"
                    "    SKIP_VERS = True\n"
                ),
            },
        )
        usages = discover_flags(src)
        mod_usages = {(u.flag_name, u.function_name) for u in usages if u.file_name == "boot.py"}
        assert mod_usages == {
            ("Feature.USE_BUILD_ISOLATED", "<module>"),
            ("Feature.SKIP_SYNC_VERSIONS", "<module>"),
        }, mod_usages

        report = detect_risks(src)
        assert _pair_map(report)["Feature.SKIP_SYNC_VERSIONS+Feature.USE_BUILD_ISOLATED"].risk_level == "LOW"


def check_dynamic_feature_args_reported() -> None:
    with tempfile.TemporaryDirectory() as tmpdir:
        src = Path(tmpdir)
        _write_files(
            src,
            {
                "models.py": (
                    "class Feature:\n"
                    '    USE_BUILD_ISOLATED = "use_build_isolated"\n\n'
                    "class Project:\n"
                    "    def has_feature(self, feature):\n"
                    "        return False\n\n"
                    "    def get_feature_value(self, feature, pos, neg):\n"
                    "        return pos if self.has_feature(feature) else neg\n"
                ),
                "checks.py": (
                    "from models import Feature\n\n"
                    "def run(project, feature):\n"
                    "    a = project.has_feature(feature.feature_id)\n"
                    "    b = project.has_feature(Feature.NOT_A_DEFINED_MEMBER)\n"
                    '    c = project.has_feature("use_build_isolated")\n'
                    "    return (a, b, c)\n"
                ),
            },
        )
        usages, diag = discover_flags_with_diagnostics(src)
        assert usages == [], f"Dynamic/unverified has_feature calls must not invent flags: {usages}"
        patterns = {p["pattern"] for p in diag.unsupported_patterns}
        assert "project.has_feature(<dynamic>)" in patterns, diag.unsupported_patterns


def check_unrelated_has_feature_methods_ignored() -> None:
    with tempfile.TemporaryDirectory() as tmpdir:
        src = Path(tmpdir)
        _write_files(
            src,
            {
                "models.py": (
                    "class Feature:\n"
                    '    USE_BUILD_ISOLATED = "use_build_isolated"\n'
                ),
                "gis.py": (
                    "from models import Feature\n\n"
                    "class OtherEnum:\n"
                    '    ROADS = "roads"\n\n'
                    "class GeoLayer:\n"
                    "    def has_feature(self, key):\n"
                    "        return False\n\n"
                    "    def inspect(self):\n"
                    '        return self.has_feature("roads")\n\n'
                    "def check(layer, dataset, widget, project):\n"
                    '    a = layer.has_feature("roads")\n'
                    "    b = dataset.has_feature(OtherEnum.ROADS)\n"
                    "    c = widget.has_feature(Feature.USE_BUILD_ISOLATED)\n"
                    "    d = project.has_feature(OtherEnum.ROADS)\n"
                    "    return (a, b, c, d)\n"
                ),
            },
        )
        usages, diag = discover_flags_with_diagnostics(src)
        assert usages == [], f"Unrelated has_feature calls produced flags: {usages}"
        # Only `project.has_feature(OtherEnum.ROADS)` has a project receiver (unverified enum arg).
        assert len(diag.unsupported_patterns) == 1, diag.unsupported_patterns
        assert diag.unsupported_patterns[0]["line_number"] == 17


def check_existing_flag_mechanisms_preserved() -> None:
    sample_report = detect_risks(SAMPLE_APP)
    assert _pair_map(sample_report)["NEW_ORDER_FLOW+NEW_PAYMENT"].risk_score == 90

    with tempfile.TemporaryDirectory() as tmpdir:
        src = Path(tmpdir)
        _write_files(
            src,
            {
                "models.py": _FEATURE_MODELS,
                "mixed.py": (
                    "import waffle\n"
                    "from models import Feature\n\n"
                    'LEGACY = "LEGACY"\n'
                    "def handle(request, project):\n"
                    "    return (\n"
                    "        is_enabled(LEGACY),\n"
                    '        request.feature("pyramid-flag"),\n'
                    '        waffle.switch_is_active("waffle-switch"),\n'
                    "        project.has_feature(Feature.USE_BUILD_ISOLATED),\n"
                    "    )\n"
                ),
            },
        )
        usages = discover_flags(src)
        assert sorted(u.flag_name for u in usages if u.file_name == "mixed.py") == [
            "Feature.USE_BUILD_ISOLATED",
            "LEGACY",
            "pyramid-flag",
            "waffle-switch",
        ], usages


def main() -> int:
    check_basic_and_multiple_features()
    check_repeated_and_aliased_identity()
    check_conditional_branches_and_class_methods()
    check_module_level_checks()
    check_dynamic_feature_args_reported()
    check_unrelated_has_feature_methods_ignored()
    check_existing_flag_mechanisms_preserved()
    print("Read the Docs Feature.has_feature static recognition regression tests: all 7 test groups passed.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
