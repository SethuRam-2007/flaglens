"""Generate targeted pytest files from data/risks.json."""

from dataclasses import asdict, dataclass
from datetime import datetime, timezone
import json
from pathlib import Path
import re
from typing import Any


SCHEMA_VERSION = "1.0"
DEFAULT_ENTRY_POINT = "checkout.py::checkout"


@dataclass(frozen=True)
class GeneratedTestArtifact:
    """Metadata describing one generated pytest file."""

    kind: str  # "interaction" or "baseline"
    pair: list[str]
    flags: list[str]
    risk_level: str | None
    risk_score: int | None
    entry_point: str
    expected_exception: str | None
    test_name: str
    test_file: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class TestGenerationResult:
    """Complete output of running Module 4 test generation."""

    schema_version: str
    generated_at: str
    source_risks: str
    output_dir: str
    interaction_tests: list[GeneratedTestArtifact]
    baseline_tests: list[GeneratedTestArtifact]

    @property
    def total_tests(self) -> int:
        return len(self.interaction_tests) + len(self.baseline_tests)

    def to_metadata_dict(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "generated_at": self.generated_at,
            "source_risks": self.source_risks,
            "output_dir": self.output_dir,
            "total_tests": self.total_tests,
            "high_risk_tests": len(self.interaction_tests),
            "baseline_tests_count": len(self.baseline_tests),
            "tests": [
                item.to_dict()
                for item in (*self.interaction_tests, *self.baseline_tests)
            ],
            "interaction_tests": [item.to_dict() for item in self.interaction_tests],
            "baseline_tests": [item.to_dict() for item in self.baseline_tests],
        }


def generate_tests(
    risks_path: str | Path,
    source_dir: str | Path,
    output_dir: str | Path,
    project_root: str | Path | None = None,
) -> TestGenerationResult:
    """Read risks.json and generate targeted interaction and baseline pytest files."""
    risks_file = Path(risks_path)
    if not risks_file.is_file():
        raise FileNotFoundError(f"Risk report not found: {risks_file}")

    source_path = Path(source_dir)
    if not source_path.is_dir():
        raise FileNotFoundError(f"Source directory not found: {source_path}")

    target_dir = Path(output_dir)
    target_dir.mkdir(parents=True, exist_ok=True)
    root_dir = Path(project_root) if project_root is not None else risks_file.resolve().parents[1]

    payload = json.loads(risks_file.read_text(encoding="utf-8"))
    risk_entries = payload.get("risks", [])

    has_inventory_reset = _function_exists(source_path / "inventory.py", "reset_inventory")
    source_rel = _relative_posix(source_path, root_dir)
    output_rel = _relative_posix(target_dir, root_dir)
    risks_rel = _relative_posix(risks_file, root_dir)

    interaction_tests: list[GeneratedTestArtifact] = []
    for entry in risk_entries:
        if not entry.get("should_generate_tests"):
            continue
        artifact = _write_interaction_test(
            entry=entry,
            target_dir=target_dir,
            output_rel=output_rel,
            source_rel=source_rel,
            has_inventory_reset=has_inventory_reset,
        )
        interaction_tests.append(artifact)

    all_flags = _collect_ordered_flags(risk_entries)
    baseline_entry_point = _infer_default_entry_point(risk_entries)
    baseline_tests: list[GeneratedTestArtifact] = []
    for flag_name in all_flags:
        artifact = _write_baseline_test(
            flag_name=flag_name,
            entry_point=baseline_entry_point,
            target_dir=target_dir,
            output_rel=output_rel,
            source_rel=source_rel,
            has_inventory_reset=has_inventory_reset,
        )
        baseline_tests.append(artifact)

    return TestGenerationResult(
        schema_version=SCHEMA_VERSION,
        generated_at=datetime.now(timezone.utc).astimezone().isoformat(timespec="seconds"),
        source_risks=risks_rel,
        output_dir=output_rel,
        interaction_tests=interaction_tests,
        baseline_tests=baseline_tests,
    )


def save_metadata(result: TestGenerationResult, output_path: str | Path) -> Path:
    """Save generated test metadata to data/generated_tests.json."""
    target = Path(output_path)
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(
        json.dumps(result.to_metadata_dict(), indent=2) + "\n",
        encoding="utf-8",
    )
    return target


def format_summary(result: TestGenerationResult) -> str:
    """Format a concise generation summary matching CLI expectations."""
    interaction_count = len(result.interaction_tests)
    baseline_count = len(result.baseline_tests)
    interaction_label = "test" if interaction_count == 1 else "tests"
    baseline_label = "test" if baseline_count == 1 else "tests"

    lines = [
        f"Generated {result.total_tests} tests",
        f"{interaction_count} high-risk interaction {interaction_label}",
        f"{baseline_count} baseline {baseline_label}",
    ]
    for item in (*result.interaction_tests, *result.baseline_tests):
        lines.append(f"  - {item.test_file} ({item.test_name})")
    return "\n".join(lines)


def _write_interaction_test(
    entry: dict[str, Any],
    target_dir: Path,
    output_rel: str,
    source_rel: str,
    has_inventory_reset: bool,
) -> GeneratedTestArtifact:
    flags = list(entry.get("flags", []))
    focus = entry.get("recommended_test_focus") or {}
    entry_point = focus.get("entry_point") or DEFAULT_ENTRY_POINT
    failure_signals = list(
        focus.get("expected_failure_signals") or entry.get("reachable_exceptions") or []
    )
    expected_exception = failure_signals[0] if failure_signals else None

    slug = "_".join(_slugify(flag) for flag in flags)
    file_name = f"test_{slug}.py"
    test_name = f"test_{slug}"

    content = _render_test_module(
        docstring=f"Auto-generated targeted interaction test for {' + '.join(flags)}.",
        source_rel=source_rel,
        entry_point=entry_point,
        flags=flags,
        test_name=test_name,
        test_doc=(
            f"Verify expected failure ({expected_exception}) when {' + '.join(flags)} are enabled."
            if expected_exception
            else f"Verify execution when {' + '.join(flags)} are enabled."
        ),
        expected_exception=expected_exception,
        has_inventory_reset=has_inventory_reset,
    )
    (target_dir / file_name).write_text(content, encoding="utf-8")

    return GeneratedTestArtifact(
        kind="interaction",
        pair=flags,
        flags=flags,
        risk_level=entry.get("risk_level"),
        risk_score=entry.get("risk_score"),
        entry_point=entry_point,
        expected_exception=expected_exception,
        test_name=test_name,
        test_file=f"{output_rel}/{file_name}",
    )


def _write_baseline_test(
    flag_name: str,
    entry_point: str,
    target_dir: Path,
    output_rel: str,
    source_rel: str,
    has_inventory_reset: bool,
) -> GeneratedTestArtifact:
    slug = _slugify(flag_name)
    file_name = f"test_baseline_{slug}.py"
    test_name = f"test_baseline_{slug}"

    content = _render_test_module(
        docstring=f"Auto-generated baseline test for {flag_name} alone.",
        source_rel=source_rel,
        entry_point=entry_point,
        flags=[flag_name],
        test_name=test_name,
        test_doc=f"Verify {flag_name} passes when enabled alone.",
        expected_exception=None,
        has_inventory_reset=has_inventory_reset,
    )
    (target_dir / file_name).write_text(content, encoding="utf-8")

    return GeneratedTestArtifact(
        kind="baseline",
        pair=[flag_name],
        flags=[flag_name],
        risk_level="BASELINE",
        risk_score=None,
        entry_point=entry_point,
        expected_exception=None,
        test_name=test_name,
        test_file=f"{output_rel}/{file_name}",
    )


def _render_test_module(
    docstring: str,
    source_rel: str,
    entry_point: str,
    flags: list[str],
    test_name: str,
    test_doc: str,
    expected_exception: str | None,
    has_inventory_reset: bool,
) -> str:
    module_name, func_name = _parse_entry_point(entry_point)
    exc_type, exc_message = _parse_exception_signal(expected_exception)

    lines = [
        f'"""{docstring}"""',
        "",
    ]
    if exc_message is not None:
        lines.append("import re")
    lines.extend(
        [
            "import sys",
            "from pathlib import Path",
            "",
        ]
    )
    if exc_type is not None:
        lines.extend(["import pytest", ""])

    lines.extend(
        [
            f'SOURCE_DIR = Path(__file__).resolve().parents[1] / "{source_rel}"',
            "if str(SOURCE_DIR) not in sys.path:",
            "    sys.path.insert(0, str(SOURCE_DIR))",
            "",
            f"from {module_name} import {func_name}",
            "from flags import enable, reset",
        ]
    )
    if has_inventory_reset:
        lines.append("from inventory import reset_inventory")

    lines.extend(
        [
            "",
            "",
            f"def {test_name}():",
            f'    """{test_doc}"""',
            "    reset()",
        ]
    )
    if has_inventory_reset:
        lines.append("    reset_inventory()")
    for flag in flags:
        lines.append(f'    enable("{flag}")')

    lines.extend(
        [
            "",
            "    cart = [",
            '        {"sku": "mug", "name": "Coffee mug", "price": 12.0, "qty": 1},',
            '        {"sku": "shirt", "name": "T-shirt", "price": 20.0, "qty": 1},',
            "    ]",
            '    customer_email = "ada@example.com"',
            "",
        ]
    )

    if exc_type is not None:
        if exc_message is not None:
            escaped_msg = json.dumps(exc_message)
            lines.append(
                f"    with pytest.raises({exc_type}, match=re.escape({escaped_msg})):"
            )
        else:
            lines.append(f"    with pytest.raises({exc_type}):")
        lines.append(f"        {func_name}(cart, customer_email)")
    else:
        lines.extend(
            [
                f"    result = {func_name}(cart, customer_email)",
                '    assert result["order"]["status"] == "paid"',
                '    assert result["payment"]["status"] == "paid"',
            ]
        )

    lines.append("")
    return "\n".join(lines)


def _collect_ordered_flags(risk_entries: list[dict[str, Any]]) -> list[str]:
    ordered: list[str] = []
    seen: set[str] = set()
    for entry in risk_entries:
        for flag in entry.get("flags", []):
            if flag not in seen:
                seen.add(flag)
                ordered.append(flag)
    return ordered


def _infer_default_entry_point(risk_entries: list[dict[str, Any]]) -> str:
    for entry in risk_entries:
        focus = entry.get("recommended_test_focus") or {}
        if focus.get("entry_point"):
            return focus["entry_point"]
    return DEFAULT_ENTRY_POINT


def _parse_entry_point(entry_point: str) -> tuple[str, str]:
    file_part, func_name = entry_point.split("::", maxsplit=1)
    module_name = file_part.removesuffix(".py").replace("/", ".")
    return module_name, func_name


def _parse_exception_signal(signal: str | None) -> tuple[str | None, str | None]:
    if not signal:
        return None, None
    if ":" in signal:
        exc_type, message = signal.split(":", maxsplit=1)
        return exc_type.strip(), message.strip()
    return signal.strip(), None


def _function_exists(file_path: Path, function_name: str) -> bool:
    if not file_path.is_file():
        return False
    return f"def {function_name}(" in file_path.read_text(encoding="utf-8")


def _slugify(name: str) -> str:
    return re.sub(r"[^a-z0-9]+", "_", name.lower()).strip("_")


def _relative_posix(path: Path, root_dir: Path) -> str:
    try:
        return path.resolve().relative_to(root_dir.resolve()).as_posix()
    except ValueError:
        return path.as_posix()
