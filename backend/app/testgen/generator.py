"""Generate targeted pytest files from data/risks.json."""

import ast
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
import json
import keyword
from pathlib import Path
import re
from typing import Any


SCHEMA_VERSION = "1.0"
DEFAULT_ENTRY_POINT = "checkout.py::checkout"
_SAFE_FLAG_RE = re.compile(r"^[A-Za-z0-9_.-]{1,120}$")
_FORBIDDEN_CALL_NAMES = {"eval", "exec", "compile", "__import__", "open", "system", "popen", "Popen", "run"}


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
    target_file = (target_dir / file_name).resolve()
    if not target_file.is_relative_to(target_dir.resolve()):
        raise ValueError(f"Refused unsafe generated test path: {file_name}")
    target_file.write_text(content, encoding="utf-8")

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
    target_file = (target_dir / file_name).resolve()
    if not target_file.is_relative_to(target_dir.resolve()):
        raise ValueError(f"Refused unsafe generated baseline test path: {file_name}")
    target_file.write_text(content, encoding="utf-8")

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
    if not flags:
        raise ValueError("Cannot generate test without at least one feature flag.")
    validated_flags = [validate_flag_identifier(flag) for flag in flags]
    validated_source_rel = _validate_safe_rel_path(source_rel)
    validated_test_name = validate_python_identifier(test_name, "test function name")
    module_name, func_name = validate_entry_point(entry_point)
    exc_type, exc_message = _parse_exception_signal(expected_exception)
    safe_docstring = _sanitize_docstring(docstring)
    safe_test_doc = _sanitize_docstring(test_doc)

    lines = [
        f'"""{safe_docstring}"""',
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

    encoded_source_rel = json.dumps(validated_source_rel)
    lines.extend(
        [
            f"SOURCE_DIR = Path(__file__).resolve().parents[1] / {encoded_source_rel}",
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
            f"def {validated_test_name}():",
            f'    """{safe_test_doc}"""',
            "    reset()",
        ]
    )
    if has_inventory_reset:
        lines.append("    reset_inventory()")
    for flag in validated_flags:
        lines.append(f"    enable({json.dumps(flag)})")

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
    rendered = "\n".join(lines)
    validate_generated_test_ast(
        rendered,
        expected_test_name=validated_test_name,
        expected_module=module_name,
        expected_func=func_name,
    )
    return rendered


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


def validate_flag_identifier(flag: str) -> str:
    """Ensure feature-flag names contain only safe identifier/slug characters."""
    if not isinstance(flag, str) or not _SAFE_FLAG_RE.fullmatch(flag):
        raise ValueError(f"Invalid or unsafe feature flag identifier: {flag!r}")
    return flag


def validate_python_identifier(value: str, label: str) -> str:
    """Validate a single non-keyword Python identifier."""
    if not isinstance(value, str) or not value.isidentifier() or keyword.iskeyword(value):
        raise ValueError(f"Invalid {label}: {value!r}")
    return value


def validate_entry_point(entry_point: str) -> tuple[str, str]:
    """Validate and split `module.py::func` into safe dotted module + function identifiers."""
    if not isinstance(entry_point, str) or "::" not in entry_point:
        raise ValueError(f"Invalid entry_point format: {entry_point!r}")
    file_part, func_name = entry_point.split("::", maxsplit=1)
    if (
        not file_part
        or not file_part.endswith(".py")
        or "\\" in file_part
        or file_part.startswith("/")
        or ".." in file_part.split("/")
    ):
        raise ValueError(f"Invalid entry_point module path: {entry_point!r}")
    module_name = file_part.removesuffix(".py").replace("/", ".")
    for part in module_name.split("."):
        validate_python_identifier(part, "entry-point module segment")
    validate_python_identifier(func_name, "entry-point function")
    return module_name, func_name


def validate_generated_test_ast(
    source_text: str,
    expected_test_name: str | None = None,
    expected_module: str | None = None,
    expected_func: str | None = None,
) -> None:
    """Verify generated test source parses cleanly and contains only expected safe constructs."""
    try:
        tree = ast.parse(source_text)
    except SyntaxError as exc:
        raise ValueError(f"Generated test source has invalid syntax: {exc.msg}") from exc

    allowed_top_modules = {"re", "sys", "pathlib", "pytest", "flags", "inventory"}
    if expected_module:
        allowed_top_modules.add(expected_module)

    fn_defs: list[ast.FunctionDef] = []
    for stmt in tree.body:
        if isinstance(stmt, ast.Expr) and isinstance(stmt.value, ast.Constant) and isinstance(stmt.value.value, str):
            continue
        if isinstance(stmt, ast.Import):
            for alias in stmt.names:
                if alias.name not in {"re", "sys", "pytest"}:
                    raise ValueError(f"Unexpected import in generated test: {alias.name}")
            continue
        if isinstance(stmt, ast.ImportFrom):
            mod = stmt.module or ""
            if expected_module is not None and mod not in allowed_top_modules:
                raise ValueError(f"Unexpected module import in generated test: {mod}")
            if mod == "flags" and not {a.name for a in stmt.names}.issubset({"enable", "reset"}):
                raise ValueError("Unexpected import from flags in generated test.")
            if mod == expected_module and expected_func is not None:
                if [a.name for a in stmt.names] != [expected_func]:
                    raise ValueError("Unexpected function import in generated test.")
            continue
        if isinstance(stmt, ast.Assign) and len(stmt.targets) == 1 and isinstance(stmt.targets[0], ast.Name):
            if stmt.targets[0].id == "SOURCE_DIR":
                continue
            raise ValueError(f"Unexpected top-level assignment in generated test: {stmt.targets[0].id}")
        if isinstance(stmt, ast.If):
            if any(not isinstance(sub, ast.Expr) for sub in stmt.body) or stmt.orelse:
                raise ValueError("Unexpected top-level if block in generated test.")
            continue
        if isinstance(stmt, ast.FunctionDef):
            fn_defs.append(stmt)
            continue
        raise ValueError(f"Disallowed top-level statement in generated test: {type(stmt).__name__}")

    if len(fn_defs) != 1:
        raise ValueError(f"Expected exactly 1 generated test function, found {len(fn_defs)}.")
    if expected_test_name and fn_defs[0].name != expected_test_name:
        raise ValueError(f"Unexpected generated test function name: {fn_defs[0].name}")

    for sub in ast.walk(tree):
        if isinstance(sub, ast.Call):
            fn = sub.func
            cname = fn.id if isinstance(fn, ast.Name) else (fn.attr if isinstance(fn, ast.Attribute) else "")
            if cname in _FORBIDDEN_CALL_NAMES:
                raise ValueError(f"Disallowed call '{cname}' detected in generated test AST.")
        if sub is not tree and isinstance(sub, (ast.Import, ast.ImportFrom)) and sub not in tree.body:
            raise ValueError("Unexpected nested import inside generated test function.")


def _validate_safe_rel_path(source_rel: str) -> str:
    if (
        not isinstance(source_rel, str)
        or not source_rel
        or "\x00" in source_rel
        or "\r" in source_rel
        or "\n" in source_rel
        or source_rel.startswith(("/", "\\"))
        or re.match(r"^[A-Za-z]:", source_rel)
        or ".." in source_rel.replace("\\", "/").split("/")
    ):
        raise ValueError(f"Unsafe relative source directory path: {source_rel!r}")
    return source_rel


def _sanitize_docstring(text: str) -> str:
    cleaned = text.replace("\x00", "").replace("\r", " ").replace("\n", " ").replace('"""', '\\"\\"\\"')
    if cleaned.endswith('"'):
        cleaned += " "
    return cleaned


def _parse_entry_point(entry_point: str) -> tuple[str, str]:
    return validate_entry_point(entry_point)


def _parse_exception_signal(signal: str | None) -> tuple[str | None, str | None]:
    if not signal:
        return None, None
    if ":" in signal:
        exc_type, message = signal.split(":", maxsplit=1)
        exc_type = exc_type.strip()
        msg = message.strip()
    else:
        exc_type = signal.strip()
        msg = None
    for part in exc_type.split("."):
        validate_python_identifier(part, "exception type")
    return exc_type, msg


def _function_exists(file_path: Path, function_name: str) -> bool:
    if not file_path.is_file():
        return False
    return f"def {function_name}(" in file_path.read_text(encoding="utf-8")


def _slugify(name: str) -> str:
    slug = re.sub(r"[^a-z0-9]+", "_", name.lower()).strip("_")
    if not slug:
        raise ValueError(f"Cannot derive safe identifier slug from {name!r}")
    return slug


def _relative_posix(path: Path, root_dir: Path) -> str:
    try:
        return path.resolve().relative_to(root_dir.resolve()).as_posix()
    except ValueError:
        return path.as_posix()
