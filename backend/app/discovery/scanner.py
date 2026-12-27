"""Find real feature-flag checks in Python source code.

Python can read a file as text, or it can parse it into an abstract syntax
tree (AST). The tree contains functions, calls, names, and strings. It does
not contain comments. This module walks that tree.

A flag check looks like one of these:

    is_enabled(NEW_PAYMENT)
    is_enabled("NEW_PAYMENT")

A comment, a docstring, or a normal string that only mentions the name is
not a check, so it is ignored.
"""

import ast
from collections import deque
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any


@dataclass(frozen=True)
class FlagUsage:
    """One place a feature flag is actually checked."""

    flag_name: str
    file_name: str
    function_name: str
    line_number: int | None = None


@dataclass(frozen=True)
class DiscoveryDiagnostics:
    """Warnings, syntax errors, and unsupported flag patterns found during scanning."""

    warnings: list[str]
    syntax_errors: list[dict[str, str]]
    unsupported_patterns: list[dict[str, Any]]
    files_scanned: int
    total_lines: int
    unreadable_files: list[dict[str, str]] = field(default_factory=list)


@dataclass(frozen=True)
class ParsedProject:
    """Request-scoped AST cache and parse diagnostics for one source directory."""

    source_dir: Path
    parsed_files: tuple[tuple[str, ast.Module], ...]
    syntax_errors: tuple[dict[str, str], ...]
    unreadable_files: tuple[dict[str, str], ...]
    total_lines: int
    total_py_bytes: int
    strict_error: BaseException | None = None


@dataclass(frozen=True)
class DiscoveryBundle:
    """Request-scoped discovery artifacts reused across graph and risk stages."""

    parsed_project: ParsedProject
    usages: tuple[FlagUsage, ...]
    known_flags: frozenset[str]
    flag_order: tuple[str, ...]
    feature_registry: "FeatureRegistry"
    waffle_bindings_by_file: dict[str, "WaffleBindings"]
    feature_bindings_by_file: dict[str, "FileFeatureBindings"]
    diagnostics: DiscoveryDiagnostics


def validate_parsed_project_root(
    parsed_project: ParsedProject, source_dir: str | Path
) -> None:
    """Verify that a cached ParsedProject matches the requested source directory."""
    expected_root = Path(source_dir).resolve()
    cached_root = parsed_project.source_dir.resolve()
    if cached_root != expected_root:
        raise ValueError(
            f"ParsedProject root mismatch: expected {expected_root}, got {cached_root}"
        )


def ensure_strict_ok(parsed_project: ParsedProject) -> None:
    """Re-raise the first strict parse or filesystem error recorded during parsing."""
    if parsed_project.strict_error is not None:
        raise parsed_project.strict_error


def get_discovery_bundle(
    diagnostics: DiscoveryDiagnostics | None,
) -> DiscoveryBundle | None:
    """Return the request-scoped DiscoveryBundle attached to diagnostics, if present."""
    if diagnostics is None:
        return None
    bundle = getattr(diagnostics, "_discovery_bundle", None)
    return bundle if isinstance(bundle, DiscoveryBundle) else None


def parse_project(source_dir: str | Path) -> ParsedProject:
    """Parse every safe Python file under source_dir once into a request-scoped cache."""
    source_dir = Path(source_dir)
    if not source_dir.is_dir():
        raise FileNotFoundError(f"Folder not found: {source_dir}")

    parsed: list[tuple[str, ast.Module]] = []
    syntax_errors: list[dict[str, str]] = []
    unreadable_files: list[dict[str, str]] = []
    total_lines = 0
    total_py_bytes = 0
    strict_error: BaseException | None = None
    resolved_root = source_dir.resolve()

    for path in sorted(source_dir.rglob("*.py")):
        if "__pycache__" in path.parts:
            continue
        if path.is_symlink() or not path.resolve().is_relative_to(resolved_root):
            continue
        file_name = path.relative_to(source_dir).as_posix()
        if not path.is_file():
            unreadable_files.append(
                {
                    "file_name": file_name,
                    "message": "Not a regular readable file (directory or special entry).",
                }
            )
            continue
        try:
            total_py_bytes += path.stat().st_size
        except OSError:
            pass
        try:
            source = path.read_text(encoding="utf-8")
        except (PermissionError, OSError, UnicodeDecodeError) as exc:
            unreadable_files.append(
                {
                    "file_name": file_name,
                    "message": f"{type(exc).__name__}: {exc}",
                }
            )
            if strict_error is None:
                strict_error = exc
            continue
        total_lines += len(source.splitlines())
        try:
            tree = ast.parse(source, filename=str(path))
        except SyntaxError as exc:
            syntax_errors.append(
                {
                    "file_name": file_name,
                    "message": f"SyntaxError at line {exc.lineno}: {exc.msg}",
                }
            )
            if strict_error is None:
                strict_exc = SyntaxError(f"Could not read {path}: {exc.msg}")
                strict_exc.__cause__ = exc
                strict_error = strict_exc
            continue
        parsed.append((file_name, tree))

    return ParsedProject(
        source_dir=source_dir,
        parsed_files=tuple(parsed),
        syntax_errors=tuple(syntax_errors),
        unreadable_files=tuple(unreadable_files),
        total_lines=total_lines,
        total_py_bytes=total_py_bytes,
        strict_error=strict_error,
    )


def discover_flags_with_bundle(
    source_dir: str | Path,
    *,
    parsed_project: ParsedProject | None = None,
    skip_syntax_errors: bool = True,
) -> DiscoveryBundle:
    """Discover feature-flag checks and return reusable AST + binding artifacts."""
    source_dir = Path(source_dir)
    if not source_dir.is_dir():
        raise FileNotFoundError(f"Folder not found: {source_dir}")

    if parsed_project is None:
        parsed_project = parse_project(source_dir)
    else:
        validate_parsed_project_root(parsed_project, source_dir)

    if not skip_syntax_errors:
        ensure_strict_ok(parsed_project)

    parsed_files = parsed_project.parsed_files
    syntax_errors = list(parsed_project.syntax_errors)
    unreadable_files = list(parsed_project.unreadable_files)
    total_lines = parsed_project.total_lines

    feature_registry = build_feature_registry(parsed_files)
    waffle_bindings_by_file = {
        file_name: collect_waffle_bindings(tree)
        for file_name, tree in parsed_files
    }
    feature_bindings_by_file = {
        file_name: collect_file_feature_bindings(file_name, tree, feature_registry)
        for file_name, tree in parsed_files
    }
    known_flags_order = _collect_flag_names(
        parsed_files,
        feature_registry=feature_registry,
        waffle_bindings_by_file=waffle_bindings_by_file,
        feature_bindings_by_file=feature_bindings_by_file,
    )
    known_flags = set(known_flags_order)

    usages: list[FlagUsage] = []
    unsupported_patterns: list[dict[str, Any]] = []
    for file_name, tree in parsed_files:
        waffle_bindings = waffle_bindings_by_file[file_name]
        feature_bindings = feature_bindings_by_file[file_name]
        scanner = _FlagCheckVisitor(
            file_name,
            known_flags,
            waffle_bindings=waffle_bindings,
            feature_bindings=feature_bindings,
            feature_registry=feature_registry,
        )
        scanner.visit(tree)
        usages.extend(scanner.usages)
        combined_unsup = list(scanner.unresolved_calls) + _detect_unsupported_patterns(
            file_name,
            tree,
            waffle_bindings=waffle_bindings,
            feature_bindings=feature_bindings,
            feature_registry=feature_registry,
        )
        seen_unsup = set()
        for item in combined_unsup:
            key = (item.get("file_name"), item.get("line_number"), item.get("pattern"))
            if key not in seen_unsup:
                seen_unsup.add(key)
                unsupported_patterns.append(item)

    definition_order = {name: index for index, name in enumerate(known_flags_order)}
    usages.sort(
        key=lambda usage: (
            definition_order.get(usage.flag_name, len(definition_order)),
            usage.file_name,
            usage.function_name,
            usage.line_number or 0,
        )
    )

    warnings: list[str] = []
    if unreadable_files:
        warnings.append(
            f"Skipped {len(unreadable_files)} unreadable Python path(s): "
            + ", ".join(item["file_name"] for item in unreadable_files[:5])
        )
    if syntax_errors:
        warnings.append(
            f"Skipped {len(syntax_errors)} file(s) with Python syntax errors: "
            + ", ".join(item["file_name"] for item in syntax_errors[:5])
        )
    if unsupported_patterns:
        warnings.append(
            f"Detected {len(unsupported_patterns)} potential unsupported or dynamic feature-flag check(s) "
            "(FlagLens statically tracks is_enabled(...), literal request.feature(...), Django Waffle, "
            "and verified project.has_feature(Feature.<MEMBER>) checks)."
        )
    if not usages:
        warnings.append(
            "No supported is_enabled(...), literal request.feature(...), Django Waffle, or "
            "project.has_feature(Feature.<MEMBER>) feature-flag checks were found in the analyzed Python files."
        )

    diagnostics = DiscoveryDiagnostics(
        warnings=warnings,
        syntax_errors=syntax_errors,
        unsupported_patterns=unsupported_patterns,
        files_scanned=len(parsed_files),
        total_lines=total_lines,
        unreadable_files=unreadable_files,
    )
    bundle = DiscoveryBundle(
        parsed_project=parsed_project,
        usages=tuple(usages),
        known_flags=frozenset(known_flags),
        flag_order=tuple(known_flags_order),
        feature_registry=feature_registry,
        waffle_bindings_by_file=waffle_bindings_by_file,
        feature_bindings_by_file=feature_bindings_by_file,
        diagnostics=diagnostics,
    )
    object.__setattr__(diagnostics, "_discovery_bundle", bundle)
    return bundle


def discover_flags_with_diagnostics(source_dir, *, parsed_project=None):
    """Scan Python files under source_dir and return (usages, DiscoveryDiagnostics).

    Files with SyntaxError or filesystem read errors are recorded in diagnostics
    instead of aborting discovery.
    """
    bundle = discover_flags_with_bundle(
        source_dir,
        parsed_project=parsed_project,
        skip_syntax_errors=True,
    )
    return list(bundle.usages), bundle.diagnostics


def discover_flags(source_dir, *, parsed_project=None):
    """Scan every Python file under source_dir and return flag checks.

    source_dir is a folder path, such as the sample_app directory.
    Results are ordered by where each flag was defined, then by file name.
    """
    bundle = discover_flags_with_bundle(
        source_dir,
        parsed_project=parsed_project,
        skip_syntax_errors=False,
    )
    definition_order = {name: index for index, name in enumerate(bundle.flag_order)}
    usages = list(bundle.usages)
    usages.sort(
        key=lambda usage: (
            definition_order.get(usage.flag_name, len(definition_order)),
            usage.file_name,
            usage.function_name,
        )
    )
    return usages


def format_report(usages):
    """Turn discovered checks into the text report printed by the runner."""
    if not usages:
        return "No feature flags found."

    blocks = []
    lines = []
    current_name = None
    for usage in usages:
        if usage.flag_name != current_name:
            if lines:
                blocks.append("\n".join(lines))
            current_name = usage.flag_name
            lines = [usage.flag_name]
        lines.append(f"  File: {usage.file_name}")
        lines.append(f"  Function: {usage.function_name}")
    if lines:
        blocks.append("\n".join(lines))
    return "\n\n".join(blocks)


def _parse_python_files_safe(source_dir, unreadable_files=None):
    """Return (parsed_files, syntax_errors, total_lines), skipping unreadable paths."""
    parsed = []
    syntax_errors = []
    total_lines = 0
    resolved_root = source_dir.resolve()
    for path in sorted(source_dir.rglob("*.py")):
        if "__pycache__" in path.parts:
            continue
        if path.is_symlink() or not path.resolve().is_relative_to(resolved_root):
            continue
        file_name = path.relative_to(source_dir).as_posix()
        if not path.is_file():
            if unreadable_files is not None:
                unreadable_files.append(
                    {
                        "file_name": file_name,
                        "message": "Not a regular readable file (directory or special entry).",
                    }
                )
            continue
        try:
            source = path.read_text(encoding="utf-8")
        except (PermissionError, OSError, UnicodeDecodeError) as exc:
            if unreadable_files is not None:
                unreadable_files.append(
                    {
                        "file_name": file_name,
                        "message": f"{type(exc).__name__}: {exc}",
                    }
                )
            continue
        total_lines += len(source.splitlines())
        try:
            tree = ast.parse(source, filename=str(path))
        except SyntaxError as exc:
            syntax_errors.append(
                {
                    "file_name": file_name,
                    "message": f"SyntaxError at line {exc.lineno}: {exc.msg}",
                }
            )
            continue
        parsed.append((file_name, tree))
    return parsed, syntax_errors, total_lines


def _parse_python_files(source_dir):
    """Return (file name, AST) pairs for every .py file under source_dir."""
    parsed = []
    resolved_root = source_dir.resolve()
    for path in sorted(source_dir.rglob("*.py")):
        if "__pycache__" in path.parts:
            continue
        if path.is_symlink() or not path.is_file() or not path.resolve().is_relative_to(resolved_root):
            continue
        source = path.read_text(encoding="utf-8")
        try:
            tree = ast.parse(source, filename=str(path))
        except SyntaxError as exc:
            raise SyntaxError(f"Could not read {path}: {exc.msg}") from exc
        file_name = path.relative_to(source_dir).as_posix()
        parsed.append((file_name, tree))
    return parsed


def _collect_flag_names(
    parsed_files,
    feature_registry=None,
    waffle_bindings_by_file=None,
    feature_bindings_by_file=None,
):
    """Find flag names before looking for checks.

    A definition looks like:  NEW_PAYMENT = "NEW_PAYMENT"
    A string check looks like: is_enabled("NEW_PAYMENT")

    The name on the left and the string on the right must match. That skips
    ordinary strings such as "Payment token missing".
    """
    names = []
    seen = set()

    def add(name):
        if name not in seen:
            seen.add(name)
            names.append(name)

    file_items = list(parsed_files)
    if feature_registry is None and file_items and isinstance(file_items[0], tuple):
        feature_registry = build_feature_registry(file_items)

    for item in file_items:
        if isinstance(item, tuple):
            file_name, tree = item
        else:
            file_name, tree = "<module>", item
        waffle_bindings = (
            waffle_bindings_by_file[file_name]
            if waffle_bindings_by_file is not None and file_name in waffle_bindings_by_file
            else collect_waffle_bindings(tree)
        )
        feature_bindings = (
            feature_bindings_by_file[file_name]
            if feature_bindings_by_file is not None and file_name in feature_bindings_by_file
            else (
                collect_file_feature_bindings(file_name, tree, feature_registry)
                if feature_registry is not None
                else None
            )
        )
        for node, shadowed, active_class in _iter_nodes_with_param_scopes(tree):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                for dec in node.decorator_list:
                    dec_flag = extract_waffle_decorator_flag(
                        dec, waffle_bindings, shadowed=shadowed
                    )
                    if dec_flag:
                        add(dec_flag)
            elif isinstance(node, ast.Assign) and len(node.targets) == 1:
                target = node.targets[0]
                value = node.value
                if (
                    isinstance(target, ast.Name)
                    and isinstance(value, ast.Constant)
                    and isinstance(value.value, str)
                    and target.id == value.value
                ):
                    add(target.id)
            elif isinstance(node, ast.Call):
                if _is_flag_check_call(node):
                    argument = _flag_argument(node)
                    if isinstance(argument, ast.Constant) and isinstance(argument.value, str):
                        add(argument.value)
                req_flag = extract_request_feature_flag(node)
                if req_flag:
                    add(req_flag)
                waffle_flag = extract_waffle_flag(node, waffle_bindings, shadowed=shadowed)
                if waffle_flag:
                    add(waffle_flag)
                has_feat_flag = extract_project_has_feature_flag(
                    node,
                    feature_bindings,
                    current_file=file_name,
                    current_class=active_class,
                    registry=feature_registry,
                    shadowed=shadowed,
                )
                if has_feat_flag:
                    add(has_feat_flag)
    return names


def _is_flag_check_call(node):
    """True when node is a call to a function named is_enabled."""
    if not isinstance(node, ast.Call):
        return False
    func = node.func
    if isinstance(func, ast.Name):
        return func.id == "is_enabled"
    if isinstance(func, ast.Attribute):
        return func.attr == "is_enabled"
    return False


def _is_request_feature_target(func):
    """True only for `request.feature` or `self.request.feature` attribute calls."""
    if not isinstance(func, ast.Attribute) or func.attr != "feature":
        return False
    value = func.value
    if isinstance(value, ast.Name) and value.id == "request":
        return True
    if (
        isinstance(value, ast.Attribute)
        and value.attr == "request"
        and isinstance(value.value, ast.Name)
        and value.value.id == "self"
    ):
        return True
    return False


def _request_feature_argument(call):
    """Return the single flag argument passed to request.feature(...), or None."""
    if len(call.args) == 1 and not call.keywords:
        return call.args[0]
    if not call.args and len(call.keywords) == 1:
        kw = call.keywords[0]
        if kw.arg in {"name", "feature"}:
            return kw.value
    return None


def _valid_literal_flag_string(argument):
    if not (isinstance(argument, ast.Constant) and isinstance(argument.value, str)):
        return None
    value = argument.value
    if not value.strip() or "\n" in value or "\r" in value or "\x00" in value:
        return None
    return value


_WAFFLE_CHECK_FUNCTIONS = frozenset(
    {"switch_is_active", "sample_is_active", "flag_is_active"}
)
_WAFFLE_DECORATOR_FUNCTIONS = frozenset({"waffle_switch", "waffle_flag"})


@dataclass(frozen=True)
class WaffleBindings:
    """Static Django Waffle imports resolved within one Python module."""

    module_aliases: frozenset[str] = frozenset()
    direct_calls: dict[str, str] = field(default_factory=dict)
    decorator_module_aliases: frozenset[str] = frozenset()
    direct_decorators: dict[str, str] = field(default_factory=dict)


def collect_waffle_bindings(tree):
    """Identify local symbols bound statically to Django Waffle in `tree`.

    Accepts top-level or function-scoped `import waffle` (`as ...`),
    `import waffle.<submod>` (without alias, binding `waffle`),
    `import waffle.decorators as <alias>`, `from waffle import decorators [as ...]`,
    `from waffle import switch_is_active|sample_is_active|flag_is_active` (`level == 0`),
    and `from waffle.decorators import waffle_switch|waffle_flag` (`level == 0`).
    Relative imports and non-`waffle` modules are rejected.
    """
    module_aliases = set()
    direct_calls = {}
    decorator_module_aliases = set()
    direct_decorators = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                if alias.name == "waffle":
                    module_aliases.add(alias.asname or "waffle")
                elif alias.name == "waffle.decorators":
                    if alias.asname:
                        decorator_module_aliases.add(alias.asname)
                    else:
                        module_aliases.add("waffle")
                elif alias.name.startswith("waffle.") and alias.asname is None:
                    module_aliases.add("waffle")
        elif isinstance(node, ast.ImportFrom) and node.level == 0:
            if node.module == "waffle":
                for alias in node.names:
                    if alias.name in _WAFFLE_CHECK_FUNCTIONS:
                        direct_calls[alias.asname or alias.name] = alias.name
                    elif alias.name == "decorators":
                        decorator_module_aliases.add(alias.asname or "decorators")
            elif node.module == "waffle.decorators":
                for alias in node.names:
                    if alias.name in _WAFFLE_DECORATOR_FUNCTIONS:
                        direct_decorators[alias.asname or alias.name] = alias.name

    # Top-level non-decorator definitions override imported Waffle names at module scope.
    top_defs = {
        stmt.name
        for stmt in getattr(tree, "body", ())
        if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef))
    }
    for name in top_defs:
        direct_calls.pop(name, None)
        direct_decorators.pop(name, None)

    return WaffleBindings(
        module_aliases=frozenset(module_aliases),
        direct_calls=direct_calls,
        decorator_module_aliases=frozenset(decorator_module_aliases),
        direct_decorators=direct_decorators,
    )


def _function_param_names(fn_node):
    return {
        arg.arg
        for arg in (
            list(fn_node.args.posonlyargs)
            + list(fn_node.args.args)
            + list(fn_node.args.kwonlyargs)
            + ([fn_node.args.vararg] if fn_node.args.vararg else [])
            + ([fn_node.args.kwarg] if fn_node.args.kwarg else [])
        )
    }


def _iter_nodes_with_param_scopes(root, shadowed=frozenset(), active_class=None):
    """Yield `(node, shadowed_param_names, active_class)` in BFS order, tracking scopes."""
    queue = deque([(root, frozenset(shadowed), active_class)])
    while queue:
        cur, active_shadowed, cur_class = queue.popleft()
        yield cur, active_shadowed, cur_class
        if isinstance(cur, ast.ClassDef):
            next_shadowed = active_shadowed
            next_class = cur.name
        elif isinstance(cur, (ast.FunctionDef, ast.AsyncFunctionDef)):
            next_shadowed = active_shadowed | _function_param_names(cur)
            next_class = cur_class
        else:
            next_shadowed = active_shadowed
            next_class = cur_class
        for child in ast.iter_child_nodes(cur):
            queue.append((child, next_shadowed, next_class))


def _iter_calls_with_param_scopes(root, shadowed=frozenset()):
    """Yield `(ast.Call, shadowed_param_names, active_class)` in source-BFS order."""
    for node, active_shadowed, active_class in _iter_nodes_with_param_scopes(root, shadowed=shadowed):
        if isinstance(node, ast.Call):
            yield node, active_shadowed, active_class


@dataclass(frozen=True)
class FeatureDefinition:
    """Verified `class Feature` definition extracted statically from source."""

    file_name: str
    class_name: str
    members: frozenset[str]


@dataclass(frozen=True)
class FeatureRegistry:
    """Project-wide statically verified `Feature` enum definitions and `Project` classes."""

    file_to_feature: dict[str, FeatureDefinition] = field(default_factory=dict)
    module_to_feature: dict[str, FeatureDefinition] = field(default_factory=dict)
    classes_with_has_feature: frozenset[tuple[str, str]] = frozenset()


@dataclass(frozen=True)
class FileFeatureBindings:
    """Per-file statically resolved `Feature` class aliases and module imports."""

    class_aliases: dict[str, FeatureDefinition] = field(default_factory=dict)
    module_aliases: dict[str, FeatureDefinition] = field(default_factory=dict)


def _file_to_module_names(file_name):
    posix = Path(file_name).as_posix()
    if not posix.endswith(".py"):
        return ()
    mod = posix[:-3].replace("/", ".")
    if mod.endswith(".__init__"):
        pkg = mod[:-9]
        return (mod, pkg) if pkg else (mod,)
    return (mod,)


def _resolve_import_module(current_file, module, level):
    if level == 0:
        return module
    parts = Path(current_file).parts[:-1]
    trim = level - 1
    if trim > len(parts):
        return None
    base_parts = parts[: len(parts) - trim]
    base = ".".join(base_parts)
    if module:
        return f"{base}.{module}" if base else module
    return base or None


def _is_verified_feature_member_value(expr):
    if expr is None:
        return False
    if isinstance(expr, ast.Constant):
        return isinstance(expr.value, (str, int)) and not isinstance(expr.value, bool)
    if isinstance(expr, ast.Call):
        if isinstance(expr.func, ast.Name) and expr.func.id == "auto":
            return True
        if isinstance(expr.func, ast.Attribute) and expr.func.attr == "auto":
            return True
    return False


def _extract_feature_members(class_node):
    members = set()
    for stmt in class_node.body:
        target_name = None
        value = None
        if isinstance(stmt, ast.Assign) and len(stmt.targets) == 1 and isinstance(stmt.targets[0], ast.Name):
            target_name = stmt.targets[0].id
            value = stmt.value
        elif isinstance(stmt, ast.AnnAssign) and isinstance(stmt.target, ast.Name):
            target_name = stmt.target.id
            value = stmt.value
        if (
            target_name
            and not target_name.startswith("_")
            and target_name.isidentifier()
            and _is_verified_feature_member_value(value)
        ):
            members.add(target_name)
    return frozenset(members)


def build_feature_registry(parsed_files):
    """Build project-wide index of statically defined `class Feature` and `class *Project`."""
    file_to_feature = {}
    module_to_feature = {}
    classes_with_has_feature = set()

    for file_name, tree in parsed_files:
        for node in tree.body:
            if not isinstance(node, ast.ClassDef):
                continue
            if node.name == "Feature":
                members = _extract_feature_members(node)
                if members:
                    defn = FeatureDefinition(
                        file_name=file_name,
                        class_name="Feature",
                        members=members,
                    )
                    file_to_feature[file_name] = defn
                    for mod_name in _file_to_module_names(file_name):
                        module_to_feature[mod_name] = defn
            if node.name == "Project" or node.name.endswith("Project"):
                defines_has_feature = any(
                    isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef))
                    and item.name == "has_feature"
                    for item in node.body
                )
                if defines_has_feature:
                    classes_with_has_feature.add((file_name, node.name))

    return FeatureRegistry(
        file_to_feature=file_to_feature,
        module_to_feature=module_to_feature,
        classes_with_has_feature=frozenset(classes_with_has_feature),
    )


def collect_file_feature_bindings(file_name, tree, registry):
    """Resolve `Feature` class aliases and module aliases imported or defined in `tree`."""
    if registry is None:
        return FileFeatureBindings()
    class_aliases = {}
    module_aliases = {}

    if file_name in registry.file_to_feature:
        class_aliases["Feature"] = registry.file_to_feature[file_name]

    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom):
            resolved_mod = _resolve_import_module(file_name, node.module, node.level)
            if not resolved_mod or resolved_mod not in registry.module_to_feature:
                continue
            defn = registry.module_to_feature[resolved_mod]
            for alias in node.names:
                if alias.name == "Feature":
                    class_aliases[alias.asname or "Feature"] = defn
        elif isinstance(node, ast.Import):
            for alias in node.names:
                if alias.name in registry.module_to_feature:
                    defn = registry.module_to_feature[alias.name]
                    bind_name = alias.asname or alias.name
                    module_aliases[bind_name] = defn
    return FileFeatureBindings(class_aliases=class_aliases, module_aliases=module_aliases)


def _is_verified_project_receiver(receiver, current_file=None, current_class=None, registry=None):
    """True only for conservative `project` / `*.project` / `*_project` / `Project.self` receivers."""
    if isinstance(receiver, ast.Name):
        name = receiver.id
        if name == "project" or name.endswith("_project"):
            return True
        if (
            name == "self"
            and registry is not None
            and current_file is not None
            and current_class is not None
            and (current_file, current_class) in registry.classes_with_has_feature
        ):
            return True
        return False
    if isinstance(receiver, ast.Attribute):
        return receiver.attr == "project" or receiver.attr.endswith("_project")
    return False


def is_project_has_feature_call(node, current_file=None, current_class=None, registry=None):
    """True when `node` calls `.has_feature(...)` on a statically verified project receiver."""
    if not isinstance(node, ast.Call):
        return False
    func = node.func
    if not isinstance(func, ast.Attribute) or func.attr != "has_feature":
        return False
    return _is_verified_project_receiver(
        func.value,
        current_file=current_file,
        current_class=current_class,
        registry=registry,
    )


def _has_feature_argument(call):
    if len(call.args) == 1 and not call.keywords:
        return call.args[0]
    if not call.args and len(call.keywords) == 1:
        kw = call.keywords[0]
        if kw.arg in {"feature", "feature_id"}:
            return kw.value
    return None


def _dotted_name(expr):
    parts = []
    cur = expr
    while isinstance(cur, ast.Attribute):
        parts.append(cur.attr)
        cur = cur.value
    if isinstance(cur, ast.Name):
        parts.append(cur.id)
        return ".".join(reversed(parts))
    return None


def extract_project_has_feature_flag(
    node,
    feature_bindings,
    current_file=None,
    current_class=None,
    registry=None,
    shadowed=frozenset(),
):
    """Return canonical `Feature.<MEMBER>` for verified `project.has_feature(Feature.<MEMBER>)`.

    Conservative rule: requires both (1) a project-scoped receiver (`project`,
    `<obj>.project`, `*_project`, or `self` inside a `class *Project` defining
    `has_feature`), and (2) an argument whose enum/class is statically verified from
    a `class Feature` definition or import and whose member exists on that class.
    """
    if not is_project_has_feature_call(
        node,
        current_file=current_file,
        current_class=current_class,
        registry=registry,
    ):
        return None
    if feature_bindings is None:
        return None
    arg = _has_feature_argument(node)
    if not isinstance(arg, ast.Attribute):
        return None
    member_name = arg.attr
    target = arg.value
    if isinstance(target, ast.Name):
        if target.id in shadowed:
            return None
        defn = feature_bindings.class_aliases.get(target.id)
        if defn is not None and member_name in defn.members:
            return f"{defn.class_name}.{member_name}"
        return None
    if isinstance(target, ast.Attribute) and target.attr == "Feature":
        mod_ref = _dotted_name(target.value)
        if mod_ref and mod_ref.split(".")[0] not in shadowed:
            defn = feature_bindings.module_aliases.get(mod_ref)
            if defn is not None and member_name in defn.members:
                return f"{defn.class_name}.{member_name}"
    return None


def classify_waffle_call(node, bindings, shadowed=frozenset()):
    """Return canonical Django Waffle function name when `node` matches `bindings`."""
    if not isinstance(node, ast.Call) or bindings is None:
        return None
    func = node.func
    if isinstance(func, ast.Attribute):
        if (
            isinstance(func.value, ast.Name)
            and func.value.id in bindings.module_aliases
            and func.value.id not in shadowed
            and func.attr in _WAFFLE_CHECK_FUNCTIONS
        ):
            return func.attr
        return None
    if isinstance(func, ast.Name):
        if func.id not in shadowed and func.id in bindings.direct_calls:
            return bindings.direct_calls[func.id]
    return None


def _waffle_flag_argument(call, waffle_fn):
    """Extract the flag/switch/sample AST node according to Django Waffle signatures."""
    if waffle_fn in {"switch_is_active", "sample_is_active"}:
        expected_kw = "switch_name" if waffle_fn == "switch_is_active" else "sample_name"
        if len(call.args) == 1 and not call.keywords:
            return call.args[0]
        if not call.args and len(call.keywords) == 1 and call.keywords[0].arg in {expected_kw, "name"}:
            return call.keywords[0].value
        return None

    if waffle_fn == "flag_is_active":
        kw_map = {kw.arg: kw.value for kw in call.keywords}
        if None in kw_map:
            return None
        unexpected = set(kw_map) - {"request", "flag_name", "name", "flag", "read_only"}
        if unexpected:
            return None
        if len(call.args) in {2, 3} and not (set(kw_map) - {"read_only"}):
            return call.args[1]
        if len(call.args) <= 1:
            for kw_name in ("flag_name", "name", "flag"):
                if kw_name in kw_map:
                    if len(call.args) == 1 and "request" in kw_map:
                        return None
                    return kw_map[kw_name]
        return None
    return None


def extract_waffle_flag(node, bindings, shadowed=frozenset()):
    """Return literal flag name for verified Django Waffle checks, or None."""
    waffle_fn = classify_waffle_call(node, bindings, shadowed=shadowed)
    if waffle_fn is None:
        return None
    argument = _waffle_flag_argument(node, waffle_fn)
    return _valid_literal_flag_string(argument)


def classify_waffle_decorator(node, bindings, shadowed=frozenset()):
    """Return `'waffle_switch'` or `'waffle_flag'` when `node` matches Waffle decorator bindings."""
    if not isinstance(node, ast.Call) or bindings is None:
        return None
    func = node.func
    if isinstance(func, ast.Name):
        if func.id not in shadowed and func.id in bindings.direct_decorators:
            return bindings.direct_decorators[func.id]
        return None
    if isinstance(func, ast.Attribute):
        if (
            isinstance(func.value, ast.Name)
            and func.value.id in bindings.decorator_module_aliases
            and func.value.id not in shadowed
            and func.attr in _WAFFLE_DECORATOR_FUNCTIONS
        ):
            return func.attr
        if (
            isinstance(func.value, ast.Attribute)
            and func.value.attr == "decorators"
            and isinstance(func.value.value, ast.Name)
            and func.value.value.id in bindings.module_aliases
            and func.value.value.id not in shadowed
            and func.attr in _WAFFLE_DECORATOR_FUNCTIONS
        ):
            return func.attr
    return None


def _waffle_decorator_flag_argument(call, dec_fn):
    """Extract the flag/switch AST node for `@waffle_switch(...)` or `@waffle_flag(...)`."""
    expected_kw = "switch_name" if dec_fn == "waffle_switch" else "flag_name"
    valid_flag_kws = {expected_kw, "name"}
    if dec_fn == "waffle_flag":
        valid_flag_kws.add("flag")
    allowed_kws = valid_flag_kws | {"redirect_to"}

    kw_map = {}
    for kw in call.keywords:
        if kw.arg is None or kw.arg not in allowed_kws:
            return None
        kw_map[kw.arg] = kw.value

    if len(call.args) in {1, 2}:
        if any(k in kw_map for k in valid_flag_kws):
            return None
        return call.args[0]
    if not call.args:
        matches = [kw_map[k] for k in (expected_kw, "name", "flag") if k in kw_map]
        if len(matches) == 1:
            return matches[0]
    return None


def extract_waffle_decorator_flag(node, bindings, shadowed=frozenset()):
    """Return literal flag name for verified Django Waffle decorators, or None."""
    dec_fn = classify_waffle_decorator(node, bindings, shadowed=shadowed)
    if dec_fn is None:
        return None
    argument = _waffle_decorator_flag_argument(node, dec_fn)
    return _valid_literal_flag_string(argument)


def extract_request_feature_flag(node):
    """Return literal flag name for `request.feature("...")` or `self.request.feature("...")`.

    Conservative static rule: only recognizes `request.feature(<str_literal>)` and
    `self.request.feature(<str_literal>)` with a single non-empty, single-line string
    literal argument. Dynamic expressions and arbitrary `<obj>.feature(...)` calls are
    ignored to prevent false positives.
    """
    if not isinstance(node, ast.Call) or not _is_request_feature_target(node.func):
        return None
    argument = _request_feature_argument(node)
    return _valid_literal_flag_string(argument)


def _flag_argument(call):
    """Return the flag passed to is_enabled, or None."""
    if call.args:
        return call.args[0]
    for keyword in call.keywords:
        if keyword.arg == "flag":
            return keyword.value
    return None


class _FlagCheckVisitor(ast.NodeVisitor):
    """Walk one file and record is_enabled(...) checks inside functions and methods."""

    def __init__(
        self,
        file_name,
        known_flags,
        waffle_bindings=None,
        feature_bindings=None,
        feature_registry=None,
    ):
        self.file_name = file_name
        self.known_flags = set(known_flags)
        self.waffle_bindings = waffle_bindings
        self.feature_bindings = feature_bindings
        self.feature_registry = feature_registry
        self.aliases = {}
        self._classes = []
        self._functions = []
        self._param_stack = []
        self._in_function = False
        self._seen = set()
        self.usages = []
        self._seen_unresolved = set()
        self.unresolved_calls = []

    def visit_Module(self, node):
        if self.waffle_bindings is None:
            self.waffle_bindings = collect_waffle_bindings(node)
        self.generic_visit(node)

    def visit_ImportFrom(self, node):
        """Remember `from flags import NEW_PAYMENT as pay`."""
        for alias in node.names:
            if alias.name in self.known_flags:
                local_name = alias.asname or alias.name
                self.aliases[local_name] = alias.name
        self.generic_visit(node)

    def visit_Assign(self, node):
        """Remember `pay = NEW_PAYMENT` and `NEW_PAYMENT = "NEW_PAYMENT"`."""
        if len(node.targets) == 1 and isinstance(node.targets[0], ast.Name):
            local_name = node.targets[0].id
            value = node.value
            if isinstance(value, ast.Constant) and isinstance(value.value, str):
                if value.value in self.known_flags:
                    self.aliases[local_name] = value.value
            elif isinstance(value, ast.Name):
                flag_name = self._resolve(value.id)
                if flag_name:
                    self.aliases[local_name] = flag_name
        self.generic_visit(node)

    def visit_ClassDef(self, node):
        self._classes.append(node.name)
        prev_in_fn = self._in_function
        self._in_function = False
        self.generic_visit(node)
        self._in_function = prev_in_fn
        self._classes.pop()

    def visit_FunctionDef(self, node):
        if not self._in_function and self._classes:
            qual_name = f"{'.'.join(self._classes)}.{node.name}"
        else:
            qual_name = node.name
        self._functions.append(qual_name)
        parent_params = self._param_stack[-1] if self._param_stack else frozenset()
        for dec in node.decorator_list:
            waffle_dec_flag = extract_waffle_decorator_flag(
                dec, self.waffle_bindings, shadowed=parent_params
            )
            if waffle_dec_flag:
                self._record(
                    waffle_dec_flag,
                    getattr(dec, "lineno", getattr(node, "lineno", None)),
                )
        self._param_stack.append(parent_params | _function_param_names(node))
        prev_in_fn = self._in_function
        self._in_function = True
        self.generic_visit(node)
        self._in_function = prev_in_fn
        self._param_stack.pop()
        self._functions.pop()

    def visit_AsyncFunctionDef(self, node):
        self.visit_FunctionDef(node)

    def visit_Call(self, node):
        if _is_flag_check_call(node):
            argument = _flag_argument(node)
            flag_name = self._flag_name_from_argument(argument)
            if flag_name:
                self._record(flag_name, getattr(node, "lineno", None))
            elif argument is not None or node.args or node.keywords:
                lineno = getattr(node, "lineno", None)
                key = (self.file_name, lineno, "is_enabled")
                if key not in self._seen_unresolved:
                    self._seen_unresolved.add(key)
                    self.unresolved_calls.append(
                        {
                            "file_name": self.file_name,
                            "line_number": lineno,
                            "pattern": "is_enabled(<dynamic>)",
                            "summary": (
                                f"Call to 'is_enabled(...)' at {self.file_name}:{lineno} "
                                "uses a non-literal or unresolved flag argument and cannot be resolved statically."
                            ),
                        }
                    )
        else:
            req_flag = extract_request_feature_flag(node)
            if req_flag:
                self._record(req_flag, getattr(node, "lineno", None))
            else:
                shadowed = self._param_stack[-1] if self._param_stack else frozenset()
                waffle_flag = extract_waffle_flag(node, self.waffle_bindings, shadowed=shadowed)
                if waffle_flag:
                    self._record(waffle_flag, getattr(node, "lineno", None))
                else:
                    current_class = self._classes[-1] if self._classes else None
                    has_feat_flag = extract_project_has_feature_flag(
                        node,
                        self.feature_bindings,
                        current_file=self.file_name,
                        current_class=current_class,
                        registry=self.feature_registry,
                        shadowed=shadowed,
                    )
                    if has_feat_flag:
                        self._record(has_feat_flag, getattr(node, "lineno", None))
        self.generic_visit(node)

    def _resolve(self, name):
        if name in self.aliases:
            return self.aliases[name]
        if name in self.known_flags:
            return name
        return None

    def _flag_name_from_argument(self, argument):
        if argument is None:
            return None
        if isinstance(argument, ast.Name):
            return self._resolve(argument.id)
        if isinstance(argument, ast.Attribute) and argument.attr in self.known_flags:
            return argument.attr
        if isinstance(argument, ast.Constant) and isinstance(argument.value, str):
            if argument.value in self.known_flags:
                return argument.value
        return None

    def _record(self, flag_name, line_number=None):
        function_name = self._functions[-1] if self._functions else "<module>"
        key = (flag_name, self.file_name, function_name)
        if key in self._seen:
            return
        self._seen.add(key)
        self.usages.append(
            FlagUsage(
                flag_name=flag_name,
                file_name=self.file_name,
                function_name=function_name,
                line_number=line_number,
            )
        )


_UNSUPPORTED_CALL_NAMES = {
    "getenv",
    "is_feature_enabled",
    "feature_enabled",
    "flag_enabled",
    "has_flag",
    "get_flag",
}


def _detect_unsupported_patterns(
    file_name,
    tree,
    waffle_bindings=None,
    feature_bindings=None,
    feature_registry=None,
):
    """Identify common untracked or dynamic flag checks for reporting limitations."""
    findings = []
    seen = set()
    if waffle_bindings is None:
        waffle_bindings = collect_waffle_bindings(tree)
    if feature_registry is None:
        feature_registry = build_feature_registry([(file_name, tree)])
    if feature_bindings is None:
        feature_bindings = collect_file_feature_bindings(file_name, tree, feature_registry)
    for fn_or_cls, dec_shadowed, _cls in _iter_nodes_with_param_scopes(tree):
        if not isinstance(fn_or_cls, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        for dec in fn_or_cls.decorator_list:
            dec_fn = classify_waffle_decorator(dec, waffle_bindings, shadowed=dec_shadowed)
            if dec_fn is not None and extract_waffle_decorator_flag(
                dec, waffle_bindings, shadowed=dec_shadowed
            ) is None:
                lineno = getattr(dec, "lineno", getattr(fn_or_cls, "lineno", None))
                key = (file_name, lineno, f"waffle.{dec_fn}")
                if key not in seen:
                    seen.add(key)
                    findings.append(
                        {
                            "file_name": file_name,
                            "line_number": lineno,
                            "pattern": f"waffle.{dec_fn}(<dynamic>)",
                            "summary": (
                                f"Decorator '@{dec_fn}(...)' at {file_name}:{lineno} "
                                "uses a non-literal or unsupported flag argument and cannot be resolved statically."
                            ),
                        }
                    )

    for node, shadowed, active_class in _iter_calls_with_param_scopes(tree):
        lineno = getattr(node, "lineno", None)
        if _is_request_feature_target(node.func) and extract_request_feature_flag(node) is None:
            arg = _request_feature_argument(node)
            if arg is not None or node.args or node.keywords:
                key = (file_name, lineno, "request.feature")
                if key not in seen:
                    seen.add(key)
                    findings.append(
                        {
                            "file_name": file_name,
                            "line_number": lineno,
                            "pattern": "request.feature(<dynamic>)",
                            "summary": (
                                f"Call to 'request.feature(...)' at {file_name}:{lineno} "
                                "uses a non-literal or unsupported argument and cannot be resolved statically."
                            ),
                        }
                    )
            continue
        waffle_fn = classify_waffle_call(node, waffle_bindings, shadowed=shadowed)
        if waffle_fn is not None and extract_waffle_flag(node, waffle_bindings, shadowed=shadowed) is None:
            if node.args or node.keywords:
                key = (file_name, lineno, f"waffle.{waffle_fn}")
                if key not in seen:
                    seen.add(key)
                    findings.append(
                        {
                            "file_name": file_name,
                            "line_number": lineno,
                            "pattern": f"waffle.{waffle_fn}(<dynamic>)",
                            "summary": (
                                f"Call to Django Waffle '{waffle_fn}(...)' at {file_name}:{lineno} "
                                "uses a non-literal or unsupported flag argument and cannot be resolved statically."
                            ),
                        }
                    )
            continue
        has_feature_context = bool(
            feature_bindings.class_aliases
            or feature_bindings.module_aliases
            or (
                feature_registry is not None
                and active_class is not None
                and (file_name, active_class) in feature_registry.classes_with_has_feature
            )
        )
        if (
            has_feature_context
            and is_project_has_feature_call(
                node,
                current_file=file_name,
                current_class=active_class,
                registry=feature_registry,
            )
            and (
                extract_project_has_feature_flag(
                    node,
                    feature_bindings,
                    current_file=file_name,
                    current_class=active_class,
                    registry=feature_registry,
                    shadowed=shadowed,
                )
                is None
            )
        ):
            if node.args or node.keywords:
                key = (file_name, lineno, "project.has_feature")
                if key not in seen:
                    seen.add(key)
                    findings.append(
                        {
                            "file_name": file_name,
                            "line_number": lineno,
                            "pattern": "project.has_feature(<dynamic>)",
                            "summary": (
                                f"Call to 'has_feature(...)' at {file_name}:{lineno} "
                                "uses a dynamic or unverified feature reference and cannot be resolved statically."
                            ),
                        }
                    )
            continue
        name = None
        if isinstance(node.func, ast.Name):
            name = node.func.id
        elif isinstance(node.func, ast.Attribute):
            name = node.func.attr
        if name not in _UNSUPPORTED_CALL_NAMES:
            continue
        key = (file_name, lineno, name)
        if key in seen:
            continue
        seen.add(key)
        findings.append(
            {
                "file_name": file_name,
                "line_number": lineno,
                "pattern": f"{name}(...)",
                "summary": f"Call to '{name}(...)' at {file_name}:{lineno} is not a tracked flag-check pattern.",
            }
        )
    return findings
