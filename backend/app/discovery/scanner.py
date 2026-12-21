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


def discover_flags_with_diagnostics(source_dir):
    """Scan Python files under source_dir and return (usages, DiscoveryDiagnostics).

    Files with SyntaxError or filesystem read errors are recorded in diagnostics
    instead of aborting discovery.
    """
    source_dir = Path(source_dir)
    if not source_dir.is_dir():
        raise FileNotFoundError(f"Folder not found: {source_dir}")

    unreadable_files = []
    parsed_files, syntax_errors, total_lines = _parse_python_files_safe(
        source_dir,
        unreadable_files=unreadable_files,
    )
    known_flags = _collect_flag_names(tree for _, tree in parsed_files)

    usages = []
    unsupported_patterns = []
    for file_name, tree in parsed_files:
        scanner = _FlagCheckVisitor(file_name, known_flags)
        scanner.visit(tree)
        usages.extend(scanner.usages)
        unsupported_patterns.extend(_detect_unsupported_patterns(file_name, tree))

    definition_order = {name: index for index, name in enumerate(known_flags)}
    usages.sort(
        key=lambda usage: (
            definition_order.get(usage.flag_name, len(definition_order)),
            usage.file_name,
            usage.function_name,
            usage.line_number or 0,
        )
    )

    warnings = []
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
            "(FlagLens statically tracks is_enabled(...) and literal request.feature(...) checks)."
        )
    if not usages:
        warnings.append(
            "No supported is_enabled(...) or literal request.feature(...) feature-flag checks were found in the analyzed Python files."
        )

    diagnostics = DiscoveryDiagnostics(
        warnings=warnings,
        syntax_errors=syntax_errors,
        unsupported_patterns=unsupported_patterns,
        files_scanned=len(parsed_files),
        total_lines=total_lines,
        unreadable_files=unreadable_files,
    )
    return usages, diagnostics


def discover_flags(source_dir):
    """Scan every Python file under source_dir and return flag checks.

    source_dir is a folder path, such as the sample_app directory.
    Results are ordered by where each flag was defined, then by file name.
    """
    source_dir = Path(source_dir)
    if not source_dir.is_dir():
        raise FileNotFoundError(f"Folder not found: {source_dir}")

    parsed_files = _parse_python_files(source_dir)
    known_flags = _collect_flag_names(tree for _, tree in parsed_files)

    usages = []
    for file_name, tree in parsed_files:
        scanner = _FlagCheckVisitor(file_name, known_flags)
        scanner.visit(tree)
        usages.extend(scanner.usages)

    definition_order = {name: index for index, name in enumerate(known_flags)}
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


def _collect_flag_names(trees):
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

    for tree in trees:
        for node in ast.walk(tree):
            if isinstance(node, ast.Assign) and len(node.targets) == 1:
                target = node.targets[0]
                value = node.value
                if (
                    isinstance(target, ast.Name)
                    and isinstance(value, ast.Constant)
                    and isinstance(value.value, str)
                    and target.id == value.value
                ):
                    add(target.id)
            if _is_flag_check_call(node):
                argument = _flag_argument(node)
                if isinstance(argument, ast.Constant) and isinstance(argument.value, str):
                    add(argument.value)
            req_flag = extract_request_feature_flag(node)
            if req_flag:
                add(req_flag)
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
    if not (isinstance(argument, ast.Constant) and isinstance(argument.value, str)):
        return None
    value = argument.value
    if not value.strip() or "\n" in value or "\r" in value or "\x00" in value:
        return None
    return value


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

    def __init__(self, file_name, known_flags):
        self.file_name = file_name
        self.known_flags = set(known_flags)
        self.aliases = {}
        self._classes = []
        self._functions = []
        self._in_function = False
        self._seen = set()
        self.usages = []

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
        prev_in_fn = self._in_function
        self._in_function = True
        self.generic_visit(node)
        self._in_function = prev_in_fn
        self._functions.pop()

    def visit_AsyncFunctionDef(self, node):
        self.visit_FunctionDef(node)

    def visit_Call(self, node):
        if _is_flag_check_call(node):
            flag_name = self._flag_name_from_argument(_flag_argument(node))
            if flag_name:
                self._record(flag_name, getattr(node, "lineno", None))
        else:
            req_flag = extract_request_feature_flag(node)
            if req_flag:
                self._record(req_flag, getattr(node, "lineno", None))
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


def _detect_unsupported_patterns(file_name, tree):
    """Identify common non-is_enabled flag checks for reporting limitations."""
    findings = []
    seen = set()
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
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
