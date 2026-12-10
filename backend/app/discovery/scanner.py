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
from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True)
class FlagUsage:
    """One place a feature flag is actually checked."""

    flag_name: str
    file_name: str
    function_name: str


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


def _parse_python_files(source_dir):
    """Return (file name, AST) pairs for every .py file under source_dir."""
    parsed = []
    for path in sorted(source_dir.rglob("*.py")):
        if "__pycache__" in path.parts:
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


def _flag_argument(call):
    """Return the flag passed to is_enabled, or None."""
    if call.args:
        return call.args[0]
    for keyword in call.keywords:
        if keyword.arg == "flag":
            return keyword.value
    return None


class _FlagCheckVisitor(ast.NodeVisitor):
    """Walk one file and record is_enabled(...) checks inside functions."""

    def __init__(self, file_name, known_flags):
        self.file_name = file_name
        self.known_flags = set(known_flags)
        self.aliases = {}
        self._functions = []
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

    def visit_FunctionDef(self, node):
        self._functions.append(node.name)
        self.generic_visit(node)
        self._functions.pop()

    def visit_AsyncFunctionDef(self, node):
        self.visit_FunctionDef(node)

    def visit_Call(self, node):
        if _is_flag_check_call(node):
            flag_name = self._flag_name_from_argument(_flag_argument(node))
            if flag_name:
                self._record(flag_name)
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
        if isinstance(argument, ast.Constant) and isinstance(argument.value, str):
            if argument.value in self.known_flags:
                return argument.value
        return None

    def _record(self, flag_name):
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
            )
        )
