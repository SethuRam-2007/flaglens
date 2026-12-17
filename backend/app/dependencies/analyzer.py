"""Build a map of how the sample store fits together.

The map is a graph: dots (nodes) connected by arrows (edges). NetworkX stores
that map. This module adds three kinds of dots and three kinds of arrows.

Dots:
- a feature flag, such as NEW_PAYMENT
- a function, such as charge
- a file, such as payment.py

Arrows:
- flag → function       the function checks that flag
- function → function   the first function calls the second
- function → file       the function is written in that file

It also lists shared variables. A name is shared when two or more functions
use it. payment_token is shared because place_order writes the order field
"payment_token" and charge reads it back with order.get("payment_token").
"""

import ast
import json
from pathlib import Path

import networkx as nx

from app.discovery.scanner import discover_flags


def build_graph(source_dir, skip_syntax_errors=False):
    """Read a Python folder and return a NetworkX directed graph."""
    source_dir = Path(source_dir)
    if not source_dir.is_dir():
        raise FileNotFoundError(f"Folder not found: {source_dir}")

    parsed_files = _parse_python_files(source_dir, skip_syntax_errors=skip_syntax_errors)
    files = [file_name for file_name, _tree in parsed_files]
    functions = _index_functions(parsed_files)

    graph = nx.DiGraph()
    _add_files_and_functions(graph, parsed_files)
    _add_flag_edges(graph, source_dir, skip_syntax_errors=skip_syntax_errors)
    _add_call_edges(graph, parsed_files, files, functions)
    graph.graph["shared_variables"] = _find_shared_variables(parsed_files)
    return graph


def save_graph(graph, output_path):
    """Write the graph to a JSON file and return that path."""
    output_path = Path(output_path)
    output_path.parent.mkdir(parents=True, exist_ok=True)
    payload = graph_to_dict(graph)
    output_path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    return output_path


def graph_to_dict(graph):
    """Turn the NetworkX graph into ordinary lists a JSON file can store."""
    nodes = []
    for node_id, attrs in graph.nodes(data=True):
        node = {
            "id": node_id,
            "kind": attrs["kind"],
            "label": attrs["label"],
        }
        if "file" in attrs:
            node["file"] = attrs["file"]
        nodes.append(node)
    nodes.sort(key=lambda node: (node["kind"], node["label"], node["id"]))

    edges = []
    for source, target, attrs in graph.edges(data=True):
        edges.append(
            {
                "source": source,
                "target": target,
                "relation": attrs["relation"],
            }
        )
    edges.sort(key=lambda edge: (edge["relation"], edge["source"], edge["target"]))

    return {
        "nodes": nodes,
        "edges": edges,
        "shared_variables": graph.graph.get("shared_variables", []),
    }


def format_report(graph):
    """Print flag chains, calls, and shared variables as plain text."""
    blocks = []
    for flag_name, function_id in _flag_links(graph):
        function_attrs = graph.nodes[function_id]
        file_name = function_attrs["file"]
        blocks.append(
            f"{flag_name}\n    →\n{function_attrs['label']}\n    →\n{file_name}"
        )

    for caller_id, callee_id in _call_links(graph):
        caller = graph.nodes[caller_id]["label"]
        callee = graph.nodes[callee_id]["label"]
        blocks.append(f"{caller}\n    →\n{callee}")

    blocks.append(_shared_block(graph.graph.get("shared_variables", [])))
    return "\n\n".join(blocks)


def _parse_python_files(source_dir, skip_syntax_errors=False):
    parsed = []
    for path in sorted(source_dir.rglob("*.py")):
        if "__pycache__" in path.parts:
            continue
        source = path.read_text(encoding="utf-8")
        try:
            tree = ast.parse(source, filename=str(path))
        except SyntaxError as exc:
            if skip_syntax_errors:
                continue
            raise SyntaxError(f"Could not read {path}: {exc.msg}") from exc
        parsed.append((path.relative_to(source_dir).as_posix(), tree))
    return parsed


def _index_functions(parsed_files):
    """Map each file to the function names defined at the top of that file."""
    functions = {}
    for file_name, tree in parsed_files:
        functions[file_name] = [
            node.name
            for node in tree.body
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
        ]
    return functions


def _add_files_and_functions(graph, parsed_files):
    for file_name, tree in parsed_files:
        graph.add_node(_file_id(file_name), kind="file", label=file_name)
        for node in tree.body:
            if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                continue
            function_id = _function_id(file_name, node.name)
            graph.add_node(
                function_id,
                kind="function",
                label=node.name,
                file=file_name,
            )
            graph.add_edge(function_id, _file_id(file_name), relation="defined_in")


def _add_flag_edges(graph, source_dir, skip_syntax_errors=False):
    """Connect each flag to the function that checks it."""
    seen = set()
    order = []
    if skip_syntax_errors:
        from app.discovery.scanner import discover_flags_with_diagnostics

        usages, _diag = discover_flags_with_diagnostics(source_dir)
    else:
        usages = discover_flags(source_dir)
    for usage in usages:
        if usage.flag_name not in seen:
            seen.add(usage.flag_name)
            order.append(usage.flag_name)
            graph.add_node(
                _flag_id(usage.flag_name),
                kind="flag",
                label=usage.flag_name,
            )
        function_id = _function_id(usage.file_name, usage.function_name)
        if function_id not in graph:
            graph.add_node(
                function_id,
                kind="function",
                label=usage.function_name,
                file=usage.file_name,
            )
        graph.add_edge(_flag_id(usage.flag_name), function_id, relation="checks")
    graph.graph["flag_order"] = order


def _add_call_edges(graph, parsed_files, files, functions):
    """Connect a function to the project functions it calls.

    checkout() can call place_order() because checkout.py imports place_order
    from orders.py. Builtins such as print() and round() are not in the
    project, so they do not become arrows.
    """
    known_files = set(files)
    functions_by_file = {
        file_name: set(names) for file_name, names in functions.items()
    }
    for file_name, tree in parsed_files:
        aliases = _function_aliases(tree, file_name, known_files, functions_by_file)
        modules = _module_aliases(tree, file_name, known_files)
        for node in tree.body:
            if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                continue
            caller_id = _function_id(file_name, node.name)
            visitor = _CallVisitor(caller_id, aliases, modules, functions_by_file)
            visitor.visit(node)
            for callee_id in visitor.calls:
                graph.add_edge(caller_id, callee_id, relation="calls")


def _find_shared_variables(parsed_files):
    """Return names that are used by at least two functions.

    Two patterns count:

    - A module variable, such as _stock, read by reset_inventory and
      sync_inventory.
    - A dictionary field, such as payment_token, written by one function
      and read by another. A field is a string key in order["payment_token"],
      in order.get("payment_token"), or in a dictionary assigned to a
      variable. A quoted sentence that only mentions the name does not count.
    """
    users = {}
    for file_name, tree in parsed_files:
        module_names = _module_level_names(tree)
        for node in tree.body:
            if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                continue
            collector = _NameUseCollector(module_names)
            collector.visit(node)
            for name in collector.names:
                users.setdefault(name, []).append(
                    {"name": node.name, "file": file_name}
                )

    shared = []
    for name in sorted(users):
        functions = _unique_functions(users[name])
        if len(functions) < 2:
            continue
        shared.append({"name": name, "functions": functions})
    return shared


def _function_aliases(tree, file_name, known_files, functions_by_file):
    """Map a local name to the project function it refers to."""
    aliases = {}
    for node in tree.body:
        if not isinstance(node, ast.ImportFrom):
            continue
        module_file = _resolve_import_from(file_name, node.module, node.level, known_files)
        if module_file is None:
            continue
        for alias in node.names:
            if alias.name not in functions_by_file.get(module_file, set()):
                continue
            local_name = alias.asname or alias.name
            aliases[local_name] = (module_file, alias.name)
    for function_name in functions_by_file.get(file_name, set()):
        aliases[function_name] = (file_name, function_name)
    return aliases


def _module_aliases(tree, file_name, known_files):
    """Map `import orders` or `from pkg import orders` so orders.place_order resolves."""
    modules = {}
    for node in tree.body:
        if isinstance(node, ast.Import):
            for alias in node.names:
                module_file = _module_to_file(alias.name, known_files)
                if module_file is not None:
                    modules[alias.asname or alias.name] = module_file
        elif isinstance(node, ast.ImportFrom):
            base_parts = _resolve_base_parts(file_name, node.module, node.level)
            if base_parts is None:
                continue
            for alias in node.names:
                candidate_parts = [*base_parts, *alias.name.split(".")]
                module_file = _parts_to_file(candidate_parts, known_files)
                if module_file is not None:
                    modules[alias.asname or alias.name] = module_file
    return modules


def _resolve_import_from(file_name, module_name, level, known_files):
    parts = _resolve_base_parts(file_name, module_name, level)
    if parts is None or not parts:
        return None
    return _parts_to_file(parts, known_files)


def _resolve_base_parts(file_name, module_name, level):
    if level and level > 0:
        file_parts = file_name.split("/")[:-1]
        up = level - 1
        if up > len(file_parts):
            return None
        prefix = file_parts[: len(file_parts) - up] if up > 0 else file_parts
        mod_parts = module_name.split(".") if module_name else []
        return [*prefix, *mod_parts]
    if not module_name:
        return None
    return module_name.split(".")


def _parts_to_file(parts, known_files):
    joined = "/".join(parts)
    for candidate in (f"{joined}.py", f"{joined}/__init__.py"):
        if candidate in known_files:
            return candidate
    return None


def _module_to_file(module_name, known_files):
    return _parts_to_file(module_name.split("."), known_files)


def collect_unsupported_constructs(source_dir):
    """Report Python constructs not modeled by top-level AST function dependency analysis."""
    source_dir = Path(source_dir)
    parsed = _parse_python_files(source_dir, skip_syntax_errors=True)
    constructs = []
    for file_name, tree in parsed:
        class_names = [
            node.name for node in tree.body if isinstance(node, ast.ClassDef)
        ]
        if class_names:
            constructs.append(
                f"{file_name}: class definitions ({', '.join(class_names[:4])}) — method calls inside classes are not indexed as top-level graph functions."
            )
        has_dynamic = any(
            isinstance(node, ast.Call)
            and isinstance(node.func, ast.Name)
            and node.func.id in {"getattr", "eval", "exec", "__import__"}
            for node in ast.walk(tree)
        )
        if has_dynamic:
            constructs.append(
                f"{file_name}: dynamic dispatch/evaluation calls (getattr/eval/exec) cannot be resolved statically."
            )
    return constructs


def _module_level_names(tree):
    names = set()
    for node in tree.body:
        targets = []
        if isinstance(node, ast.Assign):
            targets = node.targets
        elif isinstance(node, ast.AnnAssign):
            targets = [node.target]
        for target in targets:
            if isinstance(target, ast.Name) and target.id.isidentifier():
                names.add(target.id)
    return names


def _unique_functions(functions):
    seen = set()
    unique = []
    for function in sorted(functions, key=lambda item: (item["file"], item["name"])):
        key = (function["file"], function["name"])
        if key in seen:
            continue
        seen.add(key)
        unique.append(function)
    return unique


def _flag_links(graph):
    order = graph.graph.get("flag_order", [])
    rank = {name: index for index, name in enumerate(order)}
    links = []
    for source, target, attrs in graph.edges(data=True):
        if attrs.get("relation") != "checks":
            continue
        links.append((graph.nodes[source]["label"], target))
    links.sort(key=lambda item: (rank.get(item[0], len(rank)), item[0], item[1]))
    return links


def _call_links(graph):
    links = []
    for source, target, attrs in graph.edges(data=True):
        if attrs.get("relation") == "calls":
            links.append((source, target))
    links.sort(
        key=lambda item: (
            graph.nodes[item[0]].get("file", ""),
            graph.nodes[item[0]]["label"],
            graph.nodes[item[1]]["label"],
            graph.nodes[item[1]].get("file", ""),
        )
    )
    return links


def _shared_block(shared_variables):
    lines = ["Shared Variables:", ""]
    if not shared_variables:
        lines.append("(none)")
        return "\n".join(lines)

    parts = []
    for variable in shared_variables:
        chunk = [variable["name"], "", "Functions:"]
        for function in variable["functions"]:
            chunk.append(function["name"])
        parts.append("\n".join(chunk))
    lines.append("\n\n".join(parts))
    return "\n".join(lines)


def _flag_id(flag_name):
    return f"flag:{flag_name}"


def _function_id(file_name, function_name):
    return f"function:{file_name}:{function_name}"


def _file_id(file_name):
    return f"file:{file_name}"


class _CallVisitor(ast.NodeVisitor):
    """Record project functions called directly inside one function."""

    def __init__(self, caller_id, aliases, modules, functions_by_file):
        self.caller_id = caller_id
        self.aliases = aliases
        self.modules = modules
        self.functions_by_file = functions_by_file
        self.calls = []
        self._seen = set()
        self._depth = 0

    def visit_FunctionDef(self, node):
        self._walk_function(node)

    def visit_AsyncFunctionDef(self, node):
        self._walk_function(node)

    def visit_Call(self, node):
        callee_id = self._resolve(node.func)
        if callee_id and callee_id != self.caller_id and callee_id not in self._seen:
            self._seen.add(callee_id)
            self.calls.append(callee_id)
        self.generic_visit(node)

    def _walk_function(self, node):
        self._depth += 1
        if self._depth == 1:
            self.generic_visit(node)
        self._depth -= 1

    def _resolve(self, func):
        if isinstance(func, ast.Name):
            target = self.aliases.get(func.id)
            if target:
                return _function_id(target[0], target[1])
            return None
        if isinstance(func, ast.Attribute) and isinstance(func.value, ast.Name):
            module_file = self.modules.get(func.value.id)
            known = self.functions_by_file.get(module_file, set())
            if module_file and func.attr in known:
                return _function_id(module_file, func.attr)
        return None


class _NameUseCollector(ast.NodeVisitor):
    """Collect module variables and dictionary fields used in one function."""

    def __init__(self, module_names):
        self.module_names = module_names
        self.names = set()
        self._depth = 0

    def visit_FunctionDef(self, node):
        self._walk_function(node)

    def visit_AsyncFunctionDef(self, node):
        self._walk_function(node)

    def visit_Name(self, node):
        if node.id in self.module_names:
            self.names.add(node.id)
        self.generic_visit(node)

    def visit_Subscript(self, node):
        key = _string_constant(node.slice)
        if key:
            self.names.add(key)
        self.generic_visit(node)

    def visit_Call(self, node):
        if (
            isinstance(node.func, ast.Attribute)
            and node.func.attr == "get"
            and node.args
        ):
            key = _string_constant(node.args[0])
            if key:
                self.names.add(key)
        self.generic_visit(node)

    def visit_Assign(self, node):
        if isinstance(node.value, ast.Dict):
            for key in node.value.keys:
                text = _string_constant(key)
                if text:
                    self.names.add(text)
        self.generic_visit(node)

    def _walk_function(self, node):
        self._depth += 1
        if self._depth == 1:
            self.generic_visit(node)
        self._depth -= 1


def _string_constant(node):
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        if node.value.isidentifier():
            return node.value
    return None
