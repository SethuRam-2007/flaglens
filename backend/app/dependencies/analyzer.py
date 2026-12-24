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

from app.discovery.scanner import (
    DiscoveryBundle,
    ParsedProject,
    discover_flags_with_bundle,
    ensure_strict_ok,
    parse_project,
    validate_parsed_project_root,
)


def build_graph(
    source_dir,
    skip_syntax_errors=False,
    *,
    parsed_project: ParsedProject | None = None,
    discovery_bundle: DiscoveryBundle | None = None,
):
    """Read a Python folder and return a NetworkX directed graph."""
    source_dir = Path(source_dir)
    if not source_dir.is_dir():
        raise FileNotFoundError(f"Folder not found: {source_dir}")

    if discovery_bundle is not None:
        validate_parsed_project_root(discovery_bundle.parsed_project, source_dir)
        if parsed_project is None:
            parsed_project = discovery_bundle.parsed_project
        else:
            validate_parsed_project_root(parsed_project, source_dir)
    elif parsed_project is not None:
        validate_parsed_project_root(parsed_project, source_dir)
    else:
        parsed_project = parse_project(source_dir)

    if not skip_syntax_errors:
        ensure_strict_ok(parsed_project)

    if discovery_bundle is None:
        discovery_bundle = discover_flags_with_bundle(
            source_dir,
            parsed_project=parsed_project,
            skip_syntax_errors=skip_syntax_errors,
        )

    parsed_files = parsed_project.parsed_files
    files = [file_name for file_name, _tree in parsed_files]
    functions = _index_functions(parsed_files)

    graph = nx.DiGraph()
    _add_files_and_functions(graph, parsed_files)
    _add_flag_edges(
        graph,
        source_dir,
        skip_syntax_errors=skip_syntax_errors,
        discovery_bundle=discovery_bundle,
    )
    module_scope_files = {
        attrs["file"]
        for _nid, attrs in graph.nodes(data=True)
        if attrs.get("kind") == "function"
        and attrs.get("label") == "<module>"
        and attrs.get("file")
    }
    _add_call_edges(
        graph,
        parsed_files,
        files,
        functions,
        module_scope_files=module_scope_files,
    )
    graph.graph["shared_variables"] = _find_shared_variables(
        parsed_files,
        module_scope_files=module_scope_files,
    )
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
    resolved_root = source_dir.resolve()
    for path in sorted(source_dir.rglob("*.py")):
        if "__pycache__" in path.parts:
            continue
        if path.is_symlink() or not path.is_file() or not path.resolve().is_relative_to(resolved_root):
            continue
        try:
            source = path.read_text(encoding="utf-8")
        except (PermissionError, OSError, UnicodeDecodeError):
            if skip_syntax_errors:
                continue
            raise
        try:
            tree = ast.parse(source, filename=str(path))
        except SyntaxError as exc:
            if skip_syntax_errors:
                continue
            raise SyntaxError(f"Could not read {path}: {exc.msg}") from exc
        parsed.append((path.relative_to(source_dir).as_posix(), tree))
    return parsed


def _index_functions(parsed_files):
    """Map each file to top-level functions and qualified Class.method names."""
    functions = {}
    for file_name, tree in parsed_files:
        names = []
        for node in tree.body:
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                names.append(node.name)
            elif isinstance(node, ast.ClassDef):
                for item in node.body:
                    if isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef)):
                        names.append(f"{node.name}.{item.name}")
        functions[file_name] = names
    return functions


def _index_classes(parsed_files):
    """Map each file -> {class_name: {method_name: method_kind}}."""
    classes = {}
    for file_name, tree in parsed_files:
        file_classes = {}
        for node in tree.body:
            if not isinstance(node, ast.ClassDef):
                continue
            methods = {}
            for item in node.body:
                if isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    methods[item.name] = _classify_method_kind(item)
            file_classes[node.name] = methods
        classes[file_name] = file_classes
    return classes


def _classify_method_kind(fn_node):
    for dec in fn_node.decorator_list:
        if isinstance(dec, ast.Name):
            if dec.id == "staticmethod":
                return "staticmethod"
            if dec.id == "classmethod":
                return "classmethod"
    return "instance"


def _add_files_and_functions(graph, parsed_files):
    for file_name, tree in parsed_files:
        graph.add_node(_file_id(file_name), kind="file", label=file_name)
        for node in tree.body:
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                function_id = _function_id(file_name, node.name)
                graph.add_node(
                    function_id,
                    kind="function",
                    label=node.name,
                    file=file_name,
                )
                graph.add_edge(function_id, _file_id(file_name), relation="defined_in")
            elif isinstance(node, ast.ClassDef):
                for item in node.body:
                    if not isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef)):
                        continue
                    qual_name = f"{node.name}.{item.name}"
                    method_id = _function_id(file_name, qual_name)
                    graph.add_node(
                        method_id,
                        kind="function",
                        label=qual_name,
                        file=file_name,
                        class_name=node.name,
                        method_kind=_classify_method_kind(item),
                    )
                    graph.add_edge(method_id, _file_id(file_name), relation="defined_in")


def _add_flag_edges(
    graph,
    source_dir,
    skip_syntax_errors=False,
    *,
    discovery_bundle: DiscoveryBundle | None = None,
):
    """Connect each flag to the function that checks it."""
    seen = set()
    order = []
    if discovery_bundle is not None:
        usages = discovery_bundle.usages
    elif skip_syntax_errors:
        from app.discovery.scanner import discover_flags_with_diagnostics

        usages, _diag = discover_flags_with_diagnostics(source_dir)
    else:
        from app.discovery.scanner import discover_flags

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
            file_id = _file_id(usage.file_name)
            if file_id in graph:
                graph.add_edge(function_id, file_id, relation="defined_in")
        graph.add_edge(_flag_id(usage.flag_name), function_id, relation="checks")
    graph.graph["flag_order"] = order


def _index_celery_tasks(parsed_files):
    """Map each file to verified Celery task function names (`@shared_task`, verified `@task`/`@app.task`)."""
    known_files = {file_name for file_name, _tree in parsed_files}
    trees_by_file = dict(parsed_files)

    # Pass 1: collect direct Celery imports and local Celery(...) app instances per file.
    file_context = {}
    celery_app_exports = {}
    for file_name, tree in parsed_files:
        celery_modules = set()
        celery_classes = set()
        shared_task_names = set()
        verified_task_names = set()
        shadowed_names = set()
        app_names = set()

        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    if alias.name == "celery":
                        celery_modules.add(alias.asname or "celery")
                    elif alias.name.startswith("celery.") and alias.asname is None:
                        celery_modules.add("celery")
            elif isinstance(node, ast.ImportFrom):
                if node.level == 0 and node.module and (
                    node.module == "celery" or node.module.startswith("celery.")
                ):
                    for alias in node.names:
                        local_name = alias.asname or alias.name
                        if alias.name == "shared_task":
                            shared_task_names.add(local_name)
                        elif alias.name == "task":
                            verified_task_names.add(local_name)
                        elif alias.name == "Celery":
                            celery_classes.add(local_name)
                else:
                    for alias in node.names:
                        shadowed_names.add(alias.asname or alias.name)
            elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                # Local helper definitions override any implicit unimported @shared_task.
                shadowed_names.add(node.name)

        for stmt in getattr(tree, "body", ()):
            targets = []
            value = None
            if isinstance(stmt, ast.Assign) and stmt.targets:
                targets = stmt.targets
                value = stmt.value
            elif isinstance(stmt, ast.AnnAssign) and stmt.target is not None:
                targets = [stmt.target]
                value = stmt.value
            if value is not None:
                is_celery_inst = False
                if isinstance(value, ast.Call):
                    func = value.func
                    if isinstance(func, ast.Name) and func.id in celery_classes:
                        is_celery_inst = True
                    elif (
                        isinstance(func, ast.Attribute)
                        and func.attr == "Celery"
                        and isinstance(func.value, ast.Name)
                        and func.value.id in celery_modules
                    ):
                        is_celery_inst = True
                for target in targets:
                    if isinstance(target, ast.Name):
                        if is_celery_inst:
                            app_names.add(target.id)
                        else:
                            shadowed_names.add(target.id)

        if "shared_task" not in shadowed_names:
            shared_task_names.add("shared_task")

        celery_app_exports[file_name] = app_names
        file_context[file_name] = (
            celery_modules,
            shared_task_names,
            verified_task_names,
            app_names,
        )

    # Pass 2: propagate imported Celery app instances (`from app import celery_app`) and index decorated tasks.
    tasks_by_file = {}
    for file_name, tree in parsed_files:
        celery_modules, shared_task_names, verified_task_names, local_apps = file_context[file_name]
        app_names = set(local_apps)
        for stmt in getattr(tree, "body", ()):
            if isinstance(stmt, ast.ImportFrom):
                mod_file = _resolve_import_from(file_name, stmt.module, stmt.level, known_files)
                if mod_file and mod_file in celery_app_exports:
                    exported_apps = celery_app_exports[mod_file]
                    for alias in stmt.names:
                        if alias.name in exported_apps:
                            app_names.add(alias.asname or alias.name)

        file_tasks = set()
        for node in getattr(trees_by_file[file_name], "body", ()):
            if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                continue
            for dec in node.decorator_list:
                dec_expr = dec.func if isinstance(dec, ast.Call) else dec
                if isinstance(dec_expr, ast.Name):
                    if dec_expr.id in shared_task_names or dec_expr.id in verified_task_names:
                        file_tasks.add(node.name)
                        break
                elif isinstance(dec_expr, ast.Attribute) and isinstance(dec_expr.value, ast.Name):
                    base_name = dec_expr.value.id
                    if dec_expr.attr == "shared_task" and base_name in celery_modules:
                        file_tasks.add(node.name)
                        break
                    if dec_expr.attr == "task" and (
                        base_name in celery_modules or base_name in app_names
                    ):
                        file_tasks.add(node.name)
                        break
        tasks_by_file[file_name] = file_tasks
    return tasks_by_file


def _add_call_edges(graph, parsed_files, files, functions, module_scope_files=None):
    """Connect functions, class methods, and flagged module scopes to callees."""
    known_files = set(files)
    functions_by_file = {
        file_name: set(names) for file_name, names in functions.items()
    }
    classes_by_file = _index_classes(parsed_files)
    celery_tasks_by_file = _index_celery_tasks(parsed_files)
    flagged_modules = set(module_scope_files or ())

    def _record_edges(caller_id, visitor):
        for callee_id in visitor.calls:
            graph.add_edge(caller_id, callee_id, relation="calls")
        for async_id in visitor.async_dispatches:
            if not graph.has_edge(caller_id, async_id):
                graph.add_edge(caller_id, async_id, relation="dispatches_async")

    for file_name, tree in parsed_files:
        aliases = _function_aliases(tree, file_name, known_files, functions_by_file)
        class_aliases = _class_aliases(tree, file_name, known_files, classes_by_file)
        modules = _module_aliases(tree, file_name, known_files)

        if file_name in flagged_modules:
            caller_id = _function_id(file_name, "<module>")
            mod_visitor = _CallVisitor(
                caller_id=caller_id,
                current_file=file_name,
                aliases=aliases,
                class_aliases=class_aliases,
                modules=modules,
                functions_by_file=functions_by_file,
                classes_by_file=classes_by_file,
                celery_tasks_by_file=celery_tasks_by_file,
            )
            for stmt in tree.body:
                if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                    continue
                mod_visitor.visit(stmt)
            _record_edges(caller_id, mod_visitor)

        for node in tree.body:
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                caller_id = _function_id(file_name, node.name)
                visitor = _CallVisitor(
                    caller_id=caller_id,
                    current_file=file_name,
                    aliases=aliases,
                    class_aliases=class_aliases,
                    modules=modules,
                    functions_by_file=functions_by_file,
                    classes_by_file=classes_by_file,
                    celery_tasks_by_file=celery_tasks_by_file,
                )
                visitor.visit(node)
                _record_edges(caller_id, visitor)
            elif isinstance(node, ast.ClassDef):
                for item in node.body:
                    if not isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef)):
                        continue
                    qual_name = f"{node.name}.{item.name}"
                    caller_id = _function_id(file_name, qual_name)
                    method_kind = _classify_method_kind(item)
                    receiver_name, receiver_kind = _method_receiver(item, method_kind)
                    visitor = _CallVisitor(
                        caller_id=caller_id,
                        current_file=file_name,
                        aliases=aliases,
                        class_aliases=class_aliases,
                        modules=modules,
                        functions_by_file=functions_by_file,
                        classes_by_file=classes_by_file,
                        current_class=node.name,
                        receiver_name=receiver_name,
                        receiver_kind=receiver_kind,
                        celery_tasks_by_file=celery_tasks_by_file,
                    )
                    visitor.visit(item)
                    _record_edges(caller_id, visitor)


def _method_receiver(fn_node, method_kind):
    if method_kind == "staticmethod":
        return None, None
    args = fn_node.args.posonlyargs + fn_node.args.args
    if not args:
        return None, None
    return args[0].arg, method_kind


def _find_shared_variables(parsed_files, module_scope_files=None):
    """Return names used by at least two functions, methods, or flagged module scopes.

    Counts module variables, dictionary keys, and class-scoped instance/class
    attributes (`ClassName.attr`) so attributes on different classes stay isolated.
    """
    users = {}
    classes_by_file = _index_classes(parsed_files)
    known_files = {file_name for file_name, _tree in parsed_files}
    flagged_modules = set(module_scope_files or ())

    for file_name, tree in parsed_files:
        module_names = _module_level_names(tree)
        class_aliases = _class_aliases(tree, file_name, known_files, classes_by_file)
        if file_name in flagged_modules:
            mod_collector = _NameUseCollector(
                module_names=module_names,
                class_aliases=class_aliases,
            )
            for stmt in tree.body:
                if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                    continue
                mod_collector.visit(stmt)
            for name in mod_collector.names:
                users.setdefault(name, []).append(
                    {"name": "<module>", "file": file_name}
                )
        for node in tree.body:
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                collector = _NameUseCollector(
                    module_names=module_names,
                    class_aliases=class_aliases,
                )
                collector.visit(node)
                for name in collector.names:
                    users.setdefault(name, []).append(
                        {"name": node.name, "file": file_name}
                    )
            elif isinstance(node, ast.ClassDef):
                for item in node.body:
                    if not isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef)):
                        continue
                    qual_name = f"{node.name}.{item.name}"
                    method_kind = _classify_method_kind(item)
                    receiver_name, _kind = _method_receiver(item, method_kind)
                    collector = _NameUseCollector(
                        module_names=module_names,
                        class_aliases=class_aliases,
                        current_class=node.name,
                        receiver_name=receiver_name,
                    )
                    collector.visit(item)
                    for name in collector.names:
                        users.setdefault(name, []).append(
                            {"name": qual_name, "file": file_name}
                        )

    shared = []
    for name in sorted(users):
        functions = _unique_functions(users[name])
        if len(functions) < 2:
            continue
        shared.append({"name": name, "functions": functions})
    return shared


def _class_aliases(tree, file_name, known_files, classes_by_file):
    """Map local class names and imported classes to (file_name, class_name)."""
    aliases = {}
    for node in tree.body:
        if not isinstance(node, ast.ImportFrom):
            continue
        module_file = _resolve_import_from(file_name, node.module, node.level, known_files)
        if module_file is None:
            continue
        for alias in node.names:
            if alias.name in classes_by_file.get(module_file, {}):
                aliases[alias.asname or alias.name] = (module_file, alias.name)
    for class_name in classes_by_file.get(file_name, {}):
        aliases[class_name] = (file_name, class_name)
    return aliases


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


def collect_unsupported_constructs(
    source_dir, *, parsed_project: ParsedProject | None = None
):
    """Report Python constructs not modeled statically (inheritance, super, dynamic dispatch)."""
    source_dir = Path(source_dir)
    if parsed_project is not None:
        validate_parsed_project_root(parsed_project, source_dir)
        parsed = parsed_project.parsed_files
    else:
        parsed = _parse_python_files(source_dir, skip_syntax_errors=True)
    constructs = []
    for file_name, tree in parsed:
        inherited = [
            node.name
            for node in tree.body
            if isinstance(node, ast.ClassDef)
            and any(
                not (isinstance(base, ast.Name) and base.id in {"object", "Exception"})
                for base in node.bases
            )
        ]
        if inherited:
            constructs.append(
                f"{file_name}: class inheritance ({', '.join(inherited[:4])}) — inherited base methods are not resolved via MRO."
            )
        has_super = any(
            isinstance(node, ast.Call)
            and isinstance(node.func, ast.Name)
            and node.func.id == "super"
            for node in ast.walk(tree)
        )
        if has_super:
            constructs.append(
                f"{file_name}: super() calls are not resolved statically."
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
    """Record project functions, class methods, and verified Celery task dispatches."""

    def __init__(
        self,
        caller_id,
        current_file,
        aliases,
        class_aliases,
        modules,
        functions_by_file,
        classes_by_file,
        current_class=None,
        receiver_name=None,
        receiver_kind=None,
        celery_tasks_by_file=None,
    ):
        self.caller_id = caller_id
        self.current_file = current_file
        self.aliases = aliases
        self.class_aliases = class_aliases
        self.modules = modules
        self.functions_by_file = functions_by_file
        self.classes_by_file = classes_by_file
        self.current_class = current_class
        self.receiver_name = receiver_name
        self.receiver_kind = receiver_kind
        self.celery_tasks_by_file = celery_tasks_by_file or {}
        self.local_instance_types = {}
        self._shadowed_params = set()
        self.calls = []
        self._seen = set()
        self.async_dispatches = []
        self._seen_async = set()
        self._depth = 0

    def visit_FunctionDef(self, node):
        self._walk_function(node)

    def visit_AsyncFunctionDef(self, node):
        self._walk_function(node)

    def visit_Assign(self, node):
        if len(node.targets) == 1 and isinstance(node.targets[0], ast.Name):
            inferred = self._infer_class_ref(node.value)
            if inferred:
                self.local_instance_types[node.targets[0].id] = inferred
            else:
                self.local_instance_types.pop(node.targets[0].id, None)
        self.generic_visit(node)

    def visit_AnnAssign(self, node):
        if isinstance(node.target, ast.Name):
            inferred = self._infer_class_ref(node.value) or self._class_from_annotation(node.annotation)
            if inferred:
                self.local_instance_types[node.target.id] = inferred
        self.generic_visit(node)

    def visit_Call(self, node):
        callee_id = self._resolve(node.func)
        if callee_id and callee_id != self.caller_id and callee_id not in self._seen:
            self._seen.add(callee_id)
            self.calls.append(callee_id)
        else:
            async_callee_id = self._resolve_async_dispatch(node.func)
            if (
                async_callee_id
                and async_callee_id != self.caller_id
                and async_callee_id not in self._seen_async
            ):
                self._seen_async.add(async_callee_id)
                self.async_dispatches.append(async_callee_id)
        self.generic_visit(node)

    def _resolve_async_dispatch(self, func):
        if not isinstance(func, ast.Attribute) or func.attr not in {"delay", "apply_async"}:
            return None
        target_expr = func.value
        if isinstance(target_expr, ast.Name):
            if target_expr.id in self._shadowed_params:
                return None
            target = self.aliases.get(target_expr.id)
            if target and target[1] in self.celery_tasks_by_file.get(target[0], ()):
                return _function_id(target[0], target[1])
            return None
        if isinstance(target_expr, ast.Attribute) and isinstance(target_expr.value, ast.Name):
            if target_expr.value.id in self._shadowed_params:
                return None
            module_file = self.modules.get(target_expr.value.id)
            if module_file and target_expr.attr in self.celery_tasks_by_file.get(module_file, ()):
                return _function_id(module_file, target_expr.attr)
        return None

    def _walk_function(self, node):
        self._depth += 1
        if self._depth == 1:
            all_args = list(node.args.posonlyargs) + list(node.args.args) + list(node.args.kwonlyargs)
            if node.args.vararg is not None:
                all_args.append(node.args.vararg)
            if node.args.kwarg is not None:
                all_args.append(node.args.kwarg)
            self._shadowed_params = {arg.arg for arg in all_args}
            for arg in node.args.posonlyargs + node.args.args + node.args.kwonlyargs:
                if arg.arg != self.receiver_name and arg.annotation is not None:
                    inferred = self._class_from_annotation(arg.annotation)
                    if inferred:
                        self.local_instance_types[arg.arg] = inferred
            self.generic_visit(node)
        self._depth -= 1

    def _class_from_annotation(self, ann):
        if isinstance(ann, ast.Name):
            return self.class_aliases.get(ann.id)
        if isinstance(ann, ast.Attribute) and isinstance(ann.value, ast.Name):
            mod_file = self.modules.get(ann.value.id)
            if mod_file and ann.attr in self.classes_by_file.get(mod_file, {}):
                return (mod_file, ann.attr)
        return None

    def _infer_class_ref(self, expr):
        if not isinstance(expr, ast.Call):
            return None
        if isinstance(expr.func, ast.Name):
            return self.class_aliases.get(expr.func.id)
        if isinstance(expr.func, ast.Attribute) and isinstance(expr.func.value, ast.Name):
            mod_file = self.modules.get(expr.func.value.id)
            if mod_file and expr.func.attr in self.classes_by_file.get(mod_file, {}):
                return (mod_file, expr.func.attr)
        return None

    def _resolve(self, func):
        if isinstance(func, ast.Name):
            target = self.aliases.get(func.id)
            if target:
                return _function_id(target[0], target[1])
            return None
        if isinstance(func, ast.Attribute):
            # mod.ClassName.method()
            if (
                isinstance(func.value, ast.Attribute)
                and isinstance(func.value.value, ast.Name)
            ):
                mod_file = self.modules.get(func.value.value.id)
                cls_name = func.value.attr
                methods = self.classes_by_file.get(mod_file, {}).get(cls_name, {})
                if mod_file and func.attr in methods:
                    return _function_id(mod_file, f"{cls_name}.{func.attr}")
                return None

            if isinstance(func.value, ast.Name):
                base = func.value.id
                # self.method() or cls.method()
                if self.current_class and base == self.receiver_name:
                    methods = self.classes_by_file.get(self.current_file, {}).get(
                        self.current_class, {}
                    )
                    if func.attr in methods:
                        return _function_id(
                            self.current_file, f"{self.current_class}.{func.attr}"
                        )
                    return None
                # ClassName.method()
                cls_ref = self.class_aliases.get(base)
                if cls_ref:
                    cls_file, cls_name = cls_ref
                    methods = self.classes_by_file.get(cls_file, {}).get(cls_name, {})
                    if func.attr in methods:
                        return _function_id(cls_file, f"{cls_name}.{func.attr}")
                    return None
                # local_instance.method()
                inst_ref = self.local_instance_types.get(base)
                if inst_ref:
                    cls_file, cls_name = inst_ref
                    methods = self.classes_by_file.get(cls_file, {}).get(cls_name, {})
                    if func.attr in methods:
                        return _function_id(cls_file, f"{cls_name}.{func.attr}")
                    return None
                # module.func()
                module_file = self.modules.get(base)
                known = self.functions_by_file.get(module_file, set())
                if module_file and func.attr in known:
                    return _function_id(module_file, func.attr)
        return None


class _NameUseCollector(ast.NodeVisitor):
    """Collect module variables, dict fields, and class-scoped instance attributes."""

    def __init__(
        self,
        module_names,
        class_aliases=None,
        current_class=None,
        receiver_name=None,
    ):
        self.module_names = module_names
        self.class_aliases = class_aliases or {}
        self.current_class = current_class
        self.receiver_name = receiver_name
        self.local_instance_types = {}
        self.names = set()
        self._depth = 0
        self._call_func_ids = set()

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

    def visit_Attribute(self, node):
        if id(node) not in self._call_func_ids and isinstance(node.value, ast.Name):
            base = node.value.id
            if self.current_class and base == self.receiver_name:
                self.names.add(f"{self.current_class}.{node.attr}")
            elif base in self.local_instance_types:
                _cls_file, cls_name = self.local_instance_types[base]
                self.names.add(f"{cls_name}.{node.attr}")
        self.generic_visit(node)

    def visit_Call(self, node):
        self._call_func_ids.add(id(node.func))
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
        if len(node.targets) == 1 and isinstance(node.targets[0], ast.Name):
            if isinstance(node.value, ast.Call) and isinstance(node.value.func, ast.Name):
                cls_ref = self.class_aliases.get(node.value.func.id)
                if cls_ref:
                    self.local_instance_types[node.targets[0].id] = cls_ref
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
