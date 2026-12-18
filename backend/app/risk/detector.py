"""Detect risky pairwise feature-flag interactions from Module 1 & Module 2 outputs."""

import ast
from collections import deque
from dataclasses import dataclass
from datetime import datetime, timezone
from itertools import combinations
import json
from pathlib import Path
from typing import Any

import networkx as nx

from app.dependencies.analyzer import (
    _class_aliases,
    _classify_method_kind,
    _index_classes,
    _method_receiver,
    _module_aliases,
    build_graph,
)
from app.discovery.scanner import discover_flags
from app.risk.models import RiskEvidence, RiskInteraction, RiskReport

HIGH_RISK_THRESHOLD = 70
MEDIUM_RISK_THRESHOLD = 35
SCHEMA_VERSION = "1.0"

_INFRASTRUCTURE_FILES = {"flags.py"}
_INFRASTRUCTURE_FUNCTIONS = {"is_enabled", "enable", "reset"}


BranchContext = tuple[tuple[str, bool], ...]


@dataclass(frozen=True)
class _SymbolEvent:
    symbol: str
    mode: str  # "READ" or "WRITE"
    line_number: int
    flag_name: str | None
    flag_state: bool | None  # True = flag enabled, False = flag disabled, None = unconditional
    value_kind: str  # "none", "non_none", or "unknown"
    branch_context: BranchContext = ()


@dataclass(frozen=True)
class _ExceptionEvent:
    exception_type: str
    message: str | None
    line_number: int
    flag_name: str | None
    flag_state: bool | None
    guard_symbols: tuple[str, ...]
    branch_context: BranchContext = ()

    @property
    def label(self) -> str:
        if self.message:
            return f"{self.exception_type}: {self.message}"
        return self.exception_type


@dataclass(frozen=True)
class _CallEvent:
    line_number: int
    callee_id: str
    branch_context: BranchContext = ()


@dataclass
class _FunctionFacts:
    function_id: str
    file_name: str
    function_name: str
    call_order: list[tuple[int, str]]
    symbol_events: list[_SymbolEvent]
    exception_events: list[_ExceptionEvent]
    call_events: list[_CallEvent] = None  # type: ignore[assignment]

    def __post_init__(self) -> None:
        if self.call_events is None:
            self.call_events = [
                _CallEvent(line_number=ln, callee_id=callee)
                for ln, callee in self.call_order
            ]


DEFAULT_RISK_LIMITATIONS = [
    "Risk scores (0-100) are static heuristic rankings, not proven probabilities of runtime failure.",
    "A LOW risk score does not guarantee that enabling a flag combination is safe at runtime.",
    "Only explicit is_enabled(...) checks, top-level functions, and statically resolvable class/instance/static methods are modeled; dynamic dispatch and inherited MRO methods are not resolved.",
]


def detect_risks(
    source_dir: str | Path,
    graph_path: str | Path | None = None,
    skip_syntax_errors: bool = False,
    warnings: list[str] | None = None,
    limitations: list[str] | None = None,
) -> RiskReport:
    """Analyze all feature-flag pairs and return a structured RiskReport."""
    source_dir = Path(source_dir)
    if not source_dir.is_dir():
        raise FileNotFoundError(f"Folder not found: {source_dir}")

    graph, source_graph_label = _load_or_build_graph(
        source_dir, graph_path, skip_syntax_errors=skip_syntax_errors
    )
    parsed_files = _parse_python_files(source_dir, skip_syntax_errors=skip_syntax_errors)
    known_flags, flag_order = _extract_flags(
        source_dir, graph, skip_syntax_errors=skip_syntax_errors
    )
    flag_aliases_by_file = _collect_flag_aliases(parsed_files, known_flags)
    function_facts = _analyze_functions(
        parsed_files, graph, known_flags, flag_aliases_by_file
    )

    flag_direct_fns, flag_reachable_fns = _compute_flag_reachability(
        graph, flag_order, function_facts
    )
    shared_var_index = _index_graph_shared_variables(graph)

    evidence_counter = 0

    def next_evidence_id() -> str:
        nonlocal evidence_counter
        evidence_counter += 1
        return f"ev_{evidence_counter:03d}"

    interactions: list[RiskInteraction] = []
    for flag_a, flag_b in combinations(flag_order, 2):
        interaction = _evaluate_pair(
            flag_a=flag_a,
            flag_b=flag_b,
            graph=graph,
            flag_direct_fns=flag_direct_fns,
            flag_reachable_fns=flag_reachable_fns,
            function_facts=function_facts,
            shared_var_index=shared_var_index,
            next_evidence_id=next_evidence_id,
        )
        interactions.append(interaction)

    interactions.sort(key=lambda item: (-item.risk_score, item.pair_id))
    assigned_interactions: list[RiskInteraction] = []
    priority = 1
    for item in interactions:
        if item.should_generate_tests:
            assigned_interactions.append(
                RiskInteraction(
                    pair_id=item.pair_id,
                    flags=item.flags,
                    risk_score=item.risk_score,
                    risk_level=item.risk_level,
                    should_generate_tests=item.should_generate_tests,
                    priority=priority,
                    score_breakdown=item.score_breakdown,
                    affected_modules=item.affected_modules,
                    affected_functions=item.affected_functions,
                    shared_symbols=item.shared_symbols,
                    reachable_exceptions=item.reachable_exceptions,
                    evidence=item.evidence,
                    recommended_test_focus=item.recommended_test_focus,
                )
            )
            priority += 1
        else:
            assigned_interactions.append(item)

    high_count = sum(1 for item in assigned_interactions if item.risk_level == "HIGH")
    medium_count = sum(1 for item in assigned_interactions if item.risk_level == "MEDIUM")
    low_count = sum(1 for item in assigned_interactions if item.risk_level == "LOW")
    test_candidates = sum(1 for item in assigned_interactions if item.should_generate_tests)

    report_warnings = list(warnings or [])
    if len(flag_order) < 2 and not report_warnings:
        report_warnings.append(
            f"Discovered {len(flag_order)} flag(s); at least 2 flags are needed for pairwise interaction analysis."
        )
    report_limitations = list(limitations) if limitations is not None else list(DEFAULT_RISK_LIMITATIONS)

    return RiskReport(
        schema_version=SCHEMA_VERSION,
        generated_at=datetime.now(timezone.utc).astimezone().isoformat(timespec="seconds"),
        source_graph=source_graph_label,
        total_flags=len(flag_order),
        total_pairs_analyzed=len(assigned_interactions),
        summary={
            "high": high_count,
            "medium": medium_count,
            "low": low_count,
            "test_candidates": test_candidates,
        },
        risks=assigned_interactions,
        warnings=report_warnings,
        limitations=report_limitations,
    )


def report_to_dict(report: RiskReport) -> dict[str, Any]:
    """Convert a RiskReport to a JSON-serializable dictionary."""
    return report.to_dict()


def save_risks(report: RiskReport, output_path: str | Path) -> Path:
    """Write a RiskReport to JSON and return the output path."""
    output_path = Path(output_path)
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(
        json.dumps(report_to_dict(report), indent=2) + "\n",
        encoding="utf-8",
    )
    return output_path


def format_report(report: RiskReport) -> str:
    """Format a RiskReport into a readable terminal summary."""
    lines = [
        f"Flags analyzed: {report.total_flags} | Pairs analyzed: {report.total_pairs_analyzed}",
        (
            f"Summary: HIGH={report.summary['high']} "
            f"MEDIUM={report.summary['medium']} "
            f"LOW={report.summary['low']} "
            f"(test candidates={report.summary['test_candidates']})"
        ),
        "",
    ]
    for risk in report.risks:
        lines.append(
            f"{' + '.join(risk.flags)} -> {risk.risk_level} ({risk.risk_score}/100)"
        )
        if risk.shared_symbols:
            lines.append(f"  Shared symbols: {', '.join(risk.shared_symbols)}")
        if risk.reachable_exceptions:
            lines.append(f"  Exceptions: {', '.join(risk.reachable_exceptions)}")
        for ev in risk.evidence:
            loc = f"{ev.file_path}:{ev.function_name}"
            if ev.line_number is not None:
                loc = f"{loc}:{ev.line_number}"
            lines.append(f"  - [{ev.signal_type} +{ev.points}] ({loc}) {ev.summary}")
    return "\n".join(lines)


def _load_or_build_graph(
    source_dir: Path,
    graph_path: str | Path | None,
    skip_syntax_errors: bool = False,
) -> tuple[nx.DiGraph, str]:
    if graph_path is not None:
        resolved = Path(graph_path)
        if resolved.is_file():
            payload = json.loads(resolved.read_text(encoding="utf-8"))
            return _graph_from_dict(payload), resolved.as_posix()
    graph = build_graph(source_dir, skip_syntax_errors=skip_syntax_errors)
    return graph, "in-memory"


def _graph_from_dict(payload: dict[str, Any]) -> nx.DiGraph:
    graph = nx.DiGraph()
    for node in payload.get("nodes", []):
        attrs = {k: v for k, v in node.items() if k != "id"}
        graph.add_node(node["id"], **attrs)
    for edge in payload.get("edges", []):
        graph.add_edge(edge["source"], edge["target"], relation=edge["relation"])
    graph.graph["shared_variables"] = payload.get("shared_variables", [])
    return graph


def _parse_python_files(
    source_dir: Path, skip_syntax_errors: bool = False
) -> list[tuple[str, ast.Module]]:
    parsed: list[tuple[str, ast.Module]] = []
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


def _extract_flags(
    source_dir: Path, graph: nx.DiGraph, skip_syntax_errors: bool = False
) -> tuple[set[str], list[str]]:
    order: list[str] = []
    seen: set[str] = set()
    if skip_syntax_errors:
        from app.discovery.scanner import discover_flags_with_diagnostics

        usages, _diag = discover_flags_with_diagnostics(source_dir)
    else:
        usages = discover_flags(source_dir)
    for usage in usages:
        if usage.flag_name not in seen:
            seen.add(usage.flag_name)
            order.append(usage.flag_name)
    for _node_id, attrs in graph.nodes(data=True):
        if attrs.get("kind") == "flag":
            label = attrs["label"]
            if label not in seen:
                seen.add(label)
                order.append(label)
    return seen, order


def _collect_flag_aliases(
    parsed_files: list[tuple[str, ast.Module]],
    known_flags: set[str],
) -> dict[str, dict[str, str]]:
    aliases_by_file: dict[str, dict[str, str]] = {}
    for file_name, tree in parsed_files:
        aliases: dict[str, str] = {}
        for node in ast.walk(tree):
            if isinstance(node, ast.ImportFrom):
                for alias in node.names:
                    if alias.name in known_flags:
                        aliases[alias.asname or alias.name] = alias.name
            elif isinstance(node, ast.Assign) and len(node.targets) == 1:
                target = node.targets[0]
                if not isinstance(target, ast.Name):
                    continue
                val = node.value
                if isinstance(val, ast.Constant) and isinstance(val.value, str):
                    if val.value in known_flags:
                        aliases[target.id] = val.value
                elif isinstance(val, ast.Name) and val.id in known_flags:
                    aliases[target.id] = val.id
        aliases_by_file[file_name] = aliases
    return aliases_by_file


def _compute_flag_reachability(
    graph: nx.DiGraph,
    flag_order: list[str],
    function_facts: dict[str, _FunctionFacts] | None = None,
) -> tuple[dict[str, set[str]], dict[str, set[str]]]:
    direct: dict[str, set[str]] = {flag: set() for flag in flag_order}
    reachable: dict[str, set[str]] = {flag: set() for flag in flag_order}

    for source, target, attrs in graph.edges(data=True):
        if attrs.get("relation") != "checks":
            continue
        flag_label = graph.nodes[source].get("label")
        if flag_label in direct:
            direct[flag_label].add(target)

    all_direct_fns = {fn_id for fns in direct.values() for fn_id in fns}

    for flag in flag_order:
        visited = set(direct[flag])
        queue = deque(direct[flag])
        while queue:
            current = queue.popleft()
            if _is_infrastructure_function(graph, current):
                continue
            reachable[flag].add(current)

            allowed_callees: set[str] | None = None
            if function_facts and current in function_facts:
                facts = function_facts[current]
                if facts.call_events:
                    allowed = set()
                    is_direct_multi = current in all_direct_fns
                    for ce in facts.call_events:
                        ctx = dict(ce.branch_context)
                        if ctx.get(flag) is False:
                            continue
                        if not is_direct_multi or not ce.branch_context or ctx.get(flag) is True:
                            allowed.add(ce.callee_id)
                    allowed_callees = allowed

            for _src, nxt, attrs in graph.out_edges(current, data=True):
                if attrs.get("relation") != "calls":
                    continue
                if allowed_callees is not None and nxt not in allowed_callees:
                    continue
                if nxt not in visited and not _is_infrastructure_function(graph, nxt):
                    visited.add(nxt)
                    queue.append(nxt)
    return direct, reachable


def _is_infrastructure_function(graph: nx.DiGraph, fn_id: str) -> bool:
    attrs = graph.nodes.get(fn_id, {})
    return (
        Path(attrs.get("file", "")).name in _INFRASTRUCTURE_FILES
        or attrs.get("label") in _INFRASTRUCTURE_FUNCTIONS
    )


def _index_graph_shared_variables(graph: nx.DiGraph) -> dict[str, set[str]]:
    index: dict[str, set[str]] = {}
    for entry in graph.graph.get("shared_variables", []):
        name = entry["name"]
        fn_ids = {
            f"function:{fn['file']}:{fn['name']}" for fn in entry.get("functions", [])
        }
        index[name] = fn_ids
    return index


def _analyze_functions(
    parsed_files: list[tuple[str, ast.Module]],
    graph: nx.DiGraph,
    known_flags: set[str],
    flag_aliases_by_file: dict[str, dict[str, str]],
) -> dict[str, _FunctionFacts]:
    module_names_by_file = {
        file_name: _module_level_names(tree) for file_name, tree in parsed_files
    }
    known_files = {file_name for file_name, _ in parsed_files}
    classes_by_file = _index_classes(parsed_files)
    call_targets_by_fn: dict[str, dict[str, str]] = {}
    call_target_ids_by_fn: dict[str, set[str]] = {}
    for source, target, attrs in graph.edges(data=True):
        if attrs.get("relation") == "calls":
            callee_label = graph.nodes[target].get("label", "")
            call_targets_by_fn.setdefault(source, {})[callee_label] = target
            call_target_ids_by_fn.setdefault(source, set()).add(target)

    facts: dict[str, _FunctionFacts] = {}
    for file_name, tree in parsed_files:
        aliases = flag_aliases_by_file.get(file_name, {})
        module_names = module_names_by_file.get(file_name, set())
        class_aliases = _class_aliases(tree, file_name, known_files, classes_by_file)
        module_aliases = _module_aliases(tree, file_name, known_files)

        specs: list[
            tuple[
                str,
                str,
                ast.FunctionDef | ast.AsyncFunctionDef,
                str | None,
                str | None,
            ]
        ] = []
        for node in tree.body:
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                specs.append(
                    (f"function:{file_name}:{node.name}", node.name, node, None, None)
                )
            elif isinstance(node, ast.ClassDef):
                for item in node.body:
                    if isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef)):
                        method_kind = _classify_method_kind(item)
                        receiver_info = _method_receiver(item, method_kind)
                        receiver = (
                            receiver_info[0]
                            if isinstance(receiver_info, tuple)
                            else receiver_info
                        )
                        qual_name = f"{node.name}.{item.name}"
                        specs.append(
                            (
                                f"function:{file_name}:{qual_name}",
                                qual_name,
                                item,
                                node.name,
                                receiver,
                            )
                        )

        for fn_id, fn_label, fn_node, class_name, receiver_name in specs:
            analyzer = _FunctionBodyAnalyzer(
                function_id=fn_id,
                file_name=file_name,
                function_name=fn_label,
                known_flags=known_flags,
                flag_aliases=aliases,
                module_names=module_names,
                call_targets=call_targets_by_fn.get(fn_id, {}),
                class_name=class_name,
                receiver_name=receiver_name,
                classes_by_file=classes_by_file,
                class_aliases=class_aliases,
                module_aliases=module_aliases,
                call_target_ids=call_target_ids_by_fn.get(fn_id, set()),
            )
            analyzer.analyze(fn_node)
            facts[fn_id] = analyzer.result()
    return facts


def _module_level_names(tree: ast.Module) -> set[str]:
    names: set[str] = set()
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


class _FunctionBodyAnalyzer:
    """Extract ordered calls, branch-attributed variable read/writes, and raises."""

    def __init__(
        self,
        function_id: str,
        file_name: str,
        function_name: str,
        known_flags: set[str],
        flag_aliases: dict[str, str],
        module_names: set[str],
        call_targets: dict[str, str],
        class_name: str | None = None,
        receiver_name: str | None = None,
        classes_by_file: dict[str, set[str]] | None = None,
        class_aliases: dict[str, tuple[str, str]] | None = None,
        module_aliases: dict[str, str] | None = None,
        call_target_ids: set[str] | None = None,
    ) -> None:
        self.function_id = function_id
        self.file_name = file_name
        self.function_name = function_name
        self.known_flags = known_flags
        self.flag_aliases = flag_aliases
        self.module_names = module_names
        self.call_targets = call_targets
        self.call_target_ids = call_target_ids or set(call_targets.values())
        self.class_name = class_name
        self.receiver_name = receiver_name
        self.classes_by_file = classes_by_file or {}
        self.class_aliases = class_aliases or {}
        self.module_aliases = module_aliases or {}

        self.local_symbol_aliases: dict[str, str] = {}
        self.local_instance_types: dict[str, tuple[str, str]] = {}
        self._pending_local_reads: dict[str, tuple[str, int, BranchContext]] = {}
        self._local_read_uses: dict[str, list[tuple[int, BranchContext]]] = {}
        self.call_order: list[tuple[int, str]] = []
        self.call_events: list[_CallEvent] = []
        self.symbol_events: list[_SymbolEvent] = []
        self.exception_events: list[_ExceptionEvent] = []

    def analyze(self, fn_node: ast.FunctionDef | ast.AsyncFunctionDef) -> None:
        all_args = list(fn_node.args.posonlyargs) + list(fn_node.args.args) + list(fn_node.args.kwonlyargs)
        for arg in all_args:
            if arg.annotation is not None:
                inferred = self._infer_class_ref(arg.annotation)
                if inferred is not None:
                    self.local_instance_types[arg.arg] = inferred
        self._walk_block(fn_node.body, branch_ctx=(), guards=[])
        self._flush_all_pending_local_reads()
        self._collapse_invariant_writes()

    def result(self) -> _FunctionFacts:
        return _FunctionFacts(
            function_id=self.function_id,
            file_name=self.file_name,
            function_name=self.function_name,
            call_order=self.call_order,
            symbol_events=self.symbol_events,
            exception_events=self.exception_events,
            call_events=self.call_events,
        )

    def _walk_block(
        self,
        statements: list[ast.stmt],
        branch_ctx: BranchContext,
        guards: list[tuple[str, ...]],
    ) -> None:
        current_ctx = branch_ctx
        for stmt in statements:
            if isinstance(stmt, ast.If):
                flag_conds = self._extract_flag_conditions(stmt.test)
                if flag_conds:
                    body_ctx = _merge_branch_context(current_ctx, flag_conds)
                    non_flag_guard_syms = self._extract_guard_symbols(
                        stmt.test, skip_flag_calls=True
                    )
                    if non_flag_guard_syms:
                        self._scan_expr(
                            stmt.test,
                            body_ctx if body_ctx is not None else current_ctx,
                            skip_flag_calls=True,
                        )
                    body_guards = guards + ([non_flag_guard_syms] if non_flag_guard_syms else [])
                    if body_ctx is not None:
                        self._walk_block(stmt.body, body_ctx, body_guards)

                    if len(flag_conds) == 1 and not non_flag_guard_syms:
                        f_name, f_state = flag_conds[0]
                        else_ctx = _merge_branch_context(current_ctx, [(f_name, not f_state)])
                        if stmt.orelse:
                            if else_ctx is not None:
                                self._walk_block(stmt.orelse, else_ctx, guards)
                        elif _always_exits(stmt.body) and else_ctx is not None:
                            # Statements after an early-return flag guard only run under the opposite flag state.
                            current_ctx = else_ctx
                    elif stmt.orelse:
                        self._walk_block(stmt.orelse, current_ctx, guards)
                    continue

                guard_syms = self._extract_guard_symbols(stmt.test)
                self._scan_expr(stmt.test, current_ctx)
                next_guards = guards + ([guard_syms] if guard_syms else [])
                self._walk_block(stmt.body, current_ctx, next_guards)
                if stmt.orelse:
                    self._walk_block(stmt.orelse, current_ctx, guards)
                continue

            if isinstance(stmt, ast.Raise):
                self._record_raise(stmt, current_ctx, guards)
                if stmt.exc is not None:
                    self._scan_expr(stmt.exc, current_ctx)
                continue

            if isinstance(stmt, ast.Return):
                self._record_return(stmt, current_ctx)
                continue

            if isinstance(stmt, (ast.Assign, ast.AnnAssign, ast.AugAssign)):
                self._record_assignment(stmt, current_ctx)
                continue

            if isinstance(stmt, ast.Delete):
                self._record_delete(stmt, current_ctx)
                continue

            if isinstance(stmt, ast.For):
                self._scan_expr(stmt.iter, current_ctx)
                self._walk_block(stmt.body, current_ctx, guards)
                if stmt.orelse:
                    self._walk_block(stmt.orelse, current_ctx, guards)
                continue

            if isinstance(stmt, ast.While):
                self._scan_expr(stmt.test, current_ctx)
                self._walk_block(stmt.body, current_ctx, guards)
                continue

            if isinstance(stmt, ast.With):
                for item in stmt.items:
                    self._scan_expr(item.context_expr, current_ctx)
                self._walk_block(stmt.body, current_ctx, guards)
                continue

            if isinstance(stmt, ast.Try):
                self._walk_block(stmt.body, current_ctx, guards)
                for handler in stmt.handlers:
                    self._walk_block(handler.body, current_ctx, guards)
                self._walk_block(stmt.orelse, current_ctx, guards)
                self._walk_block(stmt.finalbody, current_ctx, guards)
                continue

            if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                continue

            self._scan_expr(stmt, current_ctx)

    def _record_assignment(
        self,
        stmt: ast.Assign | ast.AnnAssign | ast.AugAssign,
        branch_ctx: BranchContext,
    ) -> None:
        if isinstance(stmt, ast.Assign):
            targets = stmt.targets
            value = stmt.value
        elif isinstance(stmt, ast.AnnAssign):
            targets = [stmt.target]
            value = stmt.value
        else:
            targets = [stmt.target]
            value = stmt.value

        # Handle pure local read deferral: `local_var = doc.get("key")`
        pure_symbol = (
            self._infer_pure_symbol_read(value)
            if (
                isinstance(stmt, (ast.Assign, ast.AnnAssign))
                and len(targets) == 1
                and isinstance(targets[0], ast.Name)
                and targets[0].id not in self.module_names
            )
            else None
        )

        if pure_symbol is not None and isinstance(targets[0], ast.Name):
            local_name = targets[0].id
            self._flush_pending_local_read(local_name)
            self.local_symbol_aliases[local_name] = pure_symbol
            self._pending_local_reads[local_name] = (pure_symbol, stmt.lineno, branch_ctx)
            self._local_read_uses[local_name] = []
            return

        if value is not None:
            self._scan_value_expr(value, branch_ctx)

        val_kind = _classify_value_kind(value)

        for target in targets:
            if isinstance(target, ast.Name):
                if target.id in self.module_names:
                    self._emit_symbol_event(
                        symbol=target.id,
                        mode="WRITE",
                        line_number=stmt.lineno,
                        branch_ctx=branch_ctx,
                        value_kind=val_kind,
                    )
                else:
                    self._flush_pending_local_read(target.id)
                    self.local_symbol_aliases.pop(target.id, None)
                    aliased = self._infer_pure_symbol_read(value)
                    if aliased:
                        self.local_symbol_aliases[target.id] = aliased
                    inferred_cls = (
                        self._infer_class_ref(stmt.annotation)
                        if isinstance(stmt, ast.AnnAssign) and stmt.annotation is not None
                        else None
                    )
                    if inferred_cls is None and isinstance(value, ast.Call):
                        inferred_cls = self._infer_class_ref(value.func)
                    if inferred_cls is not None:
                        self.local_instance_types[target.id] = inferred_cls
                    else:
                        self.local_instance_types.pop(target.id, None)
            elif isinstance(target, ast.Attribute):
                attr_sym = self._resolve_attr_symbol(target)
                if attr_sym:
                    self._emit_symbol_event(
                        symbol=attr_sym,
                        mode="WRITE",
                        line_number=stmt.lineno,
                        branch_ctx=branch_ctx,
                        value_kind=val_kind,
                    )
                if not (
                    isinstance(target.value, ast.Name)
                    and target.value.id == self.receiver_name
                ):
                    self._scan_expr(target.value, branch_ctx)
            elif isinstance(target, ast.Subscript):
                key = _string_constant(target.slice)
                if key:
                    self._emit_symbol_event(
                        symbol=key,
                        mode="WRITE",
                        line_number=stmt.lineno,
                        branch_ctx=branch_ctx,
                        value_kind=val_kind,
                    )
                self._scan_expr(target.value, branch_ctx)

        if isinstance(value, ast.Dict):
            for key_node, val_node in zip(value.keys, value.values):
                key = _string_constant(key_node)
                if key:
                    self._emit_symbol_event(
                        symbol=key,
                        mode="WRITE",
                        line_number=getattr(key_node, "lineno", stmt.lineno),
                        branch_ctx=branch_ctx,
                        value_kind=_classify_value_kind(val_node),
                    )

    def _record_return(self, stmt: ast.Return, branch_ctx: BranchContext) -> None:
        if stmt.value is None:
            return
        self._scan_value_expr(stmt.value, branch_ctx)
        if isinstance(stmt.value, ast.Dict):
            for key_node, val_node in zip(stmt.value.keys, stmt.value.values):
                key = _string_constant(key_node)
                if key:
                    self._emit_symbol_event(
                        symbol=key,
                        mode="WRITE",
                        line_number=getattr(key_node, "lineno", stmt.lineno),
                        branch_ctx=branch_ctx,
                        value_kind=_classify_value_kind(val_node),
                    )

    def _record_delete(self, stmt: ast.Delete, branch_ctx: BranchContext) -> None:
        for target in stmt.targets:
            if isinstance(target, ast.Subscript):
                key = _string_constant(target.slice)
                if key:
                    self._emit_symbol_event(
                        symbol=key,
                        mode="WRITE",
                        line_number=stmt.lineno,
                        branch_ctx=branch_ctx,
                        value_kind="none",
                    )
                self._scan_expr(target.value, branch_ctx)
            elif isinstance(target, ast.Attribute):
                attr_sym = self._resolve_attr_symbol(target)
                if attr_sym:
                    self._emit_symbol_event(
                        symbol=attr_sym,
                        mode="WRITE",
                        line_number=stmt.lineno,
                        branch_ctx=branch_ctx,
                        value_kind="none",
                    )
                if not (
                    isinstance(target.value, ast.Name)
                    and target.value.id == self.receiver_name
                ):
                    self._scan_expr(target.value, branch_ctx)

    def _scan_value_expr(
        self,
        value: ast.expr,
        branch_ctx: BranchContext,
    ) -> None:
        # Support inline ternary flag expressions: `x = a if is_enabled(FLAG) else b`
        if isinstance(value, ast.IfExp):
            conds = self._extract_flag_conditions(value.test)
            if conds:
                t_ctx = _merge_branch_context(branch_ctx, conds)
                if t_ctx is not None:
                    self._scan_expr(value.body, t_ctx)
                if len(conds) == 1:
                    f_ctx = _merge_branch_context(branch_ctx, [(conds[0][0], not conds[0][1])])
                    if f_ctx is not None:
                        self._scan_expr(value.orelse, f_ctx)
                else:
                    self._scan_expr(value.orelse, branch_ctx)
                return
        self._scan_expr(value, branch_ctx)

    def _scan_expr(
        self,
        node: ast.AST,
        branch_ctx: BranchContext,
        skip_flag_calls: bool = False,
    ) -> None:
        nodes = list(
            self._walk_expr(node, skip_flag_calls=skip_flag_calls)
            if skip_flag_calls
            else ast.walk(node)
        )
        call_func_ids = {
            id(sub.func)
            for sub in nodes
            if isinstance(sub, ast.Call) and isinstance(sub.func, ast.Attribute)
        }
        for sub in nodes:
            if isinstance(sub, ast.Call):
                callee_name = _call_name(sub.func)
                if skip_flag_calls and callee_name == "is_enabled":
                    continue
                target_id = self._resolve_call_target(sub.func)
                if target_id:
                    self.call_order.append((sub.lineno, target_id))
                    self.call_events.append(
                        _CallEvent(
                            line_number=sub.lineno,
                            callee_id=target_id,
                            branch_context=branch_ctx,
                        )
                    )
                if (
                    isinstance(sub.func, ast.Attribute)
                    and sub.func.attr == "get"
                    and sub.args
                ):
                    key = _string_constant(sub.args[0])
                    if key:
                        self._emit_symbol_event(
                            symbol=key,
                            mode="READ",
                            line_number=sub.lineno,
                            branch_ctx=branch_ctx,
                            value_kind="unknown",
                        )
            elif isinstance(sub, ast.Attribute) and isinstance(sub.ctx, ast.Load):
                if id(sub) in call_func_ids:
                    continue
                attr_sym = self._resolve_attr_symbol(sub)
                if attr_sym:
                    self._emit_symbol_event(
                        symbol=attr_sym,
                        mode="READ",
                        line_number=sub.lineno,
                        branch_ctx=branch_ctx,
                        value_kind="unknown",
                    )
            elif isinstance(sub, ast.Subscript) and isinstance(sub.ctx, ast.Load):
                key = _string_constant(sub.slice)
                if key:
                    self._emit_symbol_event(
                        symbol=key,
                        mode="READ",
                        line_number=sub.lineno,
                        branch_ctx=branch_ctx,
                        value_kind="unknown",
                    )
            elif isinstance(sub, ast.Name) and isinstance(sub.ctx, ast.Load):
                if sub.id in self._pending_local_reads:
                    self._local_read_uses[sub.id].append((sub.lineno, branch_ctx))
                elif sub.id in self.module_names:
                    self._emit_symbol_event(
                        symbol=sub.id,
                        mode="READ",
                        line_number=sub.lineno,
                        branch_ctx=branch_ctx,
                        value_kind="unknown",
                    )

    def _flush_pending_local_read(self, local_name: str) -> None:
        pending = self._pending_local_reads.pop(local_name, None)
        uses = self._local_read_uses.pop(local_name, [])
        if pending is None or not uses:
            return
        symbol, def_lineno, def_ctx = pending

        merged_uses: list[tuple[int, BranchContext]] = []
        for use_lineno, use_ctx in uses:
            merged = _merge_branch_context(def_ctx, list(use_ctx))
            if merged is not None:
                merged_uses.append((use_lineno, merged))
        if not merged_uses:
            return

        simplified_ctxs = _simplify_branch_contexts([ctx for _ln, ctx in merged_uses])
        if def_ctx in simplified_ctxs:
            self._emit_symbol_event(
                symbol=symbol,
                mode="READ",
                line_number=def_lineno,
                branch_ctx=def_ctx,
                value_kind="unknown",
            )
            return

        for ctx in simplified_ctxs:
            first_ln = next(
                (ln for ln, uctx in merged_uses if set(ctx).issubset(set(uctx))),
                def_lineno,
            )
            self._emit_symbol_event(
                symbol=symbol,
                mode="READ",
                line_number=first_ln,
                branch_ctx=ctx,
                value_kind="unknown",
            )

    def _flush_all_pending_local_reads(self) -> None:
        for local_name in list(self._pending_local_reads.keys()):
            self._flush_pending_local_read(local_name)

    def _collapse_invariant_writes(self) -> None:
        """Collapse WRITE events with identical (symbol, value_kind) across complementary (F=True, F=False) branches."""
        writes_by_key: dict[tuple[str, str], list[_SymbolEvent]] = {}
        non_writes: list[_SymbolEvent] = []
        for ev in self.symbol_events:
            if ev.mode == "WRITE":
                writes_by_key.setdefault((ev.symbol, ev.value_kind), []).append(ev)
            else:
                non_writes.append(ev)

        collapsed_writes: list[_SymbolEvent] = []
        for (symbol, value_kind), group in writes_by_key.items():
            simplified = _simplify_branch_contexts([ev.branch_context for ev in group])
            for ctx in simplified:
                first_ln = next(
                    (ev.line_number for ev in group if set(ctx).issubset(set(ev.branch_context))),
                    group[0].line_number,
                )
                flag_name, flag_state = _primary_flag_pair(ctx)
                collapsed_writes.append(
                    _SymbolEvent(
                        symbol=symbol,
                        mode="WRITE",
                        line_number=first_ln,
                        flag_name=flag_name,
                        flag_state=flag_state,
                        value_kind=value_kind,
                        branch_context=ctx,
                    )
                )

        self.symbol_events = sorted(
            [*non_writes, *collapsed_writes],
            key=lambda ev: (ev.line_number, ev.mode, ev.symbol),
        )

    def _emit_symbol_event(
        self,
        symbol: str,
        mode: str,
        line_number: int,
        branch_ctx: BranchContext,
        value_kind: str,
    ) -> None:
        flag_name, flag_state = _primary_flag_pair(branch_ctx)
        self.symbol_events.append(
            _SymbolEvent(
                symbol=symbol,
                mode=mode,
                line_number=line_number,
                flag_name=flag_name,
                flag_state=flag_state,
                value_kind=value_kind,
                branch_context=branch_ctx,
            )
        )

    def _record_raise(
        self,
        stmt: ast.Raise,
        branch_ctx: BranchContext,
        guards: list[tuple[str, ...]],
    ) -> None:
        exc_type = "Exception"
        message: str | None = None
        if isinstance(stmt.exc, ast.Call):
            exc_type = _call_name(stmt.exc.func) or "Exception"
            if stmt.exc.args:
                arg0 = stmt.exc.args[0]
                if isinstance(arg0, ast.Constant) and isinstance(arg0.value, str):
                    message = arg0.value
                elif isinstance(arg0, ast.JoinedStr):
                    parts = [
                        p.value if isinstance(p, ast.Constant) else "{...}"
                        for p in arg0.values
                    ]
                    message = "".join(str(p) for p in parts)
        elif isinstance(stmt.exc, ast.Name):
            exc_type = stmt.exc.id

        guard_symbols = tuple(
            dict.fromkeys(sym for group in guards for sym in group)
        )
        flag_name, flag_state = _primary_flag_pair(branch_ctx)
        self.exception_events.append(
            _ExceptionEvent(
                exception_type=exc_type,
                message=message,
                line_number=stmt.lineno,
                flag_name=flag_name,
                flag_state=flag_state,
                guard_symbols=guard_symbols,
                branch_context=branch_ctx,
            )
        )

    def _extract_flag_conditions(self, test: ast.expr) -> list[tuple[str, bool]]:
        single = self._extract_flag_condition(test)
        if single is not None:
            return [single]
        if isinstance(test, ast.BoolOp) and isinstance(test.op, ast.And):
            conds: list[tuple[str, bool]] = []
            for value in test.values:
                cond = self._extract_flag_condition(value)
                if cond is not None:
                    conds.append(cond)
            return conds
        return []

    def _extract_flag_condition(self, test: ast.expr) -> tuple[str, bool] | None:
        if isinstance(test, ast.UnaryOp) and isinstance(test.op, ast.Not):
            inner = self._extract_flag_condition(test.operand)
            if inner is not None:
                return inner[0], not inner[1]
            return None

        if not isinstance(test, ast.Call):
            return None
        func_name = _call_name(test.func)
        if func_name != "is_enabled":
            return None
        arg = test.args[0] if test.args else None
        if arg is None:
            for kw in test.keywords:
                if kw.arg == "flag":
                    arg = kw.value
                    break
        if isinstance(arg, ast.Constant) and isinstance(arg.value, str):
            if arg.value in self.known_flags:
                return arg.value, True
        if isinstance(arg, ast.Attribute) and arg.attr in self.known_flags:
            return arg.attr, True
        if isinstance(arg, ast.Name):
            resolved = self.flag_aliases.get(arg.id) or (
                arg.id if arg.id in self.known_flags else None
            )
            if resolved:
                return resolved, True
        return None

    def _walk_expr(self, root: ast.AST, skip_flag_calls: bool = False):
        """Yield AST nodes under root, pruning flag-check Call subtrees when requested."""
        queue = deque([root])
        while queue:
            cur = queue.popleft()
            if skip_flag_calls and isinstance(cur, ast.expr) and self._extract_flag_condition(cur) is not None:
                continue
            yield cur
            queue.extend(ast.iter_child_nodes(cur))

    def _extract_guard_symbols(
        self, test: ast.expr, skip_flag_calls: bool = False
    ) -> tuple[str, ...]:
        symbols: list[str] = []
        nodes = list(
            self._walk_expr(test, skip_flag_calls=True)
            if skip_flag_calls
            else ast.walk(test)
        )
        call_func_ids = {
            id(sub.func)
            for sub in nodes
            if isinstance(sub, ast.Call) and isinstance(sub.func, ast.Attribute)
        }
        for sub in nodes:
            if isinstance(sub, ast.Name):
                mapped = self.local_symbol_aliases.get(sub.id)
                if mapped:
                    symbols.append(mapped)
                elif sub.id in self.module_names:
                    symbols.append(sub.id)
            elif isinstance(sub, ast.Attribute) and id(sub) not in call_func_ids:
                attr_sym = self._resolve_attr_symbol(sub)
                if attr_sym:
                    symbols.append(attr_sym)
            elif isinstance(sub, ast.Subscript):
                key = _string_constant(sub.slice)
                if key:
                    symbols.append(key)
            elif (
                isinstance(sub, ast.Call)
                and isinstance(sub.func, ast.Attribute)
                and sub.func.attr == "get"
                and sub.args
            ):
                key = _string_constant(sub.args[0])
                if key:
                    symbols.append(key)
        return tuple(dict.fromkeys(symbols))

    def _infer_pure_symbol_read(self, expr: ast.expr | None) -> str | None:
        if expr is None:
            return None
        if isinstance(expr, ast.Subscript):
            return _string_constant(expr.slice)
        if (
            isinstance(expr, ast.Call)
            and isinstance(expr.func, ast.Attribute)
            and expr.func.attr == "get"
            and expr.args
        ):
            return _string_constant(expr.args[0])
        if isinstance(expr, ast.Attribute):
            return self._resolve_attr_symbol(expr)
        if isinstance(expr, ast.Name) and expr.id in self.module_names:
            return expr.id
        return None

    def _infer_class_ref(self, expr: ast.expr) -> tuple[str, str] | None:
        if isinstance(expr, ast.Name) and expr.id in self.class_aliases:
            return self.class_aliases[expr.id]
        if (
            isinstance(expr, ast.Attribute)
            and isinstance(expr.value, ast.Name)
            and expr.value.id in self.module_aliases
        ):
            mod_file = self.module_aliases[expr.value.id]
            if expr.attr in self.classes_by_file.get(mod_file, set()):
                return (mod_file, expr.attr)
        return None

    def _resolve_attr_symbol(self, node: ast.Attribute) -> str | None:
        target = node.value
        if isinstance(target, ast.Name):
            if self.class_name and self.receiver_name and target.id == self.receiver_name:
                return f"{self.class_name}.{node.attr}"
            if target.id in self.local_instance_types:
                _, cls_name = self.local_instance_types[target.id]
                return f"{cls_name}.{node.attr}"
            if target.id in self.class_aliases:
                _, cls_name = self.class_aliases[target.id]
                return f"{cls_name}.{node.attr}"
        cls_ref = self._infer_class_ref(target)
        if cls_ref is not None:
            return f"{cls_ref[1]}.{node.attr}"
        return None

    def _resolve_call_target(self, func: ast.expr) -> str | None:
        if isinstance(func, ast.Name):
            if func.id in self.call_targets:
                return self.call_targets[func.id]
            if func.id in self.class_aliases:
                owner_file, cls_name = self.class_aliases[func.id]
                return self._match_callee(owner_file, f"{cls_name}.__init__")
            return None

        if not isinstance(func, ast.Attribute):
            return None

        obj = func.value
        if isinstance(obj, ast.Name):
            if self.class_name and self.receiver_name and obj.id == self.receiver_name:
                return self._match_callee(self.file_name, f"{self.class_name}.{func.attr}")
            if obj.id in self.local_instance_types:
                owner_file, cls_name = self.local_instance_types[obj.id]
                return self._match_callee(owner_file, f"{cls_name}.{func.attr}")
            if obj.id in self.module_aliases:
                owner_file = self.module_aliases[obj.id]
                if func.attr in self.classes_by_file.get(owner_file, set()):
                    return self._match_callee(owner_file, f"{func.attr}.__init__")
                return self._match_callee(owner_file, func.attr)

        cls_ref = self._infer_class_ref(obj)
        if cls_ref is not None:
            owner_file, cls_name = cls_ref
            return self._match_callee(owner_file, f"{cls_name}.{func.attr}")
        return None

    def _match_callee(self, owner_file: str, label: str) -> str | None:
        candidate = f"function:{owner_file}:{label}"
        if candidate in self.call_target_ids:
            return candidate
        return self.call_targets.get(label)


def _merge_branch_context(
    base: BranchContext, additions: list[tuple[str, bool]]
) -> BranchContext | None:
    mapping = dict(base)
    for flag_name, flag_state in additions:
        if flag_name in mapping and mapping[flag_name] is not flag_state:
            return None
        mapping[flag_name] = flag_state
    return tuple(sorted(mapping.items()))


def _simplify_branch_contexts(ctxs: list[BranchContext]) -> list[BranchContext]:
    """Collapse complementary (F=True, F=False) branch pairs via Boolean resolution."""
    unique: list[BranchContext] = list(dict.fromkeys(ctxs))
    changed = True
    while changed:
        changed = False
        ctx_set = set(unique)
        for ctx in list(unique):
            mapping = dict(ctx)
            for flag_name, state in list(mapping.items()):
                complement = tuple(
                    sorted({**mapping, flag_name: not state}.items())
                )
                if complement in ctx_set:
                    reduced = tuple(
                        sorted((k, v) for k, v in mapping.items() if k != flag_name)
                    )
                    unique = [c for c in unique if c not in (ctx, complement)]
                    if reduced not in unique:
                        unique.append(reduced)
                    changed = True
                    break
            if changed:
                break
    return unique


def _primary_flag_pair(branch_ctx: BranchContext) -> tuple[str | None, bool | None]:
    if len(branch_ctx) == 1:
        return branch_ctx[0]
    return (None, None)


def _always_exits(statements: list[ast.stmt]) -> bool:
    if not statements:
        return False
    last = statements[-1]
    if isinstance(last, (ast.Return, ast.Raise)):
        return True
    if isinstance(last, ast.If) and last.body and last.orelse:
        return _always_exits(last.body) and _always_exits(last.orelse)
    return False


def _classify_value_kind(node: ast.expr | None) -> str:
    if node is None:
        return "unknown"
    if isinstance(node, ast.Constant):
        if node.value is None:
            return "none"
        return "non_none"
    if isinstance(node, (ast.JoinedStr, ast.BinOp, ast.Call, ast.List, ast.Dict)):
        return "non_none"
    return "unknown"


def _call_name(func: ast.expr) -> str | None:
    if isinstance(func, ast.Name):
        return func.id
    if isinstance(func, ast.Attribute):
        return func.attr
    return None


def _string_constant(node: ast.AST | None) -> str | None:
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        if node.value.isidentifier():
            return node.value
    return None


def _evaluate_pair(
    flag_a: str,
    flag_b: str,
    graph: nx.DiGraph,
    flag_direct_fns: dict[str, set[str]],
    flag_reachable_fns: dict[str, set[str]],
    function_facts: dict[str, _FunctionFacts],
    shared_var_index: dict[str, set[str]],
    next_evidence_id: Any,
) -> RiskInteraction:
    pair_flags = [flag_a, flag_b]
    pair_id = "+".join(sorted(pair_flags))

    reach_a = flag_reachable_fns.get(flag_a, set())
    reach_b = flag_reachable_fns.get(flag_b, set())
    direct_overlap = sorted(reach_a & reach_b)
    common_orchestrators = _find_common_orchestrators(
        graph, flag_a, flag_b, reach_a, reach_b, function_facts
    )

    evidence: list[RiskEvidence] = []

    # 1. Shared Functions & Pipeline Coupling (max 20)
    s_func = 0
    if direct_overlap:
        fn_pts = min(15, 10 + 5 * (len(direct_overlap) - 1))
        s_func += fn_pts
        first_fn = function_facts.get(direct_overlap[0])
        if first_fn:
            evidence.append(
                RiskEvidence(
                    evidence_id=next_evidence_id(),
                    signal_type="SHARED_FUNCTION",
                    severity="MEDIUM",
                    points=fn_pts,
                    file_path=first_fn.file_name,
                    function_name=first_fn.function_name,
                    line_number=None,
                    symbol=first_fn.function_name,
                    involved_flags=pair_flags,
                    graph_path=_build_pair_graph_path(
                        graph, flag_a, flag_b, direct_overlap[0], via_caller=False
                    ),
                    summary=(
                        f"Both {flag_a} and {flag_b} reach shared function "
                        f"'{first_fn.file_name}:{first_fn.function_name}'."
                    ),
                    details={"relationship": "direct_overlap", "functions": direct_overlap},
                )
            )

    primary_orchestrator: str | None = None
    orchestrator_order: tuple[str, str] | None = None
    if common_orchestrators:
        primary_orchestrator, orchestrator_order = common_orchestrators[0]
        orch_facts = function_facts.get(primary_orchestrator)
        orch_pts = 10
        s_func = min(20, s_func + orch_pts)
        if orch_facts:
            evidence.append(
                RiskEvidence(
                    evidence_id=next_evidence_id(),
                    signal_type="SHARED_FUNCTION",
                    severity="LOW",
                    points=orch_pts,
                    file_path=orch_facts.file_name,
                    function_name=orch_facts.function_name,
                    line_number=orch_facts.call_order[0][0] if orch_facts.call_order else None,
                    symbol=orch_facts.function_name,
                    involved_flags=pair_flags,
                    graph_path=_build_pair_graph_path(
                        graph, flag_a, flag_b, primary_orchestrator, via_caller=True
                    ),
                    summary=(
                        f"Both flags execute inside the '{orch_facts.file_name}:{orch_facts.function_name}' "
                        f"call pipeline."
                    ),
                    details={
                        "relationship": "shared_orchestrator",
                        "ordered_flags": list(orchestrator_order) if orchestrator_order else pair_flags,
                    },
                )
            )

    # 2. Shared State & Variables (max 35)
    s_state, shared_symbols, state_evidences = _evaluate_shared_variables(
        flag_a=flag_a,
        flag_b=flag_b,
        reach_a=reach_a,
        reach_b=reach_b,
        flag_direct_fns=flag_direct_fns,
        function_facts=function_facts,
        shared_var_index=shared_var_index,
        graph=graph,
        next_evidence_id=next_evidence_id,
    )
    evidence.extend(state_evidences)

    # Upgrade pipeline bonus (up to 20 cap) when ordered caller feeds a flag-dependent state conflict
    if orchestrator_order and s_state >= 15 and s_func < 20:
        bonus = min(10, 20 - s_func)
        s_func += bonus
        for ev_idx, ev in enumerate(evidence):
            if ev.signal_type == "SHARED_FUNCTION" and ev.details.get("relationship") == "shared_orchestrator":
                evidence[ev_idx] = RiskEvidence(
                    evidence_id=ev.evidence_id,
                    signal_type=ev.signal_type,
                    severity="MEDIUM",
                    points=ev.points + bonus,
                    file_path=ev.file_path,
                    function_name=ev.function_name,
                    line_number=ev.line_number,
                    symbol=ev.symbol,
                    involved_flags=ev.involved_flags,
                    graph_path=ev.graph_path,
                    summary=(
                        f"Ordered pipeline in '{ev.file_path}:{ev.function_name}' connects "
                        f"{orchestrator_order[0]} upstream to {orchestrator_order[1]} downstream."
                    ),
                    details={**ev.details, "pipeline_coupling": True},
                )
                break

    # 3. Conditional Execution Path Coupling (max 20)
    s_cond = 0
    same_fn_flags = sorted(flag_direct_fns.get(flag_a, set()) & flag_direct_fns.get(flag_b, set()))
    if same_fn_flags:
        s_cond += 10
        fn_facts = function_facts[same_fn_flags[0]]
        evidence.append(
            RiskEvidence(
                evidence_id=next_evidence_id(),
                signal_type="CONDITIONAL_PATH",
                severity="MEDIUM",
                points=10,
                file_path=fn_facts.file_name,
                function_name=fn_facts.function_name,
                line_number=None,
                symbol=fn_facts.function_name,
                involved_flags=pair_flags,
                graph_path=[f"flag:{flag_a}", same_fn_flags[0], f"flag:{flag_b}"],
                summary=f"Both flags branch inside the same function '{fn_facts.function_name}'.",
                details={"branch_scope": "intra_function"},
            )
        )

    if s_state >= 20 and primary_orchestrator:
        cond_pts = min(15, 20 - s_cond)
        s_cond += cond_pts
        target_fn_id = sorted(reach_b)[0] if reach_b else primary_orchestrator
        target_facts = function_facts.get(target_fn_id)
        if target_facts:
            evidence.append(
                RiskEvidence(
                    evidence_id=next_evidence_id(),
                    signal_type="CONDITIONAL_PATH",
                    severity="MEDIUM",
                    points=cond_pts,
                    file_path=target_facts.file_name,
                    function_name=target_facts.function_name,
                    line_number=None,
                    symbol=",".join(shared_symbols) if shared_symbols else None,
                    involved_flags=pair_flags,
                    graph_path=_build_pair_graph_path(
                        graph, flag_a, flag_b, primary_orchestrator, via_caller=True
                    ),
                    summary=(
                        f"Enabling {flag_a} and {flag_b} simultaneously activates interacting "
                        f"conditional branches over shared state ({', '.join(shared_symbols)})."
                    ),
                    details={"branch_polarity": {flag_a: True, flag_b: True}},
                )
            )

    # 4. Reachable Exception Paths (max 25)
    s_exc, reachable_exceptions, exc_evidences = _evaluate_exception_paths(
        flag_a=flag_a,
        flag_b=flag_b,
        reach_a=reach_a,
        reach_b=reach_b,
        flag_direct_fns=flag_direct_fns,
        direct_overlap=set(direct_overlap),
        shared_symbols=set(shared_symbols),
        s_state=s_state,
        function_facts=function_facts,
        next_evidence_id=next_evidence_id,
    )
    evidence.extend(exc_evidences)

    risk_score = min(100, s_func + s_state + s_cond + s_exc)
    risk_level = _classify_risk_level(risk_score)
    should_generate = risk_level in {"MEDIUM", "HIGH"}

    affected_fn_ids = set(direct_overlap)
    if primary_orchestrator and (s_state > 0 or s_exc > 0 or direct_overlap):
        affected_fn_ids.add(primary_orchestrator)
    if s_state > 0 or s_exc > 0:
        affected_fn_ids.update(reach_a)
        affected_fn_ids.update(reach_b)
    elif primary_orchestrator:
        affected_fn_ids.add(primary_orchestrator)

    affected_modules = sorted(
        {
            function_facts[fn_id].file_name
            for fn_id in (affected_fn_ids | reach_a | reach_b)
            if fn_id in function_facts
        }
    )
    affected_functions = sorted(
        {
            function_facts[fn_id].function_name
            for fn_id in affected_fn_ids
            if fn_id in function_facts
        }
    )

    test_focus = None
    if should_generate:
        entry_fn = primary_orchestrator or (
            sorted(reach_a | reach_b)[0] if (reach_a | reach_b) else None
        )
        entry_label = (
            f"{function_facts[entry_fn].file_name}::{function_facts[entry_fn].function_name}"
            if entry_fn and entry_fn in function_facts
            else None
        )
        test_focus = {
            "entry_point": entry_label,
            "flag_assignments": {flag_a: True, flag_b: True},
            "expected_failure_signals": reachable_exceptions,
        }

    return RiskInteraction(
        pair_id=pair_id,
        flags=pair_flags,
        risk_score=risk_score,
        risk_level=risk_level,
        should_generate_tests=should_generate,
        priority=None,
        score_breakdown={
            "shared_function": s_func,
            "shared_state": s_state,
            "conditional_path": s_cond,
            "exception_path": s_exc,
        },
        affected_modules=affected_modules,
        affected_functions=affected_functions,
        shared_symbols=shared_symbols,
        reachable_exceptions=reachable_exceptions,
        evidence=evidence,
        recommended_test_focus=test_focus,
    )


def _find_common_orchestrators(
    graph: nx.DiGraph,
    flag_a: str,
    flag_b: str,
    reach_a: set[str],
    reach_b: set[str],
    function_facts: dict[str, _FunctionFacts],
) -> list[tuple[str, tuple[str, str] | None]]:
    """Return callers that invoke both flag subgraphs, preferring direct orchestrators."""
    candidates: list[tuple[int, str, tuple[str, str] | None]] = []
    for node_id, attrs in graph.nodes(data=True):
        if attrs.get("kind") != "function" or _is_infrastructure_function(graph, node_id):
            continue
        facts = function_facts.get(node_id)
        if not facts:
            continue
        first_a_line = _earliest_call_line(facts, reach_a, graph)
        first_b_line = _earliest_call_line(facts, reach_b, graph)
        if first_a_line is None or first_b_line is None:
            continue
        direct_callees = {callee for _ln, callee in facts.call_order}
        is_direct = bool((direct_callees & reach_a) and (direct_callees & reach_b))
        is_test_file = "test" in attrs.get("file", "")
        rank = (0 if is_direct else 1) + (2 if is_test_file else 0)
        order = None
        if first_a_line != first_b_line:
            order = (flag_a, flag_b) if first_a_line < first_b_line else (flag_b, flag_a)
        candidates.append((rank, node_id, order))

    candidates.sort(key=lambda item: (item[0], item[1]))
    return [(node_id, order) for _rank, node_id, order in candidates]


def _earliest_call_line(
    facts: _FunctionFacts,
    target_set: set[str],
    graph: nx.DiGraph,
) -> int | None:
    for line_no, callee in facts.call_order:
        if callee in target_set:
            return line_no
        # Check 1-hop transitive reachability from callee
        for nxt in nx.descendants(graph, callee) if callee in graph else ():
            if nxt in target_set:
                return line_no
    return None


def _evaluate_shared_variables(
    flag_a: str,
    flag_b: str,
    reach_a: set[str],
    reach_b: set[str],
    flag_direct_fns: dict[str, set[str]],
    function_facts: dict[str, _FunctionFacts],
    shared_var_index: dict[str, set[str]],
    graph: nx.DiGraph,
    next_evidence_id: Any,
) -> tuple[int, list[str], list[RiskEvidence]]:
    all_direct_fns = {fn_id for fns in flag_direct_fns.values() for fn_id in fns}
    graph_symbols = {
        sym
        for sym, fn_ids in shared_var_index.items()
        if (fn_ids & reach_a) and (fn_ids & reach_b)
    }
    ast_symbols_a = {
        ev.symbol
        for fn_id in reach_a
        if fn_id in function_facts
        for ev in function_facts[fn_id].symbol_events
    }
    ast_symbols_b = {
        ev.symbol
        for fn_id in reach_b
        if fn_id in function_facts
        for ev in function_facts[fn_id].symbol_events
    }
    candidate_symbols = sorted(graph_symbols | (ast_symbols_a & ast_symbols_b))
    if not candidate_symbols:
        return 0, [], []

    total_pts = 0
    conflicting_symbols: list[str] = []
    evidences: list[RiskEvidence] = []

    for sym in candidate_symbols:
        events_a = _collect_symbol_events(
            sym, reach_a, function_facts, flag_a, flag_b, all_direct_fns
        )
        events_b = _collect_symbol_events(
            sym, reach_b, function_facts, flag_b, flag_a, all_direct_fns
        )
        if not events_a or not events_b:
            continue

        classification = _classify_symbol_conflict(
            flag_a, flag_b, events_a, events_b
        )
        if classification is None:
            continue

        pattern, pts, severity, anchor_fn_id, anchor_event, summary = classification
        total_pts += pts
        conflicting_symbols.append(sym)
        anchor_facts = function_facts[anchor_fn_id]
        evidences.append(
            RiskEvidence(
                evidence_id=next_evidence_id(),
                signal_type="SHARED_STATE",
                severity=severity,
                points=pts,
                file_path=anchor_facts.file_name,
                function_name=anchor_facts.function_name,
                line_number=anchor_event.line_number,
                symbol=sym,
                involved_flags=[flag_a, flag_b],
                graph_path=_build_symbol_graph_path(
                    graph, flag_a, flag_b, events_a[0][0], events_b[0][0]
                ),
                summary=summary,
                details={"access_pattern": pattern, "symbol": sym},
            )
        )

    return min(35, total_pts), conflicting_symbols, evidences


def _collect_symbol_events(
    symbol: str,
    fn_ids: set[str],
    function_facts: dict[str, _FunctionFacts],
    target_flag: str,
    other_flag: str,
    all_direct_fns: set[str],
) -> list[tuple[str, _SymbolEvent]]:
    collected: list[tuple[str, _SymbolEvent]] = []
    for fn_id in sorted(fn_ids):
        facts = function_facts.get(fn_id)
        if not facts:
            continue
        is_direct_fn = fn_id in all_direct_fns
        for ev in facts.symbol_events:
            if ev.symbol != symbol:
                continue
            ctx = dict(ev.branch_context)
            # In a function that directly checks flags, events inside an unrelated flag's branch
            # (i.e. neither unconditional nor mentioning target_flag) do not belong to target_flag.
            if is_direct_fn and ctx and target_flag not in ctx:
                continue
            collected.append((fn_id, ev))
    return collected


def _event_compatible_with_both_enabled(
    ev: _SymbolEvent,
    required_flag: str,
    other_flag: str,
    required_state: bool = True,
) -> bool:
    ctx = dict(ev.branch_context)
    if ctx.get(required_flag) is not required_state:
        return False
    # If this branch explicitly requires other_flag=False (e.g. if A ... elif B ...),
    # it cannot execute when both required_flag=True and other_flag=True.
    if ctx.get(other_flag) is False:
        return False
    return True


def _classify_symbol_conflict(
    flag_a: str,
    flag_b: str,
    events_a: list[tuple[str, _SymbolEvent]],
    events_b: list[tuple[str, _SymbolEvent]],
) -> tuple[str, int, str, str, _SymbolEvent, str] | None:
    """Detect whether a shared symbol varies across flag branches and conflicts."""
    # Check both directions for CONDITIONAL_OMIT -> READ
    for f_prod, evs_prod, f_cons, evs_cons in (
        (flag_a, events_a, flag_b, events_b),
        (flag_b, events_b, flag_a, events_a),
    ):
        false_writes = [
            (fn, e)
            for fn, e in evs_prod
            if e.mode == "WRITE"
            and e.value_kind == "non_none"
            and _event_compatible_with_both_enabled(e, f_prod, f_cons, required_state=False)
        ]
        true_writes = [
            (fn, e)
            for fn, e in evs_prod
            if e.mode == "WRITE"
            and e.value_kind == "non_none"
            and _event_compatible_with_both_enabled(e, f_prod, f_cons, required_state=True)
        ]
        cons_reads = [
            (fn, e)
            for fn, e in evs_cons
            if e.mode == "READ"
            and dict(e.branch_context).get(f_prod) is not False
            and (
                not e.branch_context
                or _event_compatible_with_both_enabled(e, f_cons, f_prod, required_state=True)
            )
        ]
        if false_writes and not true_writes and cons_reads:
            fn_id, anchor = false_writes[0]
            return (
                "CONDITIONAL_OMIT -> READ_REQUIRED",
                30,
                "HIGH",
                fn_id,
                anchor,
                (
                    f"When {f_prod} is enabled, setting '{anchor.symbol}' is skipped "
                    f"(only populated when {f_prod} is off), while {f_cons}'s path reads it."
                ),
            )

    # Check flag-dependent WRITE_WRITE
    true_writes_a = [
        (fn, e)
        for fn, e in events_a
        if e.mode == "WRITE" and _event_compatible_with_both_enabled(e, flag_a, flag_b, True)
    ]
    true_writes_b = [
        (fn, e)
        for fn, e in events_b
        if e.mode == "WRITE" and _event_compatible_with_both_enabled(e, flag_b, flag_a, True)
    ]
    if true_writes_a and true_writes_b:
        fn_id, anchor = true_writes_a[0]
        return (
            "WRITE_WRITE",
            25,
            "HIGH",
            fn_id,
            anchor,
            f"Both {flag_a} and {flag_b} write to shared symbol '{anchor.symbol}' when enabled.",
        )

    # Check flag-dependent WRITE_READ
    for f_writer, w_evs, f_reader, r_evs in (
        (flag_a, events_a, flag_b, events_b),
        (flag_b, events_b, flag_a, events_a),
    ):
        cond_writes = [
            (fn, e)
            for fn, e in w_evs
            if e.mode == "WRITE" and _event_compatible_with_both_enabled(e, f_writer, f_reader, True)
        ]
        cond_reads = [
            (fn, e)
            for fn, e in r_evs
            if e.mode == "READ" and _event_compatible_with_both_enabled(e, f_reader, f_writer, True)
        ]
        uncond_reads = [
            (fn, e)
            for fn, e in r_evs
            if e.mode == "READ" and not e.branch_context
        ]
        if cond_writes and cond_reads:
            fn_id, anchor = cond_writes[0]
            return (
                "WRITE_READ",
                20,
                "MEDIUM",
                fn_id,
                anchor,
                f"{f_writer} mutates '{anchor.symbol}' while {f_reader}'s enabled branch reads it.",
            )
        cross_fn_uncond_reads = [
            (fn_r, e_r)
            for fn_r, e_r in uncond_reads
            if any(fn_r != fn_w for fn_w, _ in cond_writes)
        ]
        if cond_writes and cross_fn_uncond_reads:
            fn_id, anchor = cond_writes[0]
            return (
                "WRITE_READ_UNCONDITIONAL",
                10,
                "LOW",
                fn_id,
                anchor,
                f"{f_writer} mutates '{anchor.symbol}', which is read unconditionally in {f_reader}'s function.",
            )

    # Flag-invariant writes (executed before any flag check) do not create a flag-interaction conflict.
    return None


def _evaluate_exception_paths(
    flag_a: str,
    flag_b: str,
    reach_a: set[str],
    reach_b: set[str],
    flag_direct_fns: dict[str, set[str]],
    direct_overlap: set[str],
    shared_symbols: set[str],
    s_state: int,
    function_facts: dict[str, _FunctionFacts],
    next_evidence_id: Any,
) -> tuple[int, list[str], list[RiskEvidence]]:
    total_pts = 0
    labels: list[str] = []
    evidences: list[RiskEvidence] = []
    all_direct_fns = {fn_id for fns in flag_direct_fns.values() for fn_id in fns}

    for flag_owner, other_flag, fn_ids in (
        (flag_a, flag_b, reach_a),
        (flag_b, flag_a, reach_b),
    ):
        for fn_id in sorted(fn_ids):
            facts = function_facts.get(fn_id)
            if not facts:
                continue
            is_direct_fn = fn_id in all_direct_fns
            for exc in facts.exception_events:
                ctx = dict(exc.branch_context)
                if ctx.get(flag_owner) is False or ctx.get(other_flag) is False:
                    continue
                if ctx:
                    if flag_owner not in ctx and (is_direct_fn or other_flag not in ctx):
                        continue
                guarded_conflict = set(exc.guard_symbols) & shared_symbols
                in_shared_fn = fn_id in direct_overlap
                if guarded_conflict:
                    pts = 25
                    severity = "HIGH"
                    summary = (
                        f"Reachable {exc.label} is directly guarded by shared symbol "
                        f"'{', '.join(sorted(guarded_conflict))}'."
                    )
                elif in_shared_fn and s_state >= 15:
                    pts = 15
                    severity = "MEDIUM"
                    summary = f"Reachable {exc.label} inside shared function '{facts.function_name}'."
                else:
                    continue

                total_pts += pts
                if exc.label not in labels:
                    labels.append(exc.label)
                evidences.append(
                    RiskEvidence(
                        evidence_id=next_evidence_id(),
                        signal_type="EXCEPTION_PATH",
                        severity=severity,
                        points=pts,
                        file_path=facts.file_name,
                        function_name=facts.function_name,
                        line_number=exc.line_number,
                        symbol=exc.exception_type,
                        involved_flags=[flag_owner],
                        graph_path=[f"flag:{flag_owner}", fn_id],
                        summary=summary,
                        details={
                            "exception_type": exc.exception_type,
                            "exception_message": exc.message,
                            "guard_symbols": list(exc.guard_symbols),
                        },
                    )
                )

    return min(25, total_pts), labels, evidences


def _build_pair_graph_path(
    graph: nx.DiGraph,
    flag_a: str,
    flag_b: str,
    pivot_fn: str,
    via_caller: bool,
) -> list[str]:
    node_a = f"flag:{flag_a}"
    node_b = f"flag:{flag_b}"
    if not via_caller:
        return [node_a, pivot_fn, node_b]
    target_a = _first_checked_fn(graph, node_a)
    target_b = _first_checked_fn(graph, node_b)
    path = [node_a]
    if target_a:
        path.append(target_a)
    path.append(pivot_fn)
    if target_b:
        path.append(target_b)
    path.append(node_b)
    return path


def _build_symbol_graph_path(
    graph: nx.DiGraph,
    flag_a: str,
    flag_b: str,
    fn_a: str,
    fn_b: str,
) -> list[str]:
    path = [f"flag:{flag_a}", fn_a]
    if fn_b != fn_a:
        path.append(fn_b)
    path.append(f"flag:{flag_b}")
    return path


def _first_checked_fn(graph: nx.DiGraph, flag_node: str) -> str | None:
    if flag_node not in graph:
        return None
    for _src, target, attrs in graph.out_edges(flag_node, data=True):
        if attrs.get("relation") == "checks":
            return target
    return None


def _classify_risk_level(score: int) -> str:
    if score >= HIGH_RISK_THRESHOLD:
        return "HIGH"
    if score >= MEDIUM_RISK_THRESHOLD:
        return "MEDIUM"
    return "LOW"
