"""Detect risky pairwise feature-flag interactions from Module 1 & Module 2 outputs."""

import ast
from collections import deque
from dataclasses import dataclass, field
from datetime import datetime, timezone
from itertools import combinations
import json
from pathlib import Path
from typing import Any

import networkx as nx

from app.dependencies.analyzer import (
    ClassMroIndex,
    DjangoModelIndex,
    FunctionOrmReturnSummary,
    ScopeBindings,
    _build_dependency_context,
    _class_aliases,
    _classify_method_kind,
    _collect_fn_drf_serializer_vars,
    _function_aliases,
    _index_classes,
    _index_functions,
    _is_get_user_model_call,
    _is_verified_drf_ctor_or_getter,
    _method_receiver,
    _module_aliases,
    _resolve_class_method,
    _resolve_drf_serializer_annotation,
    _resolve_model_manager_method,
    _resolve_module_expr,
    _resolve_orm_expr_target,
    _resolve_orm_model_expr,
    _resolve_project_callable,
    _validate_dependency_context_root,
    build_dependency_context,
    build_graph,
    classify_orm_call,
    collect_class_self_dict_attrs,
    collect_module_dict_names,
    extract_dict_update_items,
    is_dict_annotation,
    is_dict_init_expr,
    merge_function_scope_bindings,
)
from app.discovery.scanner import (
    DiscoveryBundle,
    FeatureRegistry,
    FileFeatureBindings,
    ParsedProject,
    WaffleBindings,
    build_feature_registry,
    collect_file_feature_bindings,
    collect_waffle_bindings,
    discover_flags,
    discover_flags_with_bundle,
    ensure_strict_ok,
    extract_project_has_feature_flag,
    extract_request_feature_flag,
    extract_waffle_flag,
    parse_project,
    validate_parsed_project_root,
)
from app.risk.models import RiskEvidence, RiskInteraction, RiskReport

HIGH_RISK_THRESHOLD = 70
MEDIUM_RISK_THRESHOLD = 35
SCHEMA_VERSION = "1.0"

_INFRASTRUCTURE_FILES = {"flags.py"}
_INFRASTRUCTURE_FUNCTIONS = {"is_enabled", "enable", "reset"}
_PURE_BUILTIN_CALLS = frozenset(
    {
        "str",
        "int",
        "float",
        "bool",
        "len",
        "abs",
        "min",
        "max",
        "sum",
        "round",
        "repr",
        "ord",
        "chr",
        "tuple",
        "frozenset",
    }
)
_PURE_STR_METHODS = frozenset(
    {
        "strip",
        "lstrip",
        "rstrip",
        "lower",
        "upper",
        "title",
        "replace",
        "split",
        "join",
        "format",
        "startswith",
        "endswith",
    }
)


def _is_known_str_expr(expr: ast.expr, shadowed: set[str]) -> bool:
    if isinstance(expr, ast.Constant) and isinstance(expr.value, str):
        return True
    if isinstance(expr, ast.JoinedStr):
        return True
    if (
        isinstance(expr, ast.Call)
        and isinstance(expr.func, ast.Name)
        and expr.func.id == "str"
        and "str" not in shadowed
    ):
        return True
    return False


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
    event_id: str = ""
    controlling_flag: str | None = None
    is_defensive_check: bool = False
    guarded_by: tuple[str, ...] = ()
    condition_clauses: tuple[BranchContext, ...] = ()
    condition_logic: str = ""
    positive_guard_symbols: tuple[str, ...] = ()
    negative_guard_symbols: tuple[str, ...] = ()
    uncertain_conditions: tuple[str, ...] = ()
    orm_operation: str | None = None
    is_orm: bool = False
    is_dict_key: bool = False
    container_kind: str = ""
    container_id: str = ""
    requires_dict_provenance: bool = False


@dataclass(frozen=True)
class _PrecedenceEvent:
    earlier_flag: str
    later_flag: str
    earlier_state: bool
    later_state: bool
    earlier_line: int
    later_line: int
    earlier_summary: str
    later_summary: str
    shared_targets: tuple[str, ...]
    suppression_kind: str  # "potentially_harmful_suppression" | "intentional_priority" | "uncertain_precedence"
    confidence: str  # "MEDIUM" | "LOW"
    points: int
    reason: str
    confidence_limitation: str
    precedence_kind: str = "if_elif"  # "if_elif" | "early_return" | "early_raise"
    required_outer_flags: tuple[tuple[str, bool], ...] = ()


@dataclass(frozen=True)
class _ExceptionEvent:
    exception_type: str
    message: str | None
    line_number: int
    flag_name: str | None
    flag_state: bool | None
    guard_symbols: tuple[str, ...]
    branch_context: BranchContext = ()
    condition_clauses: tuple[BranchContext, ...] = ()
    condition_logic: str = ""
    positive_guard_symbols: tuple[str, ...] = ()
    negative_guard_symbols: tuple[str, ...] = ()
    uncertain_conditions: tuple[str, ...] = ()
    orm_operation: str | None = None
    is_orm: bool = False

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
    arg_containers: tuple[tuple[int | None, str | None, str, str], ...] = ()


@dataclass
class _FunctionFacts:
    function_id: str
    file_name: str
    function_name: str
    call_order: list[tuple[int, str]]
    symbol_events: list[_SymbolEvent]
    exception_events: list[_ExceptionEvent]
    call_events: list[_CallEvent] = None  # type: ignore[assignment]
    precedence_events: list[_PrecedenceEvent] = field(default_factory=list)
    async_call_events: list[_CallEvent] = field(default_factory=list)
    uncertain_orm_events: tuple[str, ...] = ()
    param_names: tuple[str, ...] = ()
    kwonly_names: tuple[str, ...] = ()
    returned_dict_containers: tuple[tuple[str, str], ...] = ()
    flag_branch_clauses: tuple[BranchContext, ...] = ()
    is_pure_candidate: bool = False
    pure_callee_deps: tuple[str, ...] = ()
    wrapper_checked_flags: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        if self.call_events is None:
            self.call_events = [
                _CallEvent(line_number=ln, callee_id=callee)
                for ln, callee in self.call_order
            ]


@dataclass(frozen=True)
class _AsyncDispatchInfo:
    file_path: str
    function_name: str
    line_number: int | None
    symbol: str
    graph_path: list[str]
    summary: str
    details: dict[str, Any]
    affected_fn_ids: frozenset[str]


DEFAULT_RISK_LIMITATIONS = [
    "Risk scores (0-100) are static heuristic rankings, not proven probabilities of runtime failure.",
    "A LOW risk score does not guarantee that enabling a flag combination is safe at runtime.",
    (
        "Only explicit is_enabled(...), literal request.feature(...) / self.request.feature(...), "
        "statically imported Django Waffle (switch_is_active, sample_is_active, flag_is_active), and "
        "verified project.has_feature(Feature.<MEMBER>) checks, top-level/module scopes, and statically "
        "resolvable class/instance/static methods are modeled; dynamic flag names/enum attributes, "
        "arbitrary <obj>.feature(...) / <obj>.has_feature(...) calls, dynamic imports, dynamic dispatch, "
        "and inherited MRO methods are not resolved."
    ),
]


def detect_risks(
    source_dir: str | Path,
    graph_path: str | Path | None = None,
    skip_syntax_errors: bool = False,
    warnings: list[str] | None = None,
    limitations: list[str] | None = None,
    *,
    parsed_project: ParsedProject | None = None,
    discovery_bundle: DiscoveryBundle | None = None,
    precomputed_graph: nx.DiGraph | None = None,
    dependency_context: dict[str, Any] | None = None,
) -> RiskReport:
    """Analyze all feature-flag pairs and return a structured RiskReport."""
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

    if dependency_context is not None:
        _validate_dependency_context_root(dependency_context, source_dir)
    else:
        dependency_context = build_dependency_context(
            source_dir,
            parsed_project=parsed_project,
            skip_syntax_errors=skip_syntax_errors,
        )

    graph, source_graph_label = _load_or_build_graph(
        source_dir,
        graph_path,
        skip_syntax_errors=skip_syntax_errors,
        parsed_project=parsed_project,
        discovery_bundle=discovery_bundle,
        precomputed_graph=precomputed_graph,
        dependency_context=dependency_context,
    )
    parsed_files = parsed_project.parsed_files
    known_flags, flag_order = _extract_flags(
        source_dir,
        graph,
        skip_syntax_errors=skip_syntax_errors,
        discovery_bundle=discovery_bundle,
    )
    flag_aliases_by_file = _collect_flag_aliases(parsed_files, known_flags)
    module_dicts_by_file = {
        file_name: collect_module_dict_names(tree) for file_name, tree in parsed_files
    }
    self_dict_attrs = collect_class_self_dict_attrs(parsed_files, module_dicts_by_file)
    function_facts = _analyze_functions(
        parsed_files,
        graph,
        known_flags,
        flag_aliases_by_file,
        discovery_bundle=discovery_bundle,
        dependency_context=dependency_context,
        module_dicts_by_file=module_dicts_by_file,
        self_dict_attrs=self_dict_attrs,
    )
    dict_container_resolver = _DictContainerResolver(function_facts)
    _prune_unverified_dict_update_events(
        function_facts,
        dict_container_resolver,
        module_dicts_by_file,
        self_dict_attrs,
    )

    infra_fn_ids = _index_infrastructure_functions(graph)
    flag_direct_fns, flag_reachable_fns = _compute_flag_reachability(
        graph, flag_order, function_facts, infra_fn_ids=infra_fn_ids
    )
    has_async_edges = any(
        attrs.get("relation") == "dispatches_async"
        for _u, _v, attrs in graph.edges(data=True)
    )
    sync_graph = (
        nx.subgraph_view(
            graph,
            filter_edge=lambda u, v: graph[u][v].get("relation") != "dispatches_async",
        )
        if has_async_edges
        else graph
    )
    pure_helper_fns = _resolve_pure_helper_functions(
        function_facts, graph, flag_direct_fns
    )
    async_dispatch_map = (
        _compute_async_dispatch_map(
            graph,
            flag_order,
            flag_direct_fns,
            flag_reachable_fns,
            function_facts,
            pure_helper_fns=pure_helper_fns,
            infra_fn_ids=infra_fn_ids,
        )
        if has_async_edges
        else {}
    )
    shared_var_index = _index_graph_shared_variables(graph)
    caller_guard_contexts = _compute_caller_guard_contexts(
        graph,
        flag_order,
        flag_direct_fns,
        flag_reachable_fns,
        function_facts,
        infra_fn_ids=infra_fn_ids,
    )
    pos_guard_flag_map, neg_guard_flag_map = _index_symbol_flag_guards(function_facts)
    # Scoped strictly to this read-only graph traversal inside detect_risks.
    descendants_cache: dict[str, frozenset[str]] = {}
    orchestrator_index = _build_orchestrator_index(
        sync_graph,
        flag_order,
        flag_direct_fns,
        flag_reachable_fns,
        function_facts,
        infra_fn_ids=infra_fn_ids,
    )

    evidence_counter = 0
    unresolved_scopes: set[str] = set()

    def next_evidence_id() -> str:
        nonlocal evidence_counter
        evidence_counter += 1
        return f"ev_{evidence_counter:03d}"

    interactions: list[RiskInteraction] = []
    for flag_a, flag_b in combinations(flag_order, 2):
        interaction = _evaluate_pair(
            flag_a=flag_a,
            flag_b=flag_b,
            graph=sync_graph,
            flag_direct_fns=flag_direct_fns,
            flag_reachable_fns=flag_reachable_fns,
            function_facts=function_facts,
            shared_var_index=shared_var_index,
            next_evidence_id=next_evidence_id,
            unresolved_scopes=unresolved_scopes,
            descendants_cache=descendants_cache,
            orchestrator_index=orchestrator_index,
            async_dispatch_info=async_dispatch_map.get((flag_a, flag_b))
            or async_dispatch_map.get((flag_b, flag_a)),
            pos_guard_flag_map=pos_guard_flag_map,
            neg_guard_flag_map=neg_guard_flag_map,
            caller_guard_contexts=caller_guard_contexts,
            dict_container_resolver=dict_container_resolver,
            pure_helper_fns=pure_helper_fns,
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
                    multi_flag_context=item.multi_flag_context,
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
    if any(fn_id.endswith(":<module>") for fn_id in function_facts):
        mod_note = (
            "Module-level (<module>) flag checks are modeled via top-level AST statements; "
            "dynamic module initialization and import side effects are not executed."
        )
        if mod_note not in report_limitations:
            report_limitations.append(mod_note)
    if unresolved_scopes:
        unresolved_list = ", ".join(sorted(unresolved_scopes))
        report_warnings.append(
            f"Skipped unresolvable AST scope evidence for node(s): {unresolved_list}."
        )
        scope_note = (
            "Some graph scope nodes lacked matching AST definitions and were reported "
            "without fabricated evidence."
        )
        if scope_note not in report_limitations:
            report_limitations.append(scope_note)

    has_resolved_orm = any(
        ev.is_orm
        for facts in function_facts.values()
        for ev in facts.symbol_events
    )
    if has_resolved_orm:
        orm_note = (
            "Django ORM operations track statically resolvable model READ/WRITE access (orm:<Model>); "
            "exact database rows, query predicates, and transaction execution order are not resolved."
        )
        if orm_note not in report_limitations:
            report_limitations.append(orm_note)

    uncertain_orm_notes = list(
        dict.fromkeys(
            note
            for facts in function_facts.values()
            for note in facts.uncertain_orm_events
        )
    )
    for note in uncertain_orm_notes:
        if note not in report_warnings:
            report_warnings.append(note)
        if note not in report_limitations:
            report_limitations.append(note)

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
    *,
    parsed_project: ParsedProject | None = None,
    discovery_bundle: DiscoveryBundle | None = None,
    precomputed_graph: nx.DiGraph | None = None,
    dependency_context: dict[str, Any] | None = None,
) -> tuple[nx.DiGraph, str]:
    if precomputed_graph is not None:
        if graph_path is not None:
            resolved = Path(graph_path)
            if resolved.is_file():
                return precomputed_graph, resolved.as_posix()
        return precomputed_graph, "in-memory"
    if graph_path is not None:
        resolved = Path(graph_path)
        if resolved.is_file():
            payload = json.loads(resolved.read_text(encoding="utf-8"))
            return _graph_from_dict(payload), resolved.as_posix()
    graph = build_graph(
        source_dir,
        skip_syntax_errors=skip_syntax_errors,
        parsed_project=parsed_project,
        discovery_bundle=discovery_bundle,
        dependency_context=dependency_context,
    )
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


def _extract_flags(
    source_dir: Path,
    graph: nx.DiGraph,
    skip_syntax_errors: bool = False,
    *,
    discovery_bundle: DiscoveryBundle | None = None,
) -> tuple[set[str], list[str]]:
    order: list[str] = []
    seen: set[str] = set()
    if discovery_bundle is not None:
        usages = discovery_bundle.usages
    elif skip_syntax_errors:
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
    *,
    infra_fn_ids: frozenset[str] | None = None,
) -> tuple[dict[str, set[str]], dict[str, set[str]]]:
    direct: dict[str, set[str]] = {flag: set() for flag in flag_order}
    reachable: dict[str, set[str]] = {flag: set() for flag in flag_order}
    infra_set = (
        infra_fn_ids
        if infra_fn_ids is not None
        else _index_infrastructure_functions(graph)
    )

    for source, target, attrs in graph.edges(data=True):
        if attrs.get("relation") != "checks":
            continue
        flag_label = graph.nodes[source].get("label")
        if flag_label in direct:
            direct[flag_label].add(target)

    if function_facts:
        for fn_id, facts in function_facts.items():
            for flag_label in facts.wrapper_checked_flags:
                if flag_label in direct:
                    direct[flag_label].add(fn_id)

    all_direct_fns = {fn_id for fns in direct.values() for fn_id in fns}

    for flag in flag_order:
        visited = set(direct[flag])
        queue = deque(direct[flag])
        while queue:
            current = queue.popleft()
            if current in infra_set:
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
                if nxt not in visited and nxt not in infra_set:
                    visited.add(nxt)
                    queue.append(nxt)
    return direct, reachable


def _is_infrastructure_function(graph: nx.DiGraph, fn_id: str) -> bool:
    attrs = graph.nodes.get(fn_id, {})
    if attrs.get("label") in _INFRASTRUCTURE_FUNCTIONS:
        return True
    file_path = attrs.get("file", "")
    if not file_path:
        return False
    trimmed = file_path.rstrip("/\\")
    idx = max(trimmed.rfind("/"), trimmed.rfind("\\"))
    basename = trimmed[idx + 1 :] if idx >= 0 else trimmed
    return basename in _INFRASTRUCTURE_FILES


def _index_infrastructure_functions(graph: nx.DiGraph) -> frozenset[str]:
    """Precompute infrastructure function node IDs once per analysis graph."""
    return frozenset(
        fn_id
        for fn_id, _attrs in graph.nodes(data=True)
        if _is_infrastructure_function(graph, fn_id)
    )


def _allowed_async_targets_for_flag(
    facts: _FunctionFacts | None,
    flag: str,
    is_direct_multi: bool,
) -> set[str] | None:
    if not facts or not facts.async_call_events:
        return None
    allowed: set[str] = set()
    for ce in facts.async_call_events:
        ctx = dict(ce.branch_context)
        if ctx.get(flag) is False:
            continue
        if not is_direct_multi or not ce.branch_context or ctx.get(flag) is True:
            allowed.add(ce.callee_id)
    return allowed


def _compute_async_dispatch_map(
    graph: nx.DiGraph,
    flag_order: list[str],
    direct: dict[str, set[str]],
    reachable: dict[str, set[str]],
    function_facts: dict[str, _FunctionFacts],
    pure_helper_fns: frozenset[str] = frozenset(),
    *,
    infra_fn_ids: frozenset[str] | None = None,
) -> dict[tuple[str, str], _AsyncDispatchInfo]:
    """Identify pairs genuinely linked across Celery `.delay()` / `.apply_async()` edges.

    An async link between two flags requires statically resolved `.delay()` /
    `.apply_async()` dispatch reachability to the target flag's actual checking
    function(s) (`direct[flag]`), never mere overlap on shared downstream
    utility functions or unrelated Celery tasks in the same caller.
    """
    infra_set = (
        infra_fn_ids
        if infra_fn_ids is not None
        else _index_infrastructure_functions(graph)
    )
    all_direct_fns = {fn_id for fns in direct.values() for fn_id in fns}
    direct_fn_flags: dict[str, set[str]] = {}
    for flag in flag_order:
        for fn_id in direct.get(flag, set()):
            direct_fn_flags.setdefault(fn_id, set()).add(flag)

    def _fn_display(fn_id: str) -> str:
        attrs = graph.nodes.get(fn_id, {})
        file_name = attrs.get("file", "")
        label = attrs.get("label", fn_id)
        return f"{file_name}:{label}" if file_name else label

    def _dispatch_excluded_by_negated_flag(dispatcher_id: str, task_id: str, fl: str) -> bool:
        facts = function_facts.get(dispatcher_id)
        if not facts or not facts.async_call_events:
            return False
        matching = [ce for ce in facts.async_call_events if ce.callee_id == task_id]
        if not matching:
            return False
        return all(dict(ce.branch_context).get(fl) is False for ce in matching)

    def _dispatch_line(dispatcher_id: str, target_id: str) -> int | None:
        facts = function_facts.get(dispatcher_id)
        if not facts:
            return None
        for ce in facts.async_call_events:
            if ce.callee_id == target_id:
                return ce.line_number
        return None

    # Precompute direct[flag] targets reachable from each dispatched Celery task over calls | dispatches_async.
    async_edges: list[tuple[str, str]] = sorted(
        (u, v)
        for u, v, attrs in graph.edges(data=True)
        if attrs.get("relation") == "dispatches_async"
        and u not in infra_set
        and v not in infra_set
    )
    task_flag_targets: dict[str, dict[str, list[str]]] = {}
    for _disp, task_fn in async_edges:
        if task_fn in task_flag_targets:
            continue
        targets_by_flag: dict[str, list[str]] = {}
        seen_t: set[str] = {task_fn}
        q_t: deque[str] = deque([task_fn])
        while q_t:
            cur = q_t.popleft()
            for fl in direct_fn_flags.get(cur, ()):
                targets_by_flag.setdefault(fl, []).append(cur)
            for _s, nxt, attrs in graph.out_edges(cur, data=True):
                if attrs.get("relation") not in {"calls", "dispatches_async"}:
                    continue
                if nxt not in seen_t and nxt not in infra_set:
                    seen_t.add(nxt)
                    q_t.append(nxt)
        task_flag_targets[task_fn] = {
            fl: sorted(set(fns)) for fl, fns in targets_by_flag.items()
        }

    # Precompute flag-to-flag directed async reachability:
    # reachable[src_flag] -> (dispatches_async) -> task_fn -> (calls|dispatches_async)* -> direct[dst_flag].
    # Records (dispatched_task, check_target, dispatcher_fn) per (src_flag, dst_flag).
    async_flag_links: dict[str, dict[str, tuple[str, str, str]]] = {
        flag: {} for flag in flag_order
    }
    async_matched_tasks: dict[tuple[str, str], list[str]] = {}
    for flag in flag_order:
        candidates_by_dst: dict[str, list[tuple[str, str, str]]] = {}
        for src_fn in sorted(reachable.get(flag, set())):
            facts = function_facts.get(src_fn)
            allowed_async = _allowed_async_targets_for_flag(
                facts, flag, src_fn in all_direct_fns
            )
            for _src, task_fn, attrs in graph.out_edges(src_fn, data=True):
                if attrs.get("relation") != "dispatches_async":
                    continue
                if allowed_async is not None and task_fn not in allowed_async:
                    continue
                if task_fn in infra_set:
                    continue
                for dst_flag, check_fns in task_flag_targets.get(task_fn, {}).items():
                    if dst_flag == flag:
                        continue
                    for check_fn in check_fns:
                        candidates_by_dst.setdefault(dst_flag, []).append(
                            (check_fn, src_fn, task_fn)
                        )
        for dst_flag, items in candidates_by_dst.items():
            # Prefer dispatches where task_fn itself directly checks dst_flag, then deterministic order.
            items.sort(key=lambda item: (0 if item[0] == item[2] else 1, item[1], item[2], item[0]))
            best_check, best_disp, best_task = items[0]
            async_flag_links[flag][dst_flag] = (best_disp, best_task, best_check)
            async_matched_tasks[(flag, dst_flag)] = sorted(
                {item[0] for item in items} | {item[2] for item in items}
            )

    # Precompute common upstream dispatchers only from ancestors of dispatches_async edges that reach direct[flag].
    useful_async_edges = [
        (disp_fn, task_fn)
        for disp_fn, task_fn in async_edges
        if task_flag_targets.get(task_fn)
    ]
    cand_async_edges_by_flag: dict[str, dict[str, set[tuple[str, str]]]] = {}
    if useful_async_edges:
        # Reverse-BFS from each useful dispatcher over calls | dispatches_async to collect candidate orchestrators.
        for disp_fn, task_fn in useful_async_edges:
            flags_from_task = set(task_flag_targets[task_fn].keys())
            anc_seen: set[str] = {disp_fn}
            anc_q: deque[str] = deque([disp_fn])
            while anc_q:
                cur = anc_q.popleft()
                flag_map = cand_async_edges_by_flag.setdefault(cur, {})
                for fl in flags_from_task:
                    flag_map.setdefault(fl, set()).add((disp_fn, task_fn))
                for prev, _cur, attrs in graph.in_edges(cur, data=True):
                    if attrs.get("relation") not in {"calls", "dispatches_async"}:
                        continue
                    if prev not in anc_seen and not _is_infrastructure_function(graph, prev):
                        anc_seen.add(prev)
                        anc_q.append(prev)

    # For each candidate dispatcher, record which direct[flag] functions it reaches over any calls | dispatches_async path.
    cand_direct_flags: dict[str, dict[str, list[str]]] = {}
    cand_descendants: dict[str, set[str]] = {}
    for cand_id in cand_async_edges_by_flag:
        seen_c: set[str] = {cand_id}
        q_c: deque[str] = deque([cand_id])
        dflags: dict[str, list[str]] = {}
        while q_c:
            cur = q_c.popleft()
            for fl in direct_fn_flags.get(cur, ()):
                dflags.setdefault(fl, []).append(cur)
            for _s, nxt, attrs in graph.out_edges(cur, data=True):
                if attrs.get("relation") not in {"calls", "dispatches_async"}:
                    continue
                if nxt not in seen_c and not _is_infrastructure_function(graph, nxt):
                    seen_c.add(nxt)
                    q_c.append(nxt)
        seen_c.discard(cand_id)
        cand_direct_flags[cand_id] = dflags
        cand_descendants[cand_id] = seen_c

    pair_links: dict[tuple[str, str], _AsyncDispatchInfo] = {}
    for flag_a, flag_b in combinations(flag_order, 2):
        reach_a = reachable.get(flag_a, set())
        reach_b = reachable.get(flag_b, set())
        if (reach_a & reach_b) - pure_helper_fns:
            continue

        link_ab = async_flag_links[flag_a].get(flag_b)
        link_ba = async_flag_links[flag_b].get(flag_a)

        if link_ab or link_ba:
            if link_ab:
                src_flag, dst_flag = flag_a, flag_b
                dispatcher_fn, task_fn, target_fn = link_ab
                matched = async_matched_tasks[(flag_a, flag_b)]
            else:
                src_flag, dst_flag = flag_b, flag_a
                dispatcher_fn, task_fn, target_fn = link_ba
                matched = async_matched_tasks[(flag_b, flag_a)]

            disp_attrs = graph.nodes.get(dispatcher_fn, {})
            path = [f"flag:{src_flag}", dispatcher_fn]
            if task_fn != dispatcher_fn:
                path.append(task_fn)
            if target_fn not in {dispatcher_fn, task_fn}:
                path.append(target_fn)
            path.append(f"flag:{dst_flag}")

            if target_fn == task_fn:
                summary = (
                    f"Asynchronous Celery task dispatch connects {src_flag} to {dst_flag} via "
                    f"'{_fn_display(dispatcher_fn)}' -> '{_fn_display(task_fn)}' "
                    f"(execution order and cross-process shared state are not guaranteed)."
                )
            else:
                summary = (
                    f"Asynchronous Celery task dispatch connects {src_flag} to {dst_flag} via "
                    f"'{_fn_display(dispatcher_fn)}' -> '{_fn_display(task_fn)}' reaching "
                    f"'{_fn_display(target_fn)}' (execution order and cross-process shared state are not guaranteed)."
                )

            pair_links[(flag_a, flag_b)] = _AsyncDispatchInfo(
                file_path=disp_attrs.get("file", ""),
                function_name=disp_attrs.get("label", dispatcher_fn),
                line_number=_dispatch_line(dispatcher_fn, task_fn),
                symbol=disp_attrs.get("label", dispatcher_fn),
                graph_path=path,
                summary=summary,
                details={
                    "relationship": "async_task_dispatch",
                    "async_dispatch": True,
                    "ordered_flags": None,
                    "execution_order_guaranteed": False,
                    "dispatchers": [dispatcher_fn],
                    "targets": matched,
                },
                affected_fn_ids=frozenset({dispatcher_fn, task_fn, *matched}),
            )
            continue

        # Check unflagged/upstream shared dispatchers: must reach direct[flag_a] AND direct[flag_b],
        # with at least one flag reached across a dispatches_async edge.
        shared_dispatchers = [
            cand_id
            for cand_id, dflags in cand_direct_flags.items()
            if flag_a in dflags
            and flag_b in dflags
            and (
                any(
                    not (
                        _dispatch_excluded_by_negated_flag(ed, et, flag_a)
                        or _dispatch_excluded_by_negated_flag(ed, et, flag_b)
                    )
                    for ed, et in cand_async_edges_by_flag[cand_id].get(flag_a, set())
                )
                or any(
                    not (
                        _dispatch_excluded_by_negated_flag(ed, et, flag_a)
                        or _dispatch_excluded_by_negated_flag(ed, et, flag_b)
                    )
                    for ed, et in cand_async_edges_by_flag[cand_id].get(flag_b, set())
                )
            )
        ]
        if shared_dispatchers:
            shared_set = set(shared_dispatchers)
            # Prefer innermost dispatcher (no descendant candidate also satisfies both flags)
            minimal_dispatchers = [
                c
                for c in shared_dispatchers
                if not (cand_descendants.get(c, set()) & shared_set)
            ] or shared_dispatchers
            minimal_dispatchers.sort(
                key=lambda c: (
                    0
                    if any(
                        e[0] == c
                        for fl in (flag_a, flag_b)
                        for e in cand_async_edges_by_flag[c].get(fl, set())
                    )
                    else 1,
                    c,
                )
            )
            disp_id = minimal_dispatchers[0]
            disp_attrs = graph.nodes.get(disp_id, {})
            matching_edges = sorted(
                (ed, et)
                for ed, et in (
                    cand_async_edges_by_flag[disp_id].get(flag_a, set())
                    | cand_async_edges_by_flag[disp_id].get(flag_b, set())
                )
                if not (
                    _dispatch_excluded_by_negated_flag(ed, et, flag_a)
                    or _dispatch_excluded_by_negated_flag(ed, et, flag_b)
                )
            )
            matching_targets = sorted({edge_t for _edge_d, edge_t in matching_edges})
            matching_dispatch_fns = sorted({edge_d for edge_d, _edge_t in matching_edges})
            direct_edge_lines = [
                ln
                for edge_d, edge_t in matching_edges
                if edge_d == disp_id
                for ln in (_dispatch_line(edge_d, edge_t),)
                if ln is not None
            ]
            fallback_lines = [
                ln
                for edge_d, edge_t in matching_edges
                for ln in (_dispatch_line(edge_d, edge_t),)
                if ln is not None
            ]
            dispatch_line = (
                min(direct_edge_lines)
                if direct_edge_lines
                else (min(fallback_lines) if fallback_lines else None)
            )
            pair_links[(flag_a, flag_b)] = _AsyncDispatchInfo(
                file_path=disp_attrs.get("file", ""),
                function_name=disp_attrs.get("label", disp_id),
                line_number=dispatch_line,
                symbol=disp_attrs.get("label", disp_id),
                graph_path=[f"flag:{flag_a}", disp_id, f"flag:{flag_b}"],
                summary=(
                    f"Both {flag_a} and {flag_b} are dispatched asynchronously via Celery from "
                    f"'{_fn_display(disp_id)}' (execution order and cross-process shared state are not guaranteed)."
                ),
                details={
                    "relationship": "async_task_dispatch",
                    "async_dispatch": True,
                    "ordered_flags": None,
                    "execution_order_guaranteed": False,
                    "dispatchers": matching_dispatch_fns or minimal_dispatchers,
                    "targets": matching_targets,
                },
                affected_fn_ids=frozenset({disp_id, *matching_targets}),
            )
    return pair_links


def _index_graph_shared_variables(graph: nx.DiGraph) -> dict[str, set[str]]:
    index: dict[str, set[str]] = {}
    for entry in graph.graph.get("shared_variables", []):
        name = entry["name"]
        fn_ids = {
            f"function:{fn['file']}:{fn['name']}" for fn in entry.get("functions", [])
        }
        index[name] = fn_ids
    return index


MAX_PREDICATE_WRAPPER_HOPS = 3


def _extract_direct_flag_condition(
    test: ast.expr,
    *,
    known_flags: set[str],
    flag_aliases: dict[str, str],
    param_shadow: set[str] | frozenset[str],
    all_shadowed: set[str] | frozenset[str],
    waffle_bindings: WaffleBindings | None,
    feature_bindings: FileFeatureBindings | None,
    feature_registry: FeatureRegistry | None,
    current_file: str,
    current_class: str | None,
) -> tuple[str, bool] | None:
    if not isinstance(test, ast.Call):
        return None
    req_flag = extract_request_feature_flag(test)
    if req_flag is not None:
        return (req_flag, True) if req_flag in known_flags else None
    waffle_flag = extract_waffle_flag(test, waffle_bindings, shadowed=all_shadowed)
    if waffle_flag is not None:
        return (waffle_flag, True) if waffle_flag in known_flags else None
    has_feat_flag = extract_project_has_feature_flag(
        test,
        feature_bindings,
        current_file=current_file,
        current_class=current_class,
        registry=feature_registry,
        shadowed=all_shadowed,
    )
    if has_feat_flag is not None:
        return (has_feat_flag, True) if has_feat_flag in known_flags else None
    if _call_name(test.func) != "is_enabled":
        return None
    arg = test.args[0] if test.args else None
    if arg is None:
        for kw in test.keywords:
            if kw.arg == "flag":
                arg = kw.value
                break
    if isinstance(arg, ast.Constant) and isinstance(arg.value, str):
        if arg.value in known_flags:
            return arg.value, True
    if isinstance(arg, ast.Attribute) and arg.attr in known_flags:
        return arg.attr, True
    if isinstance(arg, ast.Name):
        if arg.id in param_shadow:
            return None
        resolved = flag_aliases.get(arg.id) or (
            arg.id if arg.id in known_flags else None
        )
        if resolved:
            return resolved, True
    return None


def _build_predicate_wrapper_summaries(
    parsed_files: list[tuple[str, ast.Module]] | tuple[tuple[str, ast.Module], ...],
    *,
    known_flags: set[str],
    flag_aliases_by_file: dict[str, dict[str, str]],
    functions_by_file: dict[str, set[str]],
    classes_by_file: dict[str, set[str]],
    module_bindings_by_file: dict[str, ScopeBindings],
    class_mro_index: ClassMroIndex | None,
    orm_index: DjangoModelIndex,
    waffle_bindings_by_file: dict[str, WaffleBindings],
    feature_bindings_by_file: dict[str, FileFeatureBindings],
    feature_registry: FeatureRegistry,
) -> dict[str, tuple[BranchContext, ...]]:
    """Build cycle-safe static summaries for pure boolean flag predicate wrappers."""
    known_files = {file_name for file_name, _ in parsed_files}
    fn_specs: dict[str, tuple[str, str, ast.FunctionDef | ast.AsyncFunctionDef, str | None, str | None]] = {}
    for file_name, tree in parsed_files:
        for node in tree.body:
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                fn_id = f"function:{file_name}:{node.name}"
                fn_specs[fn_id] = (file_name, node.name, node, None, None)
            elif isinstance(node, ast.ClassDef):
                for item in node.body:
                    if isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef)):
                        qual_name = f"{node.name}.{item.name}"
                        mkind = _classify_method_kind(item)
                        recv_info = _method_receiver(item, mkind)
                        recv = recv_info[0] if isinstance(recv_info, tuple) else recv_info
                        fn_id = f"function:{file_name}:{qual_name}"
                        fn_specs[fn_id] = (file_name, qual_name, item, node.name, recv)

    memo: dict[str, tuple[BranchContext, ...] | None] = {}

    def _resolve_wrapper_callee(
        func: ast.expr,
        *,
        file_name: str,
        class_name: str | None,
        receiver_name: str | None,
        scoped: ScopeBindings,
        shadowed: set[str],
        local_cls_types: dict[str, tuple[str, str]],
    ) -> str | None:
        if isinstance(func, ast.Name):
            if func.id in shadowed or func.id in scoped.ambiguous_names:
                return None
            target = scoped.function_aliases.get(func.id)
            if target is not None:
                cand = f"function:{target[0]}:{target[1]}"
                return cand if cand in fn_specs else None
            return None
        if not isinstance(func, ast.Attribute):
            return None
        obj = func.value
        if isinstance(obj, ast.Name):
            if class_name and receiver_name and obj.id == receiver_name:
                res = _resolve_class_method(
                    (file_name, class_name),
                    func.attr,
                    classes_by_file,
                    class_mro_index=class_mro_index,
                )
                if res is not None:
                    cand = f"function:{res[0]}:{res[1]}.{res[2]}"
                    return cand if cand in fn_specs else None
                cand = f"function:{file_name}:{class_name}.{func.attr}"
                return cand if cand in fn_specs else None
            if obj.id in local_cls_types:
                res = _resolve_class_method(
                    local_cls_types[obj.id],
                    func.attr,
                    classes_by_file,
                    class_mro_index=class_mro_index,
                )
                if res is not None:
                    cand = f"function:{res[0]}:{res[1]}.{res[2]}"
                    return cand if cand in fn_specs else None
        mod_file = _resolve_module_expr(obj, scoped.module_aliases, shadowed=shadowed)
        if mod_file is not None:
            cand = f"function:{mod_file}:{func.attr}"
            return cand if cand in fn_specs else None
        return None

    def _solve(
        fn_id: str,
        visiting: frozenset[str],
        depth: int,
    ) -> tuple[tuple[BranchContext, ...] | None, bool]:
        if fn_id in memo:
            return memo[fn_id], False
        if fn_id in visiting or depth > MAX_PREDICATE_WRAPPER_HOPS:
            return None, True
        spec = fn_specs.get(fn_id)
        if spec is None:
            return None, False
        file_name, _label, fn_node, class_name, receiver_name = spec
        stmts = list(fn_node.body)
        if (
            stmts
            and isinstance(stmts[0], ast.Expr)
            and isinstance(stmts[0].value, ast.Constant)
            and isinstance(stmts[0].value.value, str)
        ):
            stmts = stmts[1:]
        if not stmts or not isinstance(stmts[-1], ast.Return) or stmts[-1].value is None:
            memo[fn_id] = None
            return None, False
        for prior in stmts[:-1]:
            if not (
                isinstance(prior, ast.Assign)
                and len(prior.targets) == 1
                and isinstance(prior.targets[0], ast.Name)
            ):
                memo[fn_id] = None
                return None, False

        pos_args = list(fn_node.args.posonlyargs) + list(fn_node.args.args)
        all_args = pos_args + list(fn_node.args.kwonlyargs)
        if fn_node.args.vararg is not None:
            all_args.append(fn_node.args.vararg)
        if fn_node.args.kwarg is not None:
            all_args.append(fn_node.args.kwarg)
        param_shadow = {arg.arg for arg in all_args}
        base_bindings = module_bindings_by_file[file_name]
        scoped = merge_function_scope_bindings(
            base_bindings,
            fn_node.body,
            file_name,
            known_files,
            functions_by_file,
            classes_by_file,
            shadowed_params=param_shadow,
        )
        all_shadowed = param_shadow | set(scoped.assigned_non_imports)
        local_cls_types: dict[str, tuple[str, str]] = {}
        for arg in all_args:
            if arg.annotation is not None:
                _osm, cls_ref = _resolve_orm_model_expr(
                    arg.annotation, scoped, classes_by_file, orm_index
                )
                if cls_ref is not None:
                    local_cls_types[arg.arg] = cls_ref
        flag_aliases = flag_aliases_by_file.get(file_name, {})
        waffle_bindings = waffle_bindings_by_file.get(file_name)
        feature_bindings = feature_bindings_by_file.get(file_name)

        next_visiting = visiting | {fn_id}
        saw_cycle = False

        def _eval_pure_flag_expr(
            expr: ast.expr, local_env: dict[str, tuple[BranchContext, ...]]
        ) -> tuple[BranchContext, ...] | None:
            nonlocal saw_cycle
            if isinstance(expr, ast.Name):
                return local_env.get(expr.id)
            if isinstance(expr, ast.UnaryOp) and isinstance(expr.op, ast.Not):
                sub = _eval_pure_flag_expr(expr.operand, local_env)
                if not sub:
                    return None
                neg = _negate_dnf(sub)
                return neg if neg else None
            if isinstance(expr, ast.BoolOp) and isinstance(expr.op, ast.And):
                acc: tuple[BranchContext, ...] = ((),)
                for v in expr.values:
                    sub = _eval_pure_flag_expr(v, local_env)
                    if not sub:
                        return None
                    acc = _and_dnf(acc, sub)
                return acc if acc else None
            if isinstance(expr, ast.BoolOp) and isinstance(expr.op, ast.Or):
                merged: list[BranchContext] = []
                for v in expr.values:
                    sub = _eval_pure_flag_expr(v, local_env)
                    if not sub:
                        return None
                    for cl in sub:
                        if cl not in merged:
                            merged.append(cl)
                return tuple(merged) if merged else None
            if isinstance(expr, ast.Call):
                direct_cond = _extract_direct_flag_condition(
                    expr,
                    known_flags=known_flags,
                    flag_aliases=flag_aliases,
                    param_shadow=param_shadow,
                    all_shadowed=all_shadowed,
                    waffle_bindings=waffle_bindings,
                    feature_bindings=feature_bindings,
                    feature_registry=feature_registry,
                    current_file=file_name,
                    current_class=class_name,
                )
                if direct_cond is not None:
                    return ((direct_cond,),)
                callee_id = _resolve_wrapper_callee(
                    expr.func,
                    file_name=file_name,
                    class_name=class_name,
                    receiver_name=receiver_name,
                    scoped=scoped,
                    shadowed=all_shadowed,
                    local_cls_types=local_cls_types,
                )
                if callee_id is None:
                    return None
                sub_clauses, sub_cyc = _solve(callee_id, next_visiting, depth + 1)
                if sub_cyc:
                    saw_cycle = True
                return sub_clauses
            return None

        local_env: dict[str, tuple[BranchContext, ...]] = {}
        for prior in stmts[:-1]:
            assert isinstance(prior, ast.Assign)
            val_clauses = _eval_pure_flag_expr(prior.value, local_env)
            if not val_clauses:
                if not saw_cycle:
                    memo[fn_id] = None
                return None, saw_cycle
            target = prior.targets[0]
            assert isinstance(target, ast.Name)
            local_env[target.id] = val_clauses

        ret_clauses = _eval_pure_flag_expr(stmts[-1].value, local_env)
        if not ret_clauses:
            if not saw_cycle:
                memo[fn_id] = None
            return None, saw_cycle
        if not saw_cycle:
            memo[fn_id] = ret_clauses
        return ret_clauses, saw_cycle

    summaries: dict[str, tuple[BranchContext, ...]] = {}
    for fn_id in fn_specs:
        clauses, _cyc = _solve(fn_id, frozenset(), 0)
        if clauses:
            summaries[fn_id] = clauses
    return summaries


def _prune_unverified_dict_update_events(
    function_facts: dict[str, _FunctionFacts],
    resolver: "_DictContainerResolver",
    module_dicts_by_file: dict[str, set[str]],
    self_dict_attrs: set[tuple[str, str, str]],
) -> None:
    """Drop deferred `.update()` candidate writes whose container does not resolve to a confirmed dictionary."""
    def _is_confirmed_origin(kind: str, cid: str) -> bool:
        base_cid, _suf = _split_container_suffix(cid)
        if kind in {"local_dict", "return_val"}:
            return True
        if kind == "mod_var":
            parts = base_cid.split("|", 2)
            return len(parts) == 3 and parts[2] in module_dicts_by_file.get(parts[1], set())
        if kind == "self_attr":
            parts = base_cid.split("|", 3)
            return len(parts) == 4 and (parts[1], parts[2], parts[3]) in self_dict_attrs
        return False

    for facts in function_facts.values():
        kept: list[_SymbolEvent] = []
        for ev in facts.symbol_events:
            if not ev.requires_dict_provenance:
                kept.append(ev)
                continue
            origins = resolver.resolve_origins(ev.container_kind, ev.container_id)
            if any(_is_confirmed_origin(ok, ocid) for ok, ocid in origins):
                kept.append(ev)
        facts.symbol_events = kept


def _analyze_functions(
    parsed_files: list[tuple[str, ast.Module]] | tuple[tuple[str, ast.Module], ...],
    graph: nx.DiGraph,
    known_flags: set[str],
    flag_aliases_by_file: dict[str, dict[str, str]],
    *,
    discovery_bundle: DiscoveryBundle | None = None,
    dependency_context: dict[str, Any] | None = None,
    module_dicts_by_file: dict[str, set[str]] | None = None,
    self_dict_attrs: set[tuple[str, str, str]] | None = None,
) -> dict[str, _FunctionFacts]:
    module_names_by_file = {
        file_name: _module_level_names(tree) for file_name, tree in parsed_files
    }
    known_files = {file_name for file_name, _ in parsed_files}
    dep_ctx = (
        dependency_context
        if dependency_context is not None
        else _build_dependency_context(parsed_files, sorted(known_files))
    )
    functions_by_file = dep_ctx["functions_by_file"]
    classes_by_file = dep_ctx["classes_by_file"]
    module_bindings_by_file = dep_ctx["module_bindings_by_file"]
    class_mro_index = dep_ctx.get("class_mro_index")
    orm_index = dep_ctx["orm_index"]
    orm_return_summaries = dep_ctx.get("orm_return_summaries", {})
    call_targets_by_fn: dict[str, dict[str, str]] = {}
    call_target_ids_by_fn: dict[str, set[str]] = {}
    async_target_ids_by_fn: dict[str, set[str]] = {}
    for source, target, attrs in graph.edges(data=True):
        relation = attrs.get("relation")
        if relation == "calls":
            callee_label = graph.nodes[target].get("label", "")
            call_targets_by_fn.setdefault(source, {})[callee_label] = target
            call_target_ids_by_fn.setdefault(source, set()).add(target)
        elif relation == "dispatches_async":
            async_target_ids_by_fn.setdefault(source, set()).add(target)

    feature_registry = (
        discovery_bundle.feature_registry
        if discovery_bundle is not None
        else build_feature_registry(parsed_files)
    )
    mod_var_aliases_by_file = {
        file_name: _collect_mod_var_aliases(
            tree, file_name, known_files, module_names_by_file
        )
        for file_name, tree in parsed_files
    }
    resolved_module_dicts = (
        module_dicts_by_file
        if module_dicts_by_file is not None
        else {file_name: collect_module_dict_names(tree) for file_name, tree in parsed_files}
    )
    resolved_self_dict_attrs = (
        self_dict_attrs
        if self_dict_attrs is not None
        else collect_class_self_dict_attrs(parsed_files, resolved_module_dicts)
    )
    waffle_bindings_by_file = {
        file_name: (
            discovery_bundle.waffle_bindings_by_file[file_name]
            if discovery_bundle is not None
            and file_name in discovery_bundle.waffle_bindings_by_file
            else collect_waffle_bindings(tree)
        )
        for file_name, tree in parsed_files
    }
    feature_bindings_by_file = {
        file_name: (
            discovery_bundle.feature_bindings_by_file[file_name]
            if discovery_bundle is not None
            and file_name in discovery_bundle.feature_bindings_by_file
            else collect_file_feature_bindings(file_name, tree, feature_registry)
        )
        for file_name, tree in parsed_files
    }
    predicate_wrapper_summaries = _build_predicate_wrapper_summaries(
        parsed_files,
        known_flags=known_flags,
        flag_aliases_by_file=flag_aliases_by_file,
        functions_by_file=functions_by_file,
        classes_by_file=classes_by_file,
        module_bindings_by_file=module_bindings_by_file,
        class_mro_index=class_mro_index,
        orm_index=orm_index,
        waffle_bindings_by_file=waffle_bindings_by_file,
        feature_bindings_by_file=feature_bindings_by_file,
        feature_registry=feature_registry,
    )
    facts: dict[str, _FunctionFacts] = {}
    for file_name, tree in parsed_files:
        aliases = flag_aliases_by_file.get(file_name, {})
        waffle_bindings = waffle_bindings_by_file[file_name]
        feature_bindings = feature_bindings_by_file[file_name]
        module_names = module_names_by_file.get(file_name, set())
        mod_var_aliases = mod_var_aliases_by_file.get(file_name, {})
        base_bindings = module_bindings_by_file[file_name]
        fn_aliases = base_bindings.function_aliases
        class_aliases = base_bindings.class_aliases
        module_aliases = base_bindings.module_aliases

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
                waffle_bindings=waffle_bindings,
                feature_bindings=feature_bindings,
                feature_registry=feature_registry,
                async_target_ids=async_target_ids_by_fn.get(fn_id, set()),
                function_aliases=fn_aliases,
                known_files=known_files,
                functions_by_file=functions_by_file,
                base_bindings=base_bindings,
                orm_index=orm_index,
                orm_return_summaries=orm_return_summaries,
                class_mro_index=class_mro_index,
                module_names_by_file=module_names_by_file,
                mod_var_aliases=mod_var_aliases,
                module_dicts_by_file=resolved_module_dicts,
                self_dict_attrs=resolved_self_dict_attrs,
                predicate_wrapper_summaries=predicate_wrapper_summaries,
            )
            analyzer.analyze(fn_node)
            facts[fn_id] = analyzer.result()

        module_fn_id = f"function:{file_name}:<module>"
        if module_fn_id in graph:
            mod_analyzer = _FunctionBodyAnalyzer(
                function_id=module_fn_id,
                file_name=file_name,
                function_name="<module>",
                known_flags=known_flags,
                flag_aliases=aliases,
                module_names=module_names,
                call_targets=call_targets_by_fn.get(module_fn_id, {}),
                class_name=None,
                receiver_name=None,
                classes_by_file=classes_by_file,
                class_aliases=class_aliases,
                module_aliases=module_aliases,
                call_target_ids=call_target_ids_by_fn.get(module_fn_id, set()),
                waffle_bindings=waffle_bindings,
                feature_bindings=feature_bindings,
                feature_registry=feature_registry,
                async_target_ids=async_target_ids_by_fn.get(module_fn_id, set()),
                function_aliases=fn_aliases,
                known_files=known_files,
                functions_by_file=functions_by_file,
                base_bindings=base_bindings,
                orm_index=orm_index,
                orm_return_summaries=orm_return_summaries,
                class_mro_index=class_mro_index,
                module_names_by_file=module_names_by_file,
                mod_var_aliases=mod_var_aliases,
                module_dicts_by_file=resolved_module_dicts,
                self_dict_attrs=resolved_self_dict_attrs,
                predicate_wrapper_summaries=predicate_wrapper_summaries,
            )
            mod_analyzer.analyze_statements(tree.body)
            facts[module_fn_id] = mod_analyzer.result()
    return facts


def _resolve_import_from_file(
    current_file: str,
    module_name: str | None,
    level: int,
    known_files: set[str],
) -> str | None:
    if level > 0:
        parts = current_file.split("/")[:-1]
        if level - 1 > len(parts):
            return None
        base_parts = parts[: len(parts) - (level - 1)]
        if module_name:
            base_parts = base_parts + module_name.split(".")
        if not base_parts:
            return None
        prefix = "/".join(base_parts)
    else:
        if not module_name:
            return None
        prefix = module_name.replace(".", "/")
    for cand in (f"{prefix}.py", f"{prefix}/__init__.py"):
        if cand in known_files:
            return cand
    return None


def _collect_mod_var_aliases(
    tree: ast.Module,
    file_name: str,
    known_files: set[str],
    module_names_by_file: dict[str, set[str]],
) -> dict[str, tuple[str, str]]:
    aliases: dict[str, tuple[str, str]] = {}
    for node in tree.body:
        if not isinstance(node, ast.ImportFrom):
            continue
        owner_file = _resolve_import_from_file(file_name, node.module, node.level, known_files)
        if owner_file is None:
            continue
        owner_names = module_names_by_file.get(owner_file, set())
        for alias in node.names:
            if alias.name in owner_names:
                local_name = alias.asname or alias.name
                aliases[local_name] = (owner_file, alias.name)
    return aliases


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
        waffle_bindings: WaffleBindings | None = None,
        feature_bindings: FileFeatureBindings | None = None,
        feature_registry: FeatureRegistry | None = None,
        async_target_ids: set[str] | None = None,
        function_aliases: dict[str, tuple[str, str]] | None = None,
        known_files: set[str] | None = None,
        functions_by_file: dict[str, set[str]] | None = None,
        base_bindings: ScopeBindings | None = None,
        orm_index: DjangoModelIndex | None = None,
        orm_return_summaries: dict[str, FunctionOrmReturnSummary] | None = None,
        class_mro_index: ClassMroIndex | None = None,
        module_names_by_file: dict[str, set[str]] | None = None,
        mod_var_aliases: dict[str, tuple[str, str]] | None = None,
        module_dicts_by_file: dict[str, set[str]] | None = None,
        self_dict_attrs: set[tuple[str, str, str]] | None = None,
        predicate_wrapper_summaries: dict[str, tuple[BranchContext, ...]] | None = None,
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
        self.class_aliases = dict(class_aliases or {})
        self.module_aliases = dict(module_aliases or {})
        self.waffle_bindings = waffle_bindings
        self.feature_bindings = feature_bindings
        self.feature_registry = feature_registry
        self.async_target_ids = async_target_ids or set()
        self.function_aliases = dict(function_aliases or {})
        self.known_files = set(known_files or ())
        self.functions_by_file = functions_by_file or {}
        self.base_bindings = base_bindings or ScopeBindings(
            function_aliases=self.function_aliases,
            class_aliases=self.class_aliases,
            module_aliases=self.module_aliases,
        )
        self.bindings = self.base_bindings
        self.orm_index = orm_index or DjangoModelIndex({}, {}, {}, False)
        self.orm_return_summaries = orm_return_summaries or {}
        self.class_mro_index = class_mro_index
        self.module_names_by_file = module_names_by_file or {}
        self.mod_var_aliases: dict[str, tuple[str, str]] = dict(mod_var_aliases or {})
        self.module_dicts_by_file = module_dicts_by_file or {}
        self.self_dict_attrs = set(self_dict_attrs or ())
        self.predicate_wrapper_summaries = predicate_wrapper_summaries or {}
        self._shadowed_names: set[str] = set()
        self._param_shadow_names: set[str] = set()
        self._wrapper_checked_flags: set[str] = set()
        self.local_confirmed_dicts: set[str] = set()

        self.local_symbol_aliases: dict[str, str] = {}
        self.local_instance_types: dict[str, tuple[str, str]] = {}
        self.local_orm_instances: dict[str, str] = {}
        self.local_querysets: dict[str, str] = {}
        self.local_active_user_models: set[str] = set()
        self.local_drf_serializers: set[str] = set()
        self.local_dict_containers: dict[str, tuple[str, str]] = {}
        self.returned_dict_containers: list[tuple[str, str]] = []
        self._dict_literal_overrides: dict[int, tuple[str, str]] = {}
        self._param_names: tuple[str, ...] = ()
        self._kwonly_names: tuple[str, ...] = ()
        self._param_indices: dict[str, tuple[int, str]] = {}
        self._reassigned_locals: set[str] = set()
        self._processed_orm_calls: set[int] = set()
        self._consumed_orm_attrs: set[int] = set()
        self.uncertain_orm_events: list[str] = []
        self._pending_local_reads: dict[
            str, tuple[str, int, BranchContext, BranchContext, bool, str, str]
        ] = {}
        self._local_read_uses: dict[str, list[tuple[int, BranchContext, BranchContext, bool]]] = {}
        self._processed_elif_ids: set[int] = set()
        self.flag_branch_clauses: list[BranchContext] = []
        self._is_pure_candidate: bool = False
        self._pure_callee_deps: tuple[str, ...] = ()
        self._event_seq: int = 0
        self._active_clauses: tuple[BranchContext, ...] = ((),)
        self._active_logic: str = ""
        self._active_pos_path: tuple[str, ...] = ()
        self._active_neg_path: tuple[str, ...] = ()
        self._active_uncertain: tuple[str, ...] = ()
        self.call_order: list[tuple[int, str]] = []
        self.call_events: list[_CallEvent] = []
        self.async_call_events: list[_CallEvent] = []
        self.symbol_events: list[_SymbolEvent] = []
        self.exception_events: list[_ExceptionEvent] = []
        self.precedence_events: list[_PrecedenceEvent] = []
        self._seen_precedence_keys: set[tuple[str, str, int, int]] = set()

    def analyze(self, fn_node: ast.FunctionDef | ast.AsyncFunctionDef) -> None:
        pos_args = list(fn_node.args.posonlyargs) + list(fn_node.args.args)
        visible_pos = [
            arg.arg
            for idx, arg in enumerate(pos_args)
            if not (idx == 0 and self.receiver_name and arg.arg == self.receiver_name)
        ]
        kwonly_names = [arg.arg for arg in fn_node.args.kwonlyargs]
        self._param_names = tuple(visible_pos)
        self._kwonly_names = tuple(kwonly_names)
        self._param_indices = {name: (idx, name) for idx, name in enumerate(visible_pos)}
        for name in kwonly_names:
            self._param_indices.setdefault(name, (-1, name))

        all_args = pos_args + list(fn_node.args.kwonlyargs)
        if fn_node.args.vararg is not None:
            all_args.append(fn_node.args.vararg)
        if fn_node.args.kwarg is not None:
            all_args.append(fn_node.args.kwarg)
        param_shadow = {arg.arg for arg in all_args}
        scoped = merge_function_scope_bindings(
            self.base_bindings,
            fn_node.body,
            self.file_name,
            self.known_files,
            self.functions_by_file,
            self.classes_by_file,
            shadowed_params=param_shadow,
        )
        self.bindings = scoped
        self.function_aliases = dict(scoped.function_aliases)
        self.class_aliases = dict(scoped.class_aliases)
        self.module_aliases = dict(scoped.module_aliases)
        self._shadowed_names = param_shadow | set(scoped.assigned_non_imports)
        self._param_shadow_names = set(param_shadow)
        self.local_confirmed_dicts = {
            arg.arg
            for arg in all_args
            if arg.annotation is not None and is_dict_annotation(arg.annotation)
        }
        for node in fn_node.body:
            if isinstance(node, ast.ImportFrom):
                owner_file = _resolve_import_from_file(
                    self.file_name, node.module, node.level, self.known_files
                )
                if owner_file is not None:
                    owner_names = self.module_names_by_file.get(owner_file, set())
                    for alias in node.names:
                        if alias.name in owner_names:
                            local_name = alias.asname or alias.name
                            if local_name not in param_shadow and local_name not in scoped.assigned_non_imports:
                                self.mod_var_aliases[local_name] = (owner_file, alias.name)
        self.local_active_user_models = set()
        self.local_drf_serializers = _collect_fn_drf_serializer_vars(
            fn_node,
            bindings=scoped,
            orm_index=self.orm_index,
            file_name=self.file_name,
            receiver_name=self.receiver_name,
            shadowed=self._shadowed_names,
        )
        for arg in all_args:
            if arg.annotation is not None:
                orm_sym, cls_ref = _resolve_orm_model_expr(
                    arg.annotation, scoped, self.classes_by_file, self.orm_index
                )
                inferred = cls_ref or self._infer_class_ref(arg.annotation)
                if inferred is not None:
                    self.local_instance_types[arg.arg] = inferred
                if orm_sym is not None and (
                    cls_ref is None or cls_ref in self.orm_index.model_symbols
                ):
                    self.local_orm_instances[arg.arg] = orm_sym
        self.analyze_statements(fn_node.body)
        self._is_pure_candidate, self._pure_callee_deps = self._compute_pure_candidate(
            fn_node
        )

    def analyze_statements(self, statements: list[ast.stmt]) -> None:
        """Walk a top-level or callable statement block and finalize local-read tracking."""
        self._walk_block(
            statements,
            branch_ctx=(),
            branch_path=(),
            guards=[],
            pos_guards=frozenset(),
        )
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
            precedence_events=self.precedence_events,
            async_call_events=self.async_call_events,
            uncertain_orm_events=tuple(dict.fromkeys(self.uncertain_orm_events)),
            param_names=self._param_names,
            kwonly_names=self._kwonly_names,
            returned_dict_containers=tuple(dict.fromkeys(self.returned_dict_containers)),
            flag_branch_clauses=tuple(dict.fromkeys(self.flag_branch_clauses)),
            is_pure_candidate=self._is_pure_candidate,
            pure_callee_deps=self._pure_callee_deps,
            wrapper_checked_flags=tuple(sorted(self._wrapper_checked_flags)),
        )

    def _compute_pure_candidate(
        self, fn_node: ast.FunctionDef | ast.AsyncFunctionDef
    ) -> tuple[bool, tuple[str, ...]]:
        if isinstance(fn_node, ast.AsyncFunctionDef) or fn_node.decorator_list:
            return False, ()
        if (
            self.symbol_events
            or self.exception_events
            or self.precedence_events
            or self.uncertain_orm_events
            or self.async_call_events
            or self.flag_branch_clauses
        ):
            return False, ()
        has_value_return = any(
            isinstance(node, ast.Return) and node.value is not None
            for node in ast.walk(fn_node)
        )
        if not has_value_return:
            return False, ()

        disallowed_nodes: tuple[type[ast.AST], ...] = (
            ast.Global,
            ast.Nonlocal,
            ast.Delete,
            ast.Raise,
            ast.Assert,
            ast.With,
            ast.AsyncWith,
            ast.For,
            ast.AsyncFor,
            ast.While,
            ast.Yield,
            ast.YieldFrom,
            ast.Await,
            ast.Import,
            ast.ImportFrom,
            ast.Try,
            ast.FunctionDef,
            ast.AsyncFunctionDef,
            ast.ClassDef,
            ast.Lambda,
            ast.AugAssign,
            ast.NamedExpr,
            ast.Subscript,
            ast.Dict,
            ast.List,
            ast.Set,
            ast.ListComp,
            ast.SetComp,
            ast.DictComp,
            ast.GeneratorExp,
        )
        try_star = getattr(ast, "TryStar", None)
        if try_star is not None:
            disallowed_nodes = (*disallowed_nodes, try_star)

        allowed_attr_ids: set[int] = set()
        callee_deps: list[str] = []

        for node in ast.walk(fn_node):
            if node is fn_node:
                continue
            if isinstance(node, disallowed_nodes):
                return False, ()
            if isinstance(node, ast.Assign):
                if not all(
                    isinstance(t, ast.Name) and t.id not in self.module_names
                    for t in node.targets
                ):
                    return False, ()
            elif isinstance(node, ast.AnnAssign):
                if (
                    not isinstance(node.target, ast.Name)
                    or node.target.id in self.module_names
                ):
                    return False, ()
            elif isinstance(node, ast.Call):
                if any(isinstance(a, ast.Starred) for a in node.args) or any(
                    kw.arg is None for kw in node.keywords
                ):
                    return False, ()
                callee_id = self._resolve_call_target(node.func)
                if callee_id:
                    if callee_id in self.async_target_ids:
                        return False, ()
                    if isinstance(node.func, ast.Attribute):
                        allowed_attr_ids.add(id(node.func))
                    callee_deps.append(callee_id)
                elif (
                    isinstance(node.func, ast.Name)
                    and node.func.id in _PURE_BUILTIN_CALLS
                    and node.func.id not in self._shadowed_names
                    and node.func.id not in self.module_names
                    and node.func.id not in self.function_aliases
                    and node.func.id not in self.class_aliases
                ):
                    continue
                elif (
                    isinstance(node.func, ast.Attribute)
                    and node.func.attr in _PURE_STR_METHODS
                    and _is_known_str_expr(node.func.value, self._shadowed_names)
                ):
                    allowed_attr_ids.add(id(node.func))
                else:
                    return False, ()

        for node in ast.walk(fn_node):
            if node is not fn_node and isinstance(node, ast.Attribute):
                if id(node) not in allowed_attr_ids:
                    return False, ()

        return True, tuple(dict.fromkeys(callee_deps))

    def _walk_block(
        self,
        statements: list[ast.stmt],
        branch_ctx: BranchContext,
        branch_path: BranchContext,
        guards: list[tuple[str, ...]],
        pos_guards: frozenset[str],
        active_clauses: tuple[BranchContext, ...] | None = None,
        condition_logic: str = "",
        pos_path_guards: tuple[str, ...] = (),
        neg_path_guards: tuple[str, ...] = (),
        uncertain_notes: tuple[str, ...] = (),
        prior_terminators: tuple[tuple[int, str, bool, dict[str, Any], str, tuple[tuple[str, bool], ...]], ...] = (),
        enclosing_else_guards: tuple[tuple[int, str, bool, dict[str, Any], tuple[tuple[str, bool], ...]], ...] = (),
    ) -> None:
        current_ctx = branch_ctx
        current_path = branch_path
        current_pos_guards = pos_guards
        current_clauses = active_clauses if active_clauses is not None else ((branch_ctx,) if branch_ctx else ((),))
        current_logic = condition_logic or (
            "OR" if len(current_clauses) > 1 else ("AND" if len(current_ctx) >= 2 else ("SINGLE" if current_ctx else ""))
        )
        current_pos_path = pos_path_guards
        current_neg_path = neg_path_guards
        current_uncertain = uncertain_notes
        active_terminators = list(prior_terminators)

        def _sync_active_state() -> None:
            self._active_clauses = current_clauses
            self._active_logic = current_logic
            self._active_pos_path = current_pos_path
            self._active_neg_path = current_neg_path
            self._active_uncertain = current_uncertain

        _sync_active_state()
        for stmt in statements:
            _sync_active_state()
            if isinstance(stmt, ast.If):
                parsed_clauses, is_uncertain_test = self._parse_bool_flag_expr(stmt.test)
                flag_conds = self._extract_flag_conditions(stmt.test)
                next_uncertain = current_uncertain
                if is_uncertain_test:
                    next_uncertain = tuple(
                        dict.fromkeys(
                            [
                                *current_uncertain,
                                f"{self.file_name}:{self.function_name}:{stmt.lineno}: Mixed OR/negated condition combines flag checks with non-flag expressions.",
                            ]
                        )
                    )
                if parsed_clauses:
                    if flag_conds and id(stmt) not in self._processed_elif_ids:
                        self._record_if_elif_precedence(stmt, outer_ctx=current_path)
                    non_flag_guard_syms = self._extract_guard_symbols(
                        stmt.test, skip_flag_calls=True
                    )
                    if (
                        len(flag_conds) == 1
                        and not non_flag_guard_syms
                        and enclosing_else_guards
                        and id(stmt) not in self._processed_elif_ids
                    ):
                        later_flag, later_state = flag_conds[0]
                        if later_state is True:
                            ops_later = self._summarize_branch_ops(stmt.body)
                            for (
                                earlier_line,
                                earlier_flag,
                                earlier_state,
                                ops_earlier,
                                outer_req,
                            ) in enclosing_else_guards:
                                if earlier_flag == later_flag:
                                    continue
                                self._record_if_else_precedence(
                                    earlier_line=earlier_line,
                                    later_line=stmt.lineno,
                                    earlier_flag=earlier_flag,
                                    later_flag=later_flag,
                                    earlier_state=earlier_state,
                                    later_state=later_state,
                                    ops_earlier=ops_earlier,
                                    ops_later=ops_later,
                                    required_outer_flags=outer_req,
                                )
                    if (
                        len(flag_conds) == 1
                        and not non_flag_guard_syms
                        and active_terminators
                        and id(stmt) not in self._processed_elif_ids
                    ):
                        later_flag, later_state = flag_conds[0]
                        ops_later = self._summarize_branch_ops(stmt.body)
                        for (
                            earlier_line,
                            earlier_flag,
                            earlier_state,
                            ops_earlier,
                            exit_kind,
                            outer_req,
                        ) in active_terminators:
                            if earlier_flag == later_flag:
                                continue
                            # Negative gating guard (`if not ENABLE_X: return`) does not suppress later flags when both flags are ON.
                            if earlier_state is False:
                                continue
                            self._record_early_exit_precedence(
                                earlier_line=earlier_line,
                                later_line=stmt.lineno,
                                earlier_flag=earlier_flag,
                                later_flag=later_flag,
                                earlier_state=earlier_state,
                                later_state=later_state,
                                ops_earlier=ops_earlier,
                                ops_later=ops_later,
                                exit_kind=exit_kind,
                                required_outer_flags=outer_req,
                            )
                    body_clauses = _and_dnf(current_clauses, parsed_clauses)
                    for clause in body_clauses:
                        if clause:
                            self.flag_branch_clauses.append(clause)
                    body_ctx = body_clauses[0] if len(body_clauses) == 1 else current_ctx
                    body_path = (
                        _merge_branch_path(current_path, flag_conds)
                        if flag_conds
                        else body_ctx
                    )
                    body_logic = _classify_clauses_logic(body_clauses, current_logic, next_uncertain)
                    pos_cond_syms = (
                        self._extract_positive_guard_symbols(stmt.test, skip_flag_calls=True)
                        if not _contains_raise(stmt.orelse)
                        else ()
                    )
                    raw_pos_cond = self._extract_positive_guard_symbols(stmt.test, skip_flag_calls=True)
                    raw_neg_cond = self._extract_body_negative_guard_symbols(stmt.test, skip_flag_calls=True)
                    if non_flag_guard_syms:
                        self._active_clauses = body_clauses
                        self._active_logic = body_logic
                        self._active_pos_path = tuple(dict.fromkeys([*current_pos_path, *raw_pos_cond]))
                        self._active_neg_path = tuple(dict.fromkeys([*current_neg_path, *raw_neg_cond]))
                        self._active_uncertain = next_uncertain
                        self._scan_expr(
                            stmt.test,
                            body_ctx,
                            branch_path=body_path if body_path is not None else current_path,
                            pos_guards=current_pos_guards,
                            defensive_syms=set(pos_cond_syms),
                            skip_flag_calls=True,
                        )
                    body_guards = guards + ([non_flag_guard_syms] if non_flag_guard_syms else [])
                    body_pos_guards = current_pos_guards | set(pos_cond_syms)
                    body_pos_path = tuple(dict.fromkeys([*current_pos_path, *raw_pos_cond]))
                    body_neg_path = tuple(dict.fromkeys([*current_neg_path, *raw_neg_cond]))
                    body_enclosing = list(enclosing_else_guards)
                    if (
                        stmt.orelse
                        and len(flag_conds) == 1
                        and not non_flag_guard_syms
                        and flag_conds[0][1] is False
                    ):
                        body_enclosing.append(
                            (
                                stmt.lineno,
                                flag_conds[0][0],
                                True,
                                self._summarize_branch_ops(stmt.orelse),
                                tuple((f, s) for f, s in current_path if f != flag_conds[0][0]),
                            )
                        )
                    if body_clauses and body_path is not None:
                        self._walk_block(
                            stmt.body,
                            body_ctx,
                            body_path,
                            body_guards,
                            body_pos_guards,
                            active_clauses=body_clauses,
                            condition_logic=body_logic,
                            pos_path_guards=body_pos_path,
                            neg_path_guards=body_neg_path,
                            uncertain_notes=next_uncertain,
                            prior_terminators=tuple(active_terminators),
                            enclosing_else_guards=tuple(body_enclosing),
                        )
                        _sync_active_state()

                    negated_test_clauses = _negate_dnf(parsed_clauses) if not non_flag_guard_syms else ()
                    if negated_test_clauses:
                        else_clauses = _and_dnf(current_clauses, negated_test_clauses)
                        else_ctx = else_clauses[0] if len(else_clauses) == 1 else current_ctx
                        else_path = (
                            _merge_branch_path(current_path, [(flag_conds[0][0], not flag_conds[0][1])])
                            if len(flag_conds) == 1 and len(else_clauses) == 1
                            else else_ctx
                        )
                        else_logic = _classify_clauses_logic(else_clauses, current_logic, next_uncertain)
                        if stmt.orelse:
                            for clause in else_clauses:
                                if clause:
                                    self.flag_branch_clauses.append(clause)
                            else_enclosing = list(enclosing_else_guards)
                            if (
                                len(flag_conds) == 1
                                and not non_flag_guard_syms
                                and flag_conds[0][1] is True
                            ):
                                else_enclosing.append(
                                    (
                                        stmt.lineno,
                                        flag_conds[0][0],
                                        True,
                                        self._summarize_branch_ops(stmt.body),
                                        tuple((f, s) for f, s in current_path if f != flag_conds[0][0]),
                                    )
                                )
                            if else_clauses and else_path is not None:
                                self._walk_block(
                                    stmt.orelse,
                                    else_ctx,
                                    else_path,
                                    guards,
                                    current_pos_guards,
                                    active_clauses=else_clauses,
                                    condition_logic=else_logic,
                                    pos_path_guards=current_pos_path,
                                    neg_path_guards=current_neg_path,
                                    uncertain_notes=next_uncertain,
                                    prior_terminators=tuple(active_terminators),
                                    enclosing_else_guards=tuple(else_enclosing),
                                )
                                _sync_active_state()
                        elif _always_exits(stmt.body) and else_clauses and else_path is not None:
                            if len(flag_conds) == 1 and not non_flag_guard_syms:
                                term_flag, term_state = flag_conds[0]
                                if term_state is True:
                                    exit_kind = "raise" if _always_raises(stmt.body) else "return"
                                    outer_req = tuple(
                                        (f, s) for f, s in current_path if f != term_flag
                                    )
                                    active_terminators.append(
                                        (
                                            stmt.lineno,
                                            term_flag,
                                            term_state,
                                            self._summarize_branch_ops(stmt.body),
                                            exit_kind,
                                            outer_req,
                                        )
                                    )
                            current_clauses = else_clauses
                            current_ctx = else_ctx
                            current_path = else_path
                            current_logic = else_logic
                    elif stmt.orelse:
                        self._walk_block(
                            stmt.orelse,
                            current_ctx,
                            current_path,
                            guards,
                            current_pos_guards,
                            active_clauses=current_clauses,
                            condition_logic=current_logic,
                            pos_path_guards=current_pos_path,
                            neg_path_guards=current_neg_path,
                            uncertain_notes=next_uncertain,
                            prior_terminators=tuple(active_terminators),
                        )
                        _sync_active_state()
                    continue

                guard_syms = self._extract_guard_symbols(stmt.test)
                pos_cond_syms = (
                    self._extract_positive_guard_symbols(stmt.test)
                    if not _contains_raise(stmt.orelse)
                    else ()
                )
                raw_pos_cond = self._extract_positive_guard_symbols(stmt.test)
                raw_neg_cond = self._extract_body_negative_guard_symbols(stmt.test)
                neg_early_syms = (
                    self._extract_negative_guard_symbols(stmt.test)
                    if _always_exits(stmt.body) and not _contains_raise(stmt.body) and not stmt.orelse
                    else ()
                )
                defensive_syms = set(pos_cond_syms) | set(neg_early_syms)
                self._active_uncertain = next_uncertain
                self._scan_expr(
                    stmt.test,
                    current_ctx,
                    branch_path=current_path,
                    pos_guards=current_pos_guards,
                    defensive_syms=defensive_syms,
                )
                next_guards = guards + ([guard_syms] if guard_syms else [])
                body_pos_guards = current_pos_guards | set(pos_cond_syms)
                body_pos_path = tuple(dict.fromkeys([*current_pos_path, *raw_pos_cond]))
                body_neg_path = tuple(dict.fromkeys([*current_neg_path, *raw_neg_cond]))
                self._walk_block(
                    stmt.body,
                    current_ctx,
                    current_path,
                    next_guards,
                    body_pos_guards,
                    active_clauses=current_clauses,
                    condition_logic="UNCERTAIN" if next_uncertain else current_logic,
                    pos_path_guards=body_pos_path,
                    neg_path_guards=body_neg_path,
                    uncertain_notes=next_uncertain,
                    prior_terminators=tuple(active_terminators),
                )
                _sync_active_state()
                if stmt.orelse:
                    else_pos_path = tuple(dict.fromkeys([*current_pos_path, *raw_neg_cond]))
                    else_neg_path = tuple(dict.fromkeys([*current_neg_path, *raw_pos_cond]))
                    self._walk_block(
                        stmt.orelse,
                        current_ctx,
                        current_path,
                        next_guards,
                        current_pos_guards,
                        active_clauses=current_clauses,
                        condition_logic="UNCERTAIN" if next_uncertain else current_logic,
                        pos_path_guards=else_pos_path,
                        neg_path_guards=else_neg_path,
                        uncertain_notes=next_uncertain,
                        prior_terminators=tuple(active_terminators),
                    )
                    _sync_active_state()
                elif neg_early_syms:
                    current_pos_guards = current_pos_guards | set(neg_early_syms)
                    current_pos_path = tuple(dict.fromkeys([*current_pos_path, *neg_early_syms]))
                continue

            if isinstance(stmt, ast.Raise):
                _sync_active_state()
                self._record_raise(stmt, current_ctx, guards)
                if stmt.exc is not None:
                    self._scan_expr(
                        stmt.exc, current_ctx, branch_path=current_path, pos_guards=current_pos_guards
                    )
                continue

            if isinstance(stmt, ast.Return):
                self._record_return(stmt, current_ctx, current_path, current_pos_guards)
                continue

            if isinstance(stmt, (ast.Assign, ast.AnnAssign, ast.AugAssign)):
                self._record_assignment(stmt, current_ctx, current_path, current_pos_guards)
                continue

            if isinstance(stmt, ast.Delete):
                self._record_delete(stmt, current_ctx, current_path, current_pos_guards)
                continue

            if isinstance(stmt, ast.For):
                self._scan_expr(
                    stmt.iter, current_ctx, branch_path=current_path, pos_guards=current_pos_guards
                )
                self._walk_block(
                    stmt.body,
                    current_ctx,
                    current_path,
                    guards,
                    current_pos_guards,
                    active_clauses=current_clauses,
                    condition_logic=current_logic,
                    pos_path_guards=current_pos_path,
                    neg_path_guards=current_neg_path,
                    uncertain_notes=current_uncertain,
                )
                _sync_active_state()
                if stmt.orelse:
                    self._walk_block(
                        stmt.orelse,
                        current_ctx,
                        current_path,
                        guards,
                        current_pos_guards,
                        active_clauses=current_clauses,
                        condition_logic=current_logic,
                        pos_path_guards=current_pos_path,
                        neg_path_guards=current_neg_path,
                        uncertain_notes=current_uncertain,
                    )
                    _sync_active_state()
                continue

            if isinstance(stmt, ast.While):
                self._scan_expr(
                    stmt.test, current_ctx, branch_path=current_path, pos_guards=current_pos_guards
                )
                self._walk_block(
                    stmt.body,
                    current_ctx,
                    current_path,
                    guards,
                    current_pos_guards,
                    active_clauses=current_clauses,
                    condition_logic=current_logic,
                    pos_path_guards=current_pos_path,
                    neg_path_guards=current_neg_path,
                    uncertain_notes=current_uncertain,
                )
                _sync_active_state()
                continue

            if isinstance(stmt, ast.With):
                for item in stmt.items:
                    self._scan_expr(
                        item.context_expr,
                        current_ctx,
                        branch_path=current_path,
                        pos_guards=current_pos_guards,
                    )
                self._walk_block(
                    stmt.body,
                    current_ctx,
                    current_path,
                    guards,
                    current_pos_guards,
                    active_clauses=current_clauses,
                    condition_logic=current_logic,
                    pos_path_guards=current_pos_path,
                    neg_path_guards=current_neg_path,
                    uncertain_notes=current_uncertain,
                    prior_terminators=tuple(active_terminators),
                )
                _sync_active_state()
                continue

            if isinstance(stmt, ast.Try):
                self._walk_block(
                    stmt.body,
                    current_ctx,
                    current_path,
                    guards,
                    current_pos_guards,
                    active_clauses=current_clauses,
                    condition_logic=current_logic,
                    pos_path_guards=current_pos_path,
                    neg_path_guards=current_neg_path,
                    uncertain_notes=current_uncertain,
                    prior_terminators=tuple(active_terminators),
                )
                for handler in stmt.handlers:
                    self._walk_block(
                        handler.body,
                        current_ctx,
                        current_path,
                        guards,
                        current_pos_guards,
                        active_clauses=current_clauses,
                        condition_logic=current_logic,
                        pos_path_guards=current_pos_path,
                        neg_path_guards=current_neg_path,
                        uncertain_notes=current_uncertain,
                    )
                self._walk_block(
                    stmt.orelse,
                    current_ctx,
                    current_path,
                    guards,
                    current_pos_guards,
                    active_clauses=current_clauses,
                    condition_logic=current_logic,
                    pos_path_guards=current_pos_path,
                    neg_path_guards=current_neg_path,
                    uncertain_notes=current_uncertain,
                )
                self._walk_block(
                    stmt.finalbody,
                    current_ctx,
                    current_path,
                    guards,
                    current_pos_guards,
                    active_clauses=current_clauses,
                    condition_logic=current_logic,
                    pos_path_guards=current_pos_path,
                    neg_path_guards=current_neg_path,
                    uncertain_notes=current_uncertain,
                )
                _sync_active_state()
                continue

            if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                continue

            self._scan_expr(
                stmt, current_ctx, branch_path=current_path, pos_guards=current_pos_guards
            )

    def _record_assignment(
        self,
        stmt: ast.Assign | ast.AnnAssign | ast.AugAssign,
        branch_ctx: BranchContext,
        branch_path: BranchContext = (),
        pos_guards: frozenset[str] = frozenset(),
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

        rhs_dict_container = self._resolve_rhs_dict_container(stmt, targets, value)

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
            self._reassigned_locals.add(local_name)
            if rhs_dict_container is not None and rhs_dict_container[0] not in {"unknown", ""}:
                self.local_dict_containers[local_name] = rhs_dict_container
            else:
                self.local_dict_containers.pop(local_name, None)
            pure_is_dict, pure_ckind, pure_cid = self._pure_read_container_info(
                value, stmt.lineno
            )
            self._pending_local_reads[local_name] = (
                pure_symbol,
                stmt.lineno,
                branch_ctx,
                branch_path,
                pure_is_dict,
                pure_ckind,
                pure_cid,
            )
            self._local_read_uses[local_name] = []
            return

        orm_assign_res = None
        if isinstance(stmt, (ast.Assign, ast.AnnAssign)) and isinstance(value, ast.Call):
            orm_assign_res = self._handle_orm_call(value, branch_ctx, branch_path)

        ret_summary: FunctionOrmReturnSummary | None = None
        if (
            orm_assign_res is None
            and isinstance(stmt, (ast.Assign, ast.AnnAssign))
            and isinstance(value, ast.Call)
            and self.orm_return_summaries
            and not _is_get_user_model_call(value, self.bindings, shadowed=self._shadowed_names)
        ):
            callee_id = _resolve_project_callable(
                value.func,
                current_file=self.file_name,
                bindings=self.bindings,
                functions_by_file=self.functions_by_file,
                classes_by_file=self.classes_by_file,
                current_class=self.class_name,
                receiver_name=self.receiver_name,
                local_instance_types=self.local_instance_types,
                shadowed=self._shadowed_names,
                orm_index=self.orm_index,
                class_mro_index=self.class_mro_index,
            )
            if callee_id:
                ret_summary = self.orm_return_summaries.get(callee_id)

        orm_rel_assign_res = None
        if (
            orm_assign_res is None
            and ret_summary is None
            and isinstance(stmt, (ast.Assign, ast.AnnAssign))
            and isinstance(value, ast.Attribute)
        ):
            current_class_ref = (
                (self.file_name, self.class_name) if (self.class_name and self.file_name) else None
            )
            rel_candidate = _resolve_orm_expr_target(
                value,
                bindings=self.bindings,
                classes_by_file=self.classes_by_file,
                orm_index=self.orm_index,
                local_orm_instances=self.local_orm_instances,
                local_querysets=self.local_querysets,
                local_active_user_models=self.local_active_user_models,
                current_class_ref=current_class_ref,
                receiver_name=self.receiver_name,
                shadowed=self._shadowed_names,
                file_name=self.file_name,
                fn_label=self.function_name,
            )
            if rel_candidate is not None and rel_candidate.status == "resolved":
                orm_rel_assign_res = rel_candidate
                self._processed_orm_calls.update(orm_rel_assign_res.consumed_call_ids)
                self._consumed_orm_attrs.update(orm_rel_assign_res.consumed_attr_ids)

        if value is not None:
            override_added = False
            if isinstance(value, ast.Dict) and rhs_dict_container is not None:
                self._dict_literal_overrides[id(value)] = rhs_dict_container
                override_added = True
            try:
                self._scan_value_expr(
                    value, branch_ctx, branch_path=branch_path, pos_guards=pos_guards
                )
            finally:
                if override_added:
                    self._dict_literal_overrides.pop(id(value), None)

        val_kind = _classify_value_kind(value)

        if len(targets) == 1 and isinstance(targets[0], (ast.Tuple, ast.List)) and targets[0].elts:
            elts = targets[0].elts
            for elt in elts:
                if isinstance(elt, ast.Name):
                    self._flush_pending_local_read(elt.id)
                    self.local_symbol_aliases.pop(elt.id, None)
                    self.local_orm_instances.pop(elt.id, None)
                    self.local_querysets.pop(elt.id, None)
                    self.local_instance_types.pop(elt.id, None)
                    self.local_active_user_models.discard(elt.id)
                    self.local_dict_containers.pop(elt.id, None)
                    self._reassigned_locals.add(elt.id)
            if (
                orm_assign_res is not None
                and orm_assign_res.returns_tuple_symbol
                and isinstance(elts[0], ast.Name)
            ):
                self.local_orm_instances[elts[0].id] = orm_assign_res.returns_tuple_symbol
                self.local_drf_serializers.discard(elts[0].id)
            elif (
                ret_summary is not None
                and ret_summary.tuple_slots
                and not any(isinstance(e, ast.Starred) for e in elts)
            ):
                for idx, elt in enumerate(elts):
                    if isinstance(elt, ast.Name):
                        slot = ret_summary.tuple_slots.get(idx)
                        if slot is not None:
                            self.local_drf_serializers.discard(elt.id)
                            if slot.kind == "instance":
                                self.local_orm_instances[elt.id] = slot.orm_symbol
                                if slot.class_ref is not None:
                                    self.local_instance_types[elt.id] = slot.class_ref
                            elif slot.kind == "queryset":
                                self.local_querysets[elt.id] = slot.orm_symbol

        for target in targets:
            if isinstance(target, ast.Name):
                if target.id in self.module_names:
                    self._emit_symbol_event(
                        symbol=target.id,
                        mode="WRITE",
                        line_number=stmt.lineno,
                        branch_ctx=branch_ctx,
                        value_kind=val_kind,
                        branch_path=branch_path,
                    )
                else:
                    self._flush_pending_local_read(target.id)
                    self.local_symbol_aliases.pop(target.id, None)
                    self.local_orm_instances.pop(target.id, None)
                    self.local_querysets.pop(target.id, None)
                    self.local_active_user_models.discard(target.id)
                    self._reassigned_locals.add(target.id)
                    if rhs_dict_container is not None and rhs_dict_container[0] not in {"unknown", ""}:
                        self.local_dict_containers[target.id] = rhs_dict_container
                    else:
                        self.local_dict_containers.pop(target.id, None)
                    if self._is_confirmed_dict_assignment(stmt, value, rhs_dict_container):
                        self.local_confirmed_dicts.add(target.id)
                    else:
                        self.local_confirmed_dicts.discard(target.id)
                    if isinstance(value, ast.Call) and _is_get_user_model_call(
                        value, self.bindings, shadowed=self._shadowed_names
                    ):
                        self.local_active_user_models.add(target.id)
                    aliased = self._infer_pure_symbol_read(value)
                    if aliased:
                        self.local_symbol_aliases[target.id] = aliased
                    inferred_cls = (
                        self._infer_class_ref(stmt.annotation)
                        if isinstance(stmt, ast.AnnAssign) and stmt.annotation is not None
                        else None
                    )
                    ann_orm_sym = None
                    if isinstance(stmt, ast.AnnAssign) and stmt.annotation is not None:
                        ann_orm_sym, ann_cls = _resolve_orm_model_expr(
                            stmt.annotation,
                            self.bindings,
                            self.classes_by_file,
                            self.orm_index,
                            shadowed=self._shadowed_names,
                        )
                        if inferred_cls is None:
                            inferred_cls = ann_cls
                    if orm_assign_res is not None:
                        if orm_assign_res.returns_instance_symbol:
                            self.local_orm_instances[target.id] = orm_assign_res.returns_instance_symbol
                        if orm_assign_res.returns_instance_class:
                            inferred_cls = orm_assign_res.returns_instance_class
                        if orm_assign_res.returns_queryset_symbol:
                            self.local_querysets[target.id] = orm_assign_res.returns_queryset_symbol
                    elif ret_summary is not None and ret_summary.direct is not None:
                        slot = ret_summary.direct
                        if slot.kind == "instance":
                            self.local_orm_instances[target.id] = slot.orm_symbol
                            if slot.class_ref is not None:
                                inferred_cls = slot.class_ref
                        elif slot.kind == "queryset":
                            self.local_querysets[target.id] = slot.orm_symbol
                    elif orm_rel_assign_res is not None and orm_rel_assign_res.orm_symbol:
                        if orm_rel_assign_res.kind == "instance":
                            self.local_orm_instances[target.id] = orm_rel_assign_res.orm_symbol
                            if orm_rel_assign_res.class_ref is not None:
                                inferred_cls = orm_rel_assign_res.class_ref
                        elif orm_rel_assign_res.kind == "queryset":
                            self.local_querysets[target.id] = orm_rel_assign_res.orm_symbol
                    elif inferred_cls is None and isinstance(value, ast.Call):
                        inferred_cls = self._infer_class_ref(value.func)
                        if inferred_cls is not None and inferred_cls in self.orm_index.model_symbols:
                            self.local_orm_instances[target.id] = self.orm_index.model_symbols[inferred_cls]
                        elif (
                            isinstance(value.func, ast.Name)
                            and value.func.id in self.bindings.external_models
                        ):
                            self.local_orm_instances[target.id] = self.bindings.external_models[
                                value.func.id
                            ]
                    if target.id not in self.local_orm_instances and target.id not in self.local_querysets and ann_orm_sym is not None and (
                        inferred_cls is None or inferred_cls in self.orm_index.model_symbols
                    ):
                        self.local_orm_instances[target.id] = ann_orm_sym
                    if inferred_cls is not None:
                        self.local_instance_types[target.id] = inferred_cls
                    else:
                        self.local_instance_types.pop(target.id, None)
                    is_verified_drf = (
                        (
                            isinstance(stmt, ast.AnnAssign)
                            and stmt.annotation is not None
                            and _resolve_drf_serializer_annotation(
                                stmt.annotation,
                                self.bindings,
                                self.orm_index,
                                shadowed=self._shadowed_names,
                            )
                        )
                        or (
                            isinstance(value, ast.Call)
                            and _is_verified_drf_ctor_or_getter(
                                value,
                                self.bindings,
                                self.orm_index,
                                self.file_name,
                                receiver_name=self.receiver_name,
                                shadowed=self._shadowed_names,
                            )
                        )
                    )
                    if is_verified_drf:
                        self.local_drf_serializers.add(target.id)
                    elif (
                        (
                            orm_assign_res is not None
                            and (
                                orm_assign_res.returns_instance_symbol
                                or orm_assign_res.returns_instance_class
                                or orm_assign_res.returns_queryset_symbol
                            )
                        )
                        or (ret_summary is not None and ret_summary.direct is not None)
                        or (inferred_cls is not None and inferred_cls in self.orm_index.model_symbols)
                        or (target.id in self.local_orm_instances)
                        or (target.id in self.local_querysets)
                    ):
                        self.local_drf_serializers.discard(target.id)
            elif isinstance(target, ast.Attribute):
                attr_sym = self._resolve_attr_symbol(target)
                if attr_sym:
                    self._emit_symbol_event(
                        symbol=attr_sym,
                        mode="WRITE",
                        line_number=stmt.lineno,
                        branch_ctx=branch_ctx,
                        value_kind=val_kind,
                        branch_path=branch_path,
                    )
                if not (
                    isinstance(target.value, ast.Name)
                    and target.value.id == self.receiver_name
                ):
                    self._scan_expr(
                        target.value, branch_ctx, branch_path=branch_path, pos_guards=pos_guards
                    )
            elif isinstance(target, ast.Subscript):
                key = _string_constant(target.slice)
                if key:
                    ckind, cid = self._resolve_dict_container(
                        target.value, stmt_lineno=stmt.lineno
                    )
                    self._emit_symbol_event(
                        symbol=key,
                        mode="WRITE",
                        line_number=stmt.lineno,
                        branch_ctx=branch_ctx,
                        value_kind=val_kind,
                        branch_path=branch_path,
                        is_dict_key=True,
                        container_kind=ckind,
                        container_id=cid,
                    )
                self._scan_expr(
                    target.value, branch_ctx, branch_path=branch_path, pos_guards=pos_guards
                )

        if isinstance(value, ast.Dict):
            if rhs_dict_container is not None and rhs_dict_container[0] not in {"unknown", ""}:
                lit_ckind, lit_cid = rhs_dict_container
            else:
                lit_ckind, lit_cid = self._resolve_dict_container(
                    value, stmt_lineno=stmt.lineno
                )
            for key_node, val_node in zip(value.keys, value.values):
                key = _string_constant(key_node)
                if key:
                    self._emit_symbol_event(
                        symbol=key,
                        mode="WRITE",
                        line_number=getattr(key_node, "lineno", stmt.lineno),
                        branch_ctx=branch_ctx,
                        value_kind=_classify_value_kind(val_node),
                        branch_path=branch_path,
                        is_dict_key=True,
                        container_kind=lit_ckind,
                        container_id=lit_cid,
                    )

    def _record_return(
        self,
        stmt: ast.Return,
        branch_ctx: BranchContext,
        branch_path: BranchContext = (),
        pos_guards: frozenset[str] = frozenset(),
    ) -> None:
        if stmt.value is None:
            return
        if isinstance(stmt.value, ast.Dict):
            ret_container = ("return_val", f"ret|{self.function_id}")
            self._dict_literal_overrides[id(stmt.value)] = ret_container
            try:
                self._scan_value_expr(
                    stmt.value, branch_ctx, branch_path=branch_path, pos_guards=pos_guards
                )
            finally:
                self._dict_literal_overrides.pop(id(stmt.value), None)
            self.returned_dict_containers.append(ret_container)
            for key_node, val_node in zip(stmt.value.keys, stmt.value.values):
                key = _string_constant(key_node)
                if key:
                    self._emit_symbol_event(
                        symbol=key,
                        mode="WRITE",
                        line_number=getattr(key_node, "lineno", stmt.lineno),
                        branch_ctx=branch_ctx,
                        value_kind=_classify_value_kind(val_node),
                        branch_path=branch_path,
                        is_dict_key=True,
                        container_kind=ret_container[0],
                        container_id=ret_container[1],
                    )
            return

        self._scan_value_expr(
            stmt.value, branch_ctx, branch_path=branch_path, pos_guards=pos_guards
        )
        ret_c = self._resolve_dict_container(stmt.value, stmt_lineno=stmt.lineno)
        if ret_c[0] not in {"unknown", ""}:
            self.returned_dict_containers.append(ret_c)

    def _record_delete(
        self,
        stmt: ast.Delete,
        branch_ctx: BranchContext,
        branch_path: BranchContext = (),
        pos_guards: frozenset[str] = frozenset(),
    ) -> None:
        for target in stmt.targets:
            if isinstance(target, ast.Subscript):
                key = _string_constant(target.slice)
                if key:
                    ckind, cid = self._resolve_dict_container(
                        target.value, stmt_lineno=stmt.lineno
                    )
                    self._emit_symbol_event(
                        symbol=key,
                        mode="WRITE",
                        line_number=stmt.lineno,
                        branch_ctx=branch_ctx,
                        value_kind="none",
                        branch_path=branch_path,
                        is_dict_key=True,
                        container_kind=ckind,
                        container_id=cid,
                    )
                self._scan_expr(
                    target.value, branch_ctx, branch_path=branch_path, pos_guards=pos_guards
                )
            elif isinstance(target, ast.Attribute):
                attr_sym = self._resolve_attr_symbol(target)
                if attr_sym:
                    self._emit_symbol_event(
                        symbol=attr_sym,
                        mode="WRITE",
                        line_number=stmt.lineno,
                        branch_ctx=branch_ctx,
                        value_kind="none",
                        branch_path=branch_path,
                    )
                if not (
                    isinstance(target.value, ast.Name)
                    and target.value.id == self.receiver_name
                ):
                    self._scan_expr(
                        target.value, branch_ctx, branch_path=branch_path, pos_guards=pos_guards
                    )

    def _scan_value_expr(
        self,
        value: ast.expr,
        branch_ctx: BranchContext,
        branch_path: BranchContext = (),
        pos_guards: frozenset[str] = frozenset(),
    ) -> None:
        # Support inline ternary flag expressions: `x = a if is_enabled(FLAG) else b`
        if isinstance(value, ast.IfExp):
            conds = self._extract_flag_conditions(value.test)
            if conds:
                t_ctx = _merge_branch_context(branch_ctx, conds)
                t_path = _merge_branch_path(branch_path, conds)
                if t_ctx is not None and t_path is not None:
                    self._scan_expr(value.body, t_ctx, branch_path=t_path, pos_guards=pos_guards)
                if len(conds) == 1:
                    f_conds = [(conds[0][0], not conds[0][1])]
                    f_ctx = _merge_branch_context(branch_ctx, f_conds)
                    f_path = _merge_branch_path(branch_path, f_conds)
                    if f_ctx is not None and f_path is not None:
                        self._scan_expr(
                            value.orelse, f_ctx, branch_path=f_path, pos_guards=pos_guards
                        )
                else:
                    self._scan_expr(
                        value.orelse, branch_ctx, branch_path=branch_path, pos_guards=pos_guards
                    )
                return
        self._scan_expr(value, branch_ctx, branch_path=branch_path, pos_guards=pos_guards)

    def _scan_expr(
        self,
        node: ast.AST,
        branch_ctx: BranchContext,
        branch_path: BranchContext = (),
        pos_guards: frozenset[str] = frozenset(),
        defensive_syms: set[str] | None = None,
        skip_flag_calls: bool = False,
    ) -> None:
        def_syms = defensive_syms or set()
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
                if skip_flag_calls and (
                    callee_name == "is_enabled"
                    or extract_request_feature_flag(sub) is not None
                    or extract_waffle_flag(sub, self.waffle_bindings, shadowed=self._shadowed_names)
                    is not None
                    or extract_project_has_feature_flag(
                        sub,
                        self.feature_bindings,
                        current_file=self.file_name,
                        current_class=self.class_name,
                        registry=self.feature_registry,
                        shadowed=self._shadowed_names,
                    )
                    is not None
                    or self._resolve_predicate_wrapper_call(sub) is not None
                ):
                    continue
                target_id = self._resolve_call_target(sub.func)
                if target_id:
                    self.call_order.append((sub.lineno, target_id))
                    arg_containers = self._collect_call_arg_containers(sub)
                    active_cs = (
                        self._active_clauses
                        if len(self._active_clauses) > 1
                        else (branch_ctx,)
                    )
                    for clause_ctx in active_cs:
                        self.call_events.append(
                            _CallEvent(
                                line_number=sub.lineno,
                                callee_id=target_id,
                                branch_context=clause_ctx,
                                arg_containers=arg_containers,
                            )
                        )
                else:
                    async_target_id = self._resolve_async_target(sub.func)
                    if async_target_id:
                        arg_containers = self._collect_call_arg_containers(sub)
                        active_cs = (
                            self._active_clauses
                            if len(self._active_clauses) > 1
                            else (branch_ctx,)
                        )
                        for clause_ctx in active_cs:
                            self.async_call_events.append(
                                _CallEvent(
                                    line_number=sub.lineno,
                                    callee_id=async_target_id,
                                    branch_context=clause_ctx,
                                    arg_containers=arg_containers,
                                )
                            )
                self._handle_orm_call(sub, branch_ctx, branch_path)
                if (
                    isinstance(sub.func, ast.Attribute)
                    and sub.func.attr == "get"
                    and sub.args
                ):
                    key = _string_constant(sub.args[0])
                    if key:
                        ckind, cid = self._resolve_dict_container(
                            sub.func.value, stmt_lineno=sub.lineno
                        )
                        self._emit_read_event(
                            key,
                            sub.lineno,
                            branch_ctx,
                            branch_path,
                            pos_guards,
                            def_syms,
                            is_dict_key=True,
                            container_kind=ckind,
                            container_id=cid,
                        )
                elif (
                    id(sub) not in self._processed_orm_calls
                    and isinstance(sub.func, ast.Attribute)
                    and sub.func.attr == "update"
                ):
                    ckind, cid = self._resolve_dict_container(
                        sub.func.value, stmt_lineno=sub.lineno
                    )
                    confirmed, deferred = self._classify_dict_update_receiver(
                        sub.func.value, ckind, cid
                    )
                    if confirmed or deferred:
                        for key, line_no, val_node in extract_dict_update_items(sub):
                            self._emit_symbol_event(
                                symbol=key,
                                mode="WRITE",
                                line_number=line_no,
                                branch_ctx=branch_ctx,
                                value_kind=_classify_value_kind(val_node),
                                branch_path=branch_path,
                                is_dict_key=True,
                                container_kind=ckind,
                                container_id=cid,
                                requires_dict_provenance=deferred,
                            )
            elif isinstance(sub, ast.Attribute) and isinstance(sub.ctx, ast.Load):
                if id(sub) in call_func_ids or id(sub) in self._consumed_orm_attrs:
                    continue
                attr_sym = self._resolve_attr_symbol(sub)
                if attr_sym:
                    self._emit_read_event(
                        attr_sym, sub.lineno, branch_ctx, branch_path, pos_guards, def_syms
                    )
            elif isinstance(sub, ast.Subscript) and isinstance(sub.ctx, ast.Load):
                key = _string_constant(sub.slice)
                if key:
                    ckind, cid = self._resolve_dict_container(
                        sub.value, stmt_lineno=sub.lineno
                    )
                    self._emit_read_event(
                        key,
                        sub.lineno,
                        branch_ctx,
                        branch_path,
                        pos_guards,
                        def_syms,
                        is_dict_key=True,
                        container_kind=ckind,
                        container_id=cid,
                    )
            elif isinstance(sub, ast.Name) and isinstance(sub.ctx, ast.Load):
                if sub.id in self._pending_local_reads:
                    pending_sym = self._pending_local_reads[sub.id][0]
                    is_guarded = pending_sym in pos_guards or pending_sym in def_syms
                    self._local_read_uses[sub.id].append(
                        (sub.lineno, branch_ctx, branch_path, is_guarded)
                    )
                elif sub.id in self.module_names:
                    self._emit_read_event(
                        sub.id, sub.lineno, branch_ctx, branch_path, pos_guards, def_syms
                    )

    def _emit_read_event(
        self,
        symbol: str,
        line_number: int,
        branch_ctx: BranchContext,
        branch_path: BranchContext,
        pos_guards: frozenset[str],
        defensive_syms: set[str],
        is_dict_key: bool = False,
        container_kind: str = "",
        container_id: str = "",
        requires_dict_provenance: bool = False,
    ) -> None:
        is_defensive = symbol in defensive_syms
        guarded_by = (symbol,) if symbol in pos_guards else ()
        self._emit_symbol_event(
            symbol=symbol,
            mode="READ",
            line_number=line_number,
            branch_ctx=branch_ctx,
            value_kind="unknown",
            branch_path=branch_path,
            is_defensive_check=is_defensive,
            guarded_by=guarded_by,
            is_dict_key=is_dict_key,
            container_kind=container_kind,
            container_id=container_id,
        )

    def _flush_pending_local_read(self, local_name: str) -> None:
        pending = self._pending_local_reads.pop(local_name, None)
        uses = self._local_read_uses.pop(local_name, [])
        if pending is None or not uses:
            return
        symbol, def_lineno, def_ctx, def_path, is_dict_key, ckind, cid = pending

        merged_uses: list[tuple[int, BranchContext, BranchContext, bool]] = []
        for use_lineno, use_ctx, use_path, is_guarded in uses:
            merged = _merge_branch_context(def_ctx, list(use_ctx))
            merged_path = _merge_branch_path(def_path, list(use_path))
            if merged is not None and merged_path is not None:
                merged_uses.append((use_lineno, merged, merged_path, is_guarded))
        if not merged_uses:
            return

        simplified_ctxs = _simplify_branch_contexts([ctx for _ln, ctx, _p, _g in merged_uses])
        if def_ctx in simplified_ctxs:
            all_guarded = all(g for _ln, _c, _p, g in merged_uses)
            self._emit_symbol_event(
                symbol=symbol,
                mode="READ",
                line_number=def_lineno,
                branch_ctx=def_ctx,
                value_kind="unknown",
                branch_path=def_path,
                is_defensive_check=all_guarded,
                guarded_by=(symbol,) if all_guarded else (),
                is_dict_key=is_dict_key,
                container_kind=ckind,
                container_id=cid,
            )
            return

        for ctx in simplified_ctxs:
            matching = [
                (ln, u_path, g)
                for ln, uctx, u_path, g in merged_uses
                if set(ctx).issubset(set(uctx))
            ]
            first_ln = matching[0][0] if matching else def_lineno
            rep_path = matching[0][1] if matching else ctx
            all_guarded = bool(matching) and all(g for _ln, _p, g in matching)
            self._emit_symbol_event(
                symbol=symbol,
                mode="READ",
                line_number=first_ln,
                branch_ctx=ctx,
                value_kind="unknown",
                branch_path=rep_path,
                is_defensive_check=all_guarded,
                guarded_by=(symbol,) if all_guarded else (),
                is_dict_key=is_dict_key,
                container_kind=ckind,
                container_id=cid,
            )

    def _flush_all_pending_local_reads(self) -> None:
        for local_name in list(self._pending_local_reads.keys()):
            self._flush_pending_local_read(local_name)

    def _collapse_invariant_writes(self) -> None:
        """Collapse WRITE events with identical (symbol, value_kind, container) across complementary (F=True, F=False) branches."""
        writes_by_key: dict[tuple[str, str, bool, str], list[_SymbolEvent]] = {}
        non_writes: list[_SymbolEvent] = []
        for ev in self.symbol_events:
            if ev.mode == "WRITE":
                ckey = ev.container_id if ev.is_dict_key else ""
                writes_by_key.setdefault(
                    (ev.symbol, ev.value_kind, ev.is_dict_key, ckey), []
                ).append(ev)
            else:
                non_writes.append(ev)

        collapsed_writes: list[_SymbolEvent] = []
        for (symbol, value_kind, _is_dict, _ckey), group in writes_by_key.items():
            simplified = _simplify_branch_contexts([ev.branch_context for ev in group])
            for ctx in simplified:
                matching = [
                    ev for ev in group if set(ctx).issubset(set(ev.branch_context))
                ]
                anchor = matching[0] if matching else group[0]
                first_ln = anchor.line_number
                flag_name, flag_state = _primary_flag_pair(ctx)
                # Preserve original physical event_id when unchanged; join distinct IDs when collapsed.
                matching_ids = sorted({ev.event_id for ev in matching if ev.event_id})
                merged_event_id = (
                    "|".join(matching_ids)
                    if matching_ids
                    else f"{self.function_id}#collapsed#{first_ln}#{symbol}"
                )
                controlling = (
                    anchor.controlling_flag
                    if anchor.branch_context == ctx
                    else _primary_flag_pair(ctx)[0]
                )
                collapsed_writes.append(
                    _SymbolEvent(
                        symbol=symbol,
                        mode="WRITE",
                        line_number=first_ln,
                        flag_name=flag_name,
                        flag_state=flag_state,
                        value_kind=value_kind,
                        branch_context=ctx,
                        event_id=merged_event_id,
                        controlling_flag=controlling,
                        condition_clauses=(ctx,) if ctx else ((),),
                        condition_logic=anchor.condition_logic,
                        positive_guard_symbols=anchor.positive_guard_symbols,
                        negative_guard_symbols=anchor.negative_guard_symbols,
                        uncertain_conditions=anchor.uncertain_conditions,
                        orm_operation=anchor.orm_operation,
                        is_orm=anchor.is_orm,
                        is_dict_key=anchor.is_dict_key,
                        container_kind=anchor.container_kind,
                        container_id=anchor.container_id,
                    )
                )

        self.symbol_events = sorted(
            [*non_writes, *collapsed_writes],
            key=lambda ev: (ev.line_number, ev.mode, ev.symbol),
        )

    def _handle_orm_call(
        self,
        call_node: ast.Call,
        branch_ctx: BranchContext,
        branch_path: BranchContext,
    ):
        if id(call_node) in self._processed_orm_calls:
            return None
        current_class_ref = (
            (self.file_name, self.class_name) if (self.class_name and self.file_name) else None
        )
        orm_res = classify_orm_call(
            call_node,
            bindings=self.bindings,
            classes_by_file=self.classes_by_file,
            orm_index=self.orm_index,
            local_orm_instances=self.local_orm_instances,
            local_querysets=self.local_querysets,
            local_active_user_models=self.local_active_user_models,
            local_drf_serializers=self.local_drf_serializers,
            local_instance_types=self.local_instance_types,
            current_class_ref=current_class_ref,
            receiver_name=self.receiver_name,
            shadowed=self._shadowed_names,
            file_name=self.file_name,
            fn_label=self.function_name,
            in_flag_scope=bool(branch_ctx),
            orm_return_summaries=self.orm_return_summaries,
            functions_by_file=self.functions_by_file,
            class_mro_index=self.class_mro_index,
        )
        if orm_res is None:
            return None
        self._processed_orm_calls.add(id(call_node))
        self._processed_orm_calls.update(orm_res.consumed_call_ids)
        self._consumed_orm_attrs.update(orm_res.consumed_attr_ids)
        if orm_res.kind == "resolved" and orm_res.orm_symbol:
            self._emit_symbol_event(
                symbol=orm_res.orm_symbol,
                mode=orm_res.mode,
                line_number=call_node.lineno,
                branch_ctx=branch_ctx,
                value_kind="non_none",
                branch_path=branch_path,
                orm_operation=orm_res.operation,
                is_orm=True,
            )
            if orm_res.uncertainty_note:
                self.uncertain_orm_events.append(orm_res.uncertainty_note)
                if self._active_uncertain:
                    self.uncertain_orm_events.extend(self._active_uncertain)
        elif orm_res.kind == "uncertain" and orm_res.reason:
            self.uncertain_orm_events.append(orm_res.reason)
            if self._active_uncertain:
                self.uncertain_orm_events.extend(self._active_uncertain)
        return orm_res

    def _emit_symbol_event(
        self,
        symbol: str,
        mode: str,
        line_number: int,
        branch_ctx: BranchContext,
        value_kind: str,
        branch_path: BranchContext = (),
        is_defensive_check: bool = False,
        guarded_by: tuple[str, ...] = (),
        orm_operation: str | None = None,
        is_orm: bool = False,
        is_dict_key: bool = False,
        container_kind: str = "",
        container_id: str = "",
        requires_dict_provenance: bool = False,
    ) -> None:
        self._event_seq += 1
        physical_event_id = f"{self.function_id}#{self._event_seq}"
        active_clauses = (
            self._active_clauses
            if len(self._active_clauses) > 1
            else ((branch_ctx,) if branch_ctx else ((),))
        )
        logic = self._active_logic or (
            "OR"
            if len(active_clauses) > 1
            else ("AND" if len(branch_ctx) >= 2 else ("SINGLE" if branch_ctx else ""))
        )
        for clause in active_clauses:
            eff_ctx = clause
            flag_name, flag_state = _primary_flag_pair(eff_ctx)
            effective_path = branch_path if len(active_clauses) == 1 and branch_path else eff_ctx
            self.symbol_events.append(
                _SymbolEvent(
                    symbol=symbol,
                    mode=mode,
                    line_number=line_number,
                    flag_name=flag_name,
                    flag_state=flag_state,
                    value_kind=value_kind,
                    branch_context=eff_ctx,
                    event_id=physical_event_id,
                    controlling_flag=_controlling_flag_from_path(effective_path),
                    is_defensive_check=is_defensive_check,
                    guarded_by=guarded_by,
                    condition_clauses=active_clauses,
                    condition_logic=logic,
                    positive_guard_symbols=self._active_pos_path,
                    negative_guard_symbols=self._active_neg_path,
                    uncertain_conditions=self._active_uncertain,
                    orm_operation=orm_operation,
                    is_orm=is_orm,
                    is_dict_key=is_dict_key,
                    container_kind=container_kind,
                    container_id=container_id,
                    requires_dict_provenance=requires_dict_provenance,
                )
            )

    def _is_confirmed_dict_assignment(
        self,
        stmt: ast.Assign | ast.AnnAssign | ast.AugAssign,
        value: ast.expr | None,
        rhs_dict_container: tuple[str, str] | None,
    ) -> bool:
        if isinstance(stmt, ast.AnnAssign) and is_dict_annotation(stmt.annotation):
            if value is None or is_dict_init_expr(value, shadowed=self._shadowed_names):
                return True
        if value is None:
            return False
        if is_dict_init_expr(value, shadowed=self._shadowed_names):
            return True
        if isinstance(value, ast.Call) and isinstance(value.func, ast.Attribute) and value.func.attr == "copy":
            ckind, cid = self._resolve_dict_container(value.func.value, stmt_lineno=stmt.lineno)
            confirmed, _def = self._classify_dict_update_receiver(value.func.value, ckind, cid)
            return confirmed
        if rhs_dict_container is None:
            return False
        rk, rcid = rhs_dict_container
        if rk == "return_val":
            return True
        if rk == "local_dict" and isinstance(value, ast.Name) and value.id in self.local_confirmed_dicts:
            return True
        confirmed, _def = self._classify_dict_update_receiver(value, rk, rcid)
        return confirmed

    def _classify_dict_update_receiver(
        self, expr: ast.expr, ckind: str, cid: str
    ) -> tuple[bool, bool]:
        """Return `(confirmed_dict, requires_post_provenance)` for `.update()` receiver."""
        if not ckind or ckind == "unknown":
            return False, False
        if isinstance(expr, ast.Dict) or ckind == "return_val":
            return True, False
        if ckind == "local_dict":
            if isinstance(expr, ast.Name):
                return (expr.id in self.local_confirmed_dicts), False
            return True, False
        if ckind == "mod_var":
            base_cid, _suf = _split_container_suffix(cid)
            parts = base_cid.split("|", 2)
            if len(parts) == 3 and parts[2] in self.module_dicts_by_file.get(parts[1], set()):
                return True, False
            return False, False
        if ckind == "self_attr":
            base_cid, _suf = _split_container_suffix(cid)
            parts = base_cid.split("|", 3)
            if len(parts) == 4 and (parts[1], parts[2], parts[3]) in self.self_dict_attrs:
                return True, False
            return False, False
        if ckind == "param":
            if isinstance(expr, ast.Name) and expr.id in self.local_confirmed_dicts:
                return True, False
            return False, True
        if ckind == "return_call":
            return False, True
        return False, False

    def _collect_call_arg_containers(
        self, call_node: ast.Call
    ) -> tuple[tuple[int | None, str | None, str, str], ...]:
        arg_c: list[tuple[int | None, str | None, str, str]] = []
        for idx, arg_node in enumerate(call_node.args):
            if isinstance(arg_node, ast.Starred):
                continue
            ckind, cid = self._resolve_dict_container(
                arg_node, stmt_lineno=call_node.lineno
            )
            if ckind and ckind != "unknown":
                arg_c.append((idx, None, ckind, cid))
        for kw in call_node.keywords:
            if kw.arg is None:
                continue
            ckind, cid = self._resolve_dict_container(
                kw.value, stmt_lineno=call_node.lineno
            )
            if ckind and ckind != "unknown":
                arg_c.append((None, kw.arg, ckind, cid))
        return tuple(arg_c)

    def _pure_read_container_info(
        self, expr: ast.expr | None, stmt_lineno: int
    ) -> tuple[bool, str, str]:
        if isinstance(expr, ast.Subscript):
            ckind, cid = self._resolve_dict_container(expr.value, stmt_lineno=stmt_lineno)
            return True, ckind, cid
        if (
            isinstance(expr, ast.Call)
            and isinstance(expr.func, ast.Attribute)
            and expr.func.attr == "get"
            and expr.args
        ):
            ckind, cid = self._resolve_dict_container(
                expr.func.value, stmt_lineno=stmt_lineno
            )
            return True, ckind, cid
        return False, "", ""

    def _resolve_rhs_dict_container(
        self,
        stmt: ast.Assign | ast.AnnAssign | ast.AugAssign,
        targets: list[ast.expr],
        value: ast.expr | None,
    ) -> tuple[str, str] | None:
        if value is None or isinstance(stmt, ast.AugAssign):
            return None
        is_new_dict = isinstance(value, ast.Dict) or (
            isinstance(value, ast.Call)
            and (
                (
                    isinstance(value.func, ast.Name)
                    and value.func.id == "dict"
                    and "dict" not in self._shadowed_names
                )
                or (isinstance(value.func, ast.Attribute) and value.func.attr == "copy")
            )
        )
        if is_new_dict:
            if len(targets) == 1:
                t = targets[0]
                if isinstance(t, ast.Name):
                    if t.id in self.module_names and t.id not in self._shadowed_names:
                        return ("mod_var", f"mod|{self.file_name}|{t.id}")
                    return ("local_dict", f"local|{self.function_id}|{t.id}@{stmt.lineno}")
                resolved_t = self._resolve_dict_container(t, stmt_lineno=stmt.lineno)
                if resolved_t[0] not in {"unknown", ""}:
                    return resolved_t
            return ("local_dict", f"local|{self.function_id}|dict@{stmt.lineno}")
        resolved_v = self._resolve_dict_container(value, stmt_lineno=stmt.lineno)
        if resolved_v[0] not in {"unknown", ""}:
            return resolved_v
        return None

    def _resolve_dict_container(
        self, expr: ast.AST, stmt_lineno: int = 0
    ) -> tuple[str, str]:
        override = self._dict_literal_overrides.get(id(expr))
        if override is not None:
            return override
        if isinstance(expr, ast.Dict):
            return (
                "local_dict",
                f"local|{self.function_id}|anon@{getattr(expr, 'lineno', stmt_lineno)}:{getattr(expr, 'col_offset', 0)}",
            )
        if isinstance(expr, ast.Name):
            if expr.id in self.local_dict_containers:
                return self.local_dict_containers[expr.id]
            if expr.id in self._param_indices and expr.id not in self._reassigned_locals:
                pos, pname = self._param_indices[expr.id]
                return ("param", f"param|{self.function_id}|{pos}|{pname}")
            if expr.id in self.module_names and expr.id not in self._shadowed_names:
                return ("mod_var", f"mod|{self.file_name}|{expr.id}")
            if expr.id in self.mod_var_aliases and expr.id not in self._shadowed_names:
                owner_file, orig_name = self.mod_var_aliases[expr.id]
                return ("mod_var", f"mod|{owner_file}|{orig_name}")
            return ("unknown", f"unknown|{self.function_id}|name|{expr.id}")
        if isinstance(expr, ast.Attribute):
            mod_file = _resolve_module_expr(
                expr.value, self.module_aliases, shadowed=self._shadowed_names
            )
            if mod_file and expr.attr in self.module_names_by_file.get(mod_file, set()):
                return ("mod_var", f"mod|{mod_file}|{expr.attr}")
            if isinstance(expr.value, ast.Name):
                if self.class_name and self.receiver_name and expr.value.id == self.receiver_name:
                    return (
                        "self_attr",
                        f"self_attr|{self.file_name}|{self.class_name}|{expr.attr}",
                    )
                if expr.value.id in self.local_instance_types:
                    cls_file, cls_name = self.local_instance_types[expr.value.id]
                    return (
                        "self_attr",
                        f"self_attr|{cls_file}|{cls_name}|{expr.attr}",
                    )
            cls_ref = self._infer_class_ref(expr.value)
            if cls_ref is not None:
                return (
                    "self_attr",
                    f"self_attr|{cls_ref[0]}|{cls_ref[1]}|{expr.attr}",
                )
            return (
                "unknown",
                f"unknown|{self.function_id}|attr@{getattr(expr, 'lineno', stmt_lineno)}",
            )
        if isinstance(expr, ast.Subscript):
            base = self._resolve_dict_container(expr.value, stmt_lineno=stmt_lineno)
            key = _string_constant(expr.slice)
            if base[0] not in {"unknown", ""} and key:
                return (base[0], f"{base[1]}[{key}]")
            return (
                "unknown",
                f"unknown|{self.function_id}|sub@{getattr(expr, 'lineno', stmt_lineno)}",
            )
        if isinstance(expr, ast.Call):
            if isinstance(expr.func, ast.Attribute) and expr.func.attr == "get" and expr.args:
                base = self._resolve_dict_container(expr.func.value, stmt_lineno=stmt_lineno)
                key = _string_constant(expr.args[0])
                if base[0] not in {"unknown", ""} and key:
                    return (base[0], f"{base[1]}[{key}]")
            callee_id = self._resolve_call_target(expr.func)
            if callee_id:
                return (
                    "return_call",
                    f"retcall|{self.function_id}|{getattr(expr, 'lineno', stmt_lineno)}|{callee_id}",
                )
        return (
            "unknown",
            f"unknown|{self.function_id}|expr@{getattr(expr, 'lineno', stmt_lineno)}",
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
        active_clauses = (
            self._active_clauses
            if len(self._active_clauses) > 1
            else ((branch_ctx,) if branch_ctx else ((),))
        )
        logic = self._active_logic or (
            "OR"
            if len(active_clauses) > 1
            else ("AND" if len(branch_ctx) >= 2 else ("SINGLE" if branch_ctx else ""))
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
                condition_clauses=active_clauses,
                condition_logic=logic,
                positive_guard_symbols=self._active_pos_path,
                negative_guard_symbols=self._active_neg_path,
                uncertain_conditions=self._active_uncertain,
            )
        )

    def _contains_flag_call(self, expr: ast.AST) -> bool:
        for sub in ast.walk(expr):
            if isinstance(sub, ast.Call) and self._extract_flag_condition(sub) is not None:
                return True
        return False

    def _resolve_predicate_wrapper_call(
        self, call_node: ast.Call
    ) -> tuple[BranchContext, ...] | None:
        if not self.predicate_wrapper_summaries or not isinstance(call_node, ast.Call):
            return None
        func = call_node.func
        target_id = self._resolve_call_target(func)
        if target_id is None:
            if isinstance(func, ast.Name):
                if func.id not in self._shadowed_names and func.id not in self.bindings.ambiguous_names:
                    alias = self.function_aliases.get(func.id)
                    if alias is not None:
                        cand = f"function:{alias[0]}:{alias[1]}"
                        if cand in self.predicate_wrapper_summaries:
                            target_id = cand
            elif isinstance(func, ast.Attribute):
                mod_file = _resolve_module_expr(
                    func.value, self.module_aliases, shadowed=self._shadowed_names
                )
                if mod_file is not None:
                    cand = f"function:{mod_file}:{func.attr}"
                    if cand in self.predicate_wrapper_summaries:
                        target_id = cand
        if not target_id:
            return None
        return self.predicate_wrapper_summaries.get(target_id)

    def _record_wrapper_flags_from_clauses(self, clauses: tuple[BranchContext, ...]) -> None:
        for clause in clauses:
            for fl, _st in clause:
                self._wrapper_checked_flags.add(fl)

    def _parse_bool_flag_expr(
        self, test: ast.expr
    ) -> tuple[tuple[BranchContext, ...] | None, bool]:
        if isinstance(test, ast.Call):
            wrapper_clauses = self._resolve_predicate_wrapper_call(test)
            if wrapper_clauses is not None:
                self._record_wrapper_flags_from_clauses(wrapper_clauses)
                return wrapper_clauses, False
        single = self._extract_flag_condition(test)
        if single is not None:
            return ((single,),), False
        if isinstance(test, ast.UnaryOp) and isinstance(test.op, ast.Not):
            sub_clauses, sub_unc = self._parse_bool_flag_expr(test.operand)
            if sub_clauses is not None and not sub_unc:
                negated = _negate_dnf(sub_clauses)
                return (negated if negated else None), False
            if sub_unc or self._contains_flag_call(test.operand):
                return None, True
            return None, False
        if isinstance(test, ast.BoolOp) and isinstance(test.op, ast.And):
            acc: tuple[BranchContext, ...] = ((),)
            found = False
            uncertain = False
            for value in test.values:
                sub_clauses, sub_unc = self._parse_bool_flag_expr(value)
                if sub_unc:
                    uncertain = True
                if sub_clauses is not None:
                    found = True
                    acc = _and_dnf(acc, sub_clauses)
            if not found:
                return None, uncertain
            return (acc if acc else None), uncertain
        if isinstance(test, ast.BoolOp) and isinstance(test.op, ast.Or):
            has_any_flag = False
            all_resolved = True
            uncertain = False
            merged: list[BranchContext] = []
            for value in test.values:
                sub_clauses, sub_unc = self._parse_bool_flag_expr(value)
                if sub_unc:
                    uncertain = True
                    has_any_flag = True
                if sub_clauses is not None:
                    has_any_flag = True
                    for c in sub_clauses:
                        if c not in merged:
                            merged.append(c)
                else:
                    all_resolved = False
                    if self._contains_flag_call(value):
                        has_any_flag = True
            if not has_any_flag:
                return None, False
            if all_resolved and not uncertain and merged:
                return tuple(merged), False
            return None, True
        return None, False

    def _extract_flag_conditions(self, test: ast.expr) -> list[tuple[str, bool]]:
        if isinstance(test, ast.Call):
            wrapper_clauses = self._resolve_predicate_wrapper_call(test)
            if wrapper_clauses is not None and len(wrapper_clauses) == 1:
                self._record_wrapper_flags_from_clauses(wrapper_clauses)
                return list(wrapper_clauses[0])
        single = self._extract_flag_condition(test)
        if single is not None:
            return [single]
        if isinstance(test, ast.BoolOp) and isinstance(test.op, ast.And):
            conds: list[tuple[str, bool]] = []
            for value in test.values:
                if isinstance(value, ast.Call):
                    w_clauses = self._resolve_predicate_wrapper_call(value)
                    if w_clauses is not None and len(w_clauses) == 1:
                        self._record_wrapper_flags_from_clauses(w_clauses)
                        conds.extend(w_clauses[0])
                        continue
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
        direct = _extract_direct_flag_condition(
            test,
            known_flags=self.known_flags,
            flag_aliases=self.flag_aliases,
            param_shadow=self._param_shadow_names,
            all_shadowed=self._shadowed_names,
            waffle_bindings=self.waffle_bindings,
            feature_bindings=self.feature_bindings,
            feature_registry=self.feature_registry,
            current_file=self.file_name,
            current_class=self.class_name,
        )
        if direct is not None:
            return direct
        wrapper_clauses = self._resolve_predicate_wrapper_call(test)
        if wrapper_clauses is not None and len(wrapper_clauses) == 1 and len(wrapper_clauses[0]) == 1:
            self._record_wrapper_flags_from_clauses(wrapper_clauses)
            return wrapper_clauses[0][0]
        return None

    def _walk_expr(self, root: ast.AST, skip_flag_calls: bool = False):
        """Yield AST nodes under root, pruning flag-check Call subtrees when requested."""
        queue = deque([root])
        while queue:
            cur = queue.popleft()
            if skip_flag_calls and isinstance(cur, ast.expr) and (
                self._extract_flag_condition(cur) is not None
                or (isinstance(cur, ast.Call) and self._resolve_predicate_wrapper_call(cur) is not None)
            ):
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
        if isinstance(expr, ast.Attribute):
            mod_file = _resolve_module_expr(
                expr.value, self.module_aliases, shadowed=self._shadowed_names
            )
            if mod_file and expr.attr in self.classes_by_file.get(mod_file, set()):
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
            if func.id in self._shadowed_names or func.id in self.bindings.ambiguous_names:
                return None
            if func.id in self.function_aliases:
                owner_file, fn_name = self.function_aliases[func.id]
                return self._match_callee(owner_file, fn_name)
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
                resolved_m = _resolve_class_method(
                    (self.file_name, self.class_name),
                    func.attr,
                    self.classes_by_file,
                    class_mro_index=self.class_mro_index,
                )
                if resolved_m is not None:
                    return self._match_callee(resolved_m[0], f"{resolved_m[1]}.{resolved_m[2]}")
                return self._match_callee(self.file_name, f"{self.class_name}.{func.attr}")
            if obj.id in self.local_instance_types:
                resolved_m = _resolve_class_method(
                    self.local_instance_types[obj.id],
                    func.attr,
                    self.classes_by_file,
                    class_mro_index=self.class_mro_index,
                )
                if resolved_m is not None:
                    return self._match_callee(resolved_m[0], f"{resolved_m[1]}.{resolved_m[2]}")
                owner_file, cls_name = self.local_instance_types[obj.id]
                return self._match_callee(owner_file, f"{cls_name}.{func.attr}")

        if isinstance(obj, ast.Attribute):
            mgr_match = _resolve_model_manager_method(
                func,
                bindings=self.bindings,
                classes_by_file=self.classes_by_file,
                orm_index=self.orm_index,
                class_mro_index=self.class_mro_index,
                shadowed=self._shadowed_names,
            )
            if mgr_match is not None and mgr_match[3] in self.call_target_ids:
                return mgr_match[3]

        mod_file = _resolve_module_expr(
            obj, self.module_aliases, shadowed=self._shadowed_names
        )
        if mod_file is not None:
            if func.attr in self.classes_by_file.get(mod_file, set()):
                return self._match_callee(mod_file, f"{func.attr}.__init__")
            return self._match_callee(mod_file, func.attr)

        cls_ref = self._infer_class_ref(obj.func if isinstance(obj, ast.Call) else obj)
        if cls_ref is not None:
            resolved_m = _resolve_class_method(
                cls_ref,
                func.attr,
                self.classes_by_file,
                class_mro_index=self.class_mro_index,
            )
            if resolved_m is not None:
                return self._match_callee(resolved_m[0], f"{resolved_m[1]}.{resolved_m[2]}")
            owner_file, cls_name = cls_ref
            return self._match_callee(owner_file, f"{cls_name}.{func.attr}")
        return None

    def _resolve_async_target(self, func: ast.expr) -> str | None:
        if (
            not self.async_target_ids
            or not isinstance(func, ast.Attribute)
            or func.attr not in {"delay", "apply_async"}
        ):
            return None
        target_expr = func.value
        if isinstance(target_expr, ast.Name):
            if target_expr.id in self._shadowed_names:
                return None
            target = self.function_aliases.get(target_expr.id)
            if target:
                candidate = f"function:{target[0]}:{target[1]}"
                if candidate in self.async_target_ids:
                    return candidate
            candidate = f"function:{self.file_name}:{target_expr.id}"
            if candidate in self.async_target_ids:
                return candidate
            return None
        if isinstance(target_expr, ast.Attribute):
            owner_file = _resolve_module_expr(
                target_expr.value, self.module_aliases, shadowed=self._shadowed_names
            )
            if owner_file:
                candidate = f"function:{owner_file}:{target_expr.attr}"
                if candidate in self.async_target_ids:
                    return candidate
        return None

    def _match_callee(self, owner_file: str, label: str) -> str | None:
        candidate = f"function:{owner_file}:{label}"
        if candidate in self.call_target_ids:
            return candidate
        return self.call_targets.get(label)

    def _extract_positive_guard_symbols(
        self, test: ast.expr, skip_flag_calls: bool = False
    ) -> tuple[str, ...]:
        """Extract symbols verified present/truthy/non-None by a positive guard condition."""
        symbols: list[str] = []
        clauses = list(test.values) if isinstance(test, ast.BoolOp) and isinstance(test.op, ast.And) else [test]
        for clause in clauses:
            if skip_flag_calls and self._extract_flag_condition(clause) is not None:
                continue
            sym = self._symbol_from_positive_clause(clause)
            if sym:
                symbols.append(sym)
        return tuple(dict.fromkeys(symbols))

    def _symbol_from_positive_clause(self, expr: ast.expr) -> str | None:
        # `if value:` / `if self.attr:` / `if d["k"]:` / `if d.get("k"):`
        sym = self._expr_to_symbol(expr)
        if sym:
            return sym
        if isinstance(expr, ast.Compare) and len(expr.ops) == 1 and len(expr.comparators) == 1:
            op = expr.ops[0]
            left, right = expr.left, expr.comparators[0]
            # `if value is not None:` / `if None is not value:` / `if value != None:`
            if isinstance(op, (ast.IsNot, ast.NotEq)):
                if _is_none_constant(right):
                    return self._expr_to_symbol(left)
                if _is_none_constant(left):
                    return self._expr_to_symbol(right)
            # `if "key" in mapping:`
            if isinstance(op, ast.In):
                return _string_constant(left)
        return None

    def _extract_body_negative_guard_symbols(
        self, test: ast.expr, skip_flag_calls: bool = False
    ) -> tuple[str, ...]:
        """Extract symbols checked missing/None for an `if not x:` body (supports `and`)."""
        symbols: list[str] = []
        clauses = list(test.values) if isinstance(test, ast.BoolOp) and isinstance(test.op, ast.And) else [test]
        for clause in clauses:
            if skip_flag_calls and self._extract_flag_condition(clause) is not None:
                continue
            sym = self._symbol_from_negative_clause(clause)
            if sym:
                symbols.append(sym)
        return tuple(dict.fromkeys(symbols))

    def _extract_negative_guard_symbols(self, test: ast.expr) -> tuple[str, ...]:
        """Extract symbols checked missing/None (used for early-return without raise)."""
        symbols: list[str] = []
        clauses = list(test.values) if isinstance(test, ast.BoolOp) and isinstance(test.op, ast.Or) else [test]
        for clause in clauses:
            sym = self._symbol_from_negative_clause(clause)
            if sym:
                symbols.append(sym)
        return tuple(dict.fromkeys(symbols))

    def _symbol_from_negative_clause(self, expr: ast.expr) -> str | None:
        if isinstance(expr, ast.UnaryOp) and isinstance(expr.op, ast.Not):
            return self._expr_to_symbol(expr.operand)
        if isinstance(expr, ast.Compare) and len(expr.ops) == 1 and len(expr.comparators) == 1:
            op = expr.ops[0]
            left, right = expr.left, expr.comparators[0]
            if isinstance(op, (ast.Is, ast.Eq)):
                if _is_none_constant(right):
                    return self._expr_to_symbol(left)
                if _is_none_constant(left):
                    return self._expr_to_symbol(right)
            if isinstance(op, ast.NotIn):
                return _string_constant(left)
        return None

    def _expr_to_symbol(self, expr: ast.expr | None) -> str | None:
        if expr is None:
            return None
        if isinstance(expr, ast.Name):
            return self.local_symbol_aliases.get(expr.id) or (
                expr.id if expr.id in self.module_names else None
            )
        if isinstance(expr, ast.Attribute):
            return self._resolve_attr_symbol(expr)
        if isinstance(expr, ast.Subscript):
            return _string_constant(expr.slice)
        if (
            isinstance(expr, ast.Call)
            and isinstance(expr.func, ast.Attribute)
            and expr.func.attr == "get"
            and expr.args
        ):
            return _string_constant(expr.args[0])
        return None

    def _record_if_elif_precedence(
        self, root_if: ast.If, outer_ctx: BranchContext = ()
    ) -> None:
        """Identify mutually exclusive flag-controlled if/elif chains and classify suppression risk."""
        chain: list[tuple[int, str, bool, list[ast.stmt]]] = []
        node: ast.If | None = root_if
        while node is not None:
            conds = self._extract_flag_conditions(node.test)
            if len(conds) != 1:
                break
            flag_name, flag_state = conds[0]
            chain.append((node.lineno, flag_name, flag_state, node.body))
            if node is not root_if:
                self._processed_elif_ids.add(id(node))
            if len(node.orelse) == 1 and isinstance(node.orelse[0], ast.If):
                next_if = node.orelse[0]
                if self._extract_flag_conditions(next_if.test):
                    node = next_if
                    continue
            break

        if len(chain) < 2:
            return

        summaries = [self._summarize_branch_ops(stmts) for _, _, _, stmts in chain]
        for idx in range(len(chain)):
            line_i, flag_i, state_i, _ = chain[idx]
            ops_i = summaries[idx]
            for jdx in range(idx + 1, len(chain)):
                line_j, flag_j, state_j, _ = chain[jdx]
                if flag_i == flag_j:
                    continue
                ops_j = summaries[jdx]
                shared_targets = tuple(sorted(ops_i["writes"] & ops_j["writes"]))
                classification = _classify_precedence_pair(
                    earlier_flag=flag_i,
                    later_flag=flag_j,
                    earlier_state=state_i,
                    later_state=state_j,
                    ops_earlier=ops_i,
                    ops_later=ops_j,
                    shared_targets=shared_targets,
                )
                suppression_kind, confidence, points, reason, conf_limitation = classification
                outer_req = tuple(
                    (f, s) for f, s in outer_ctx if f not in {flag_i, flag_j}
                )
                self.precedence_events.append(
                    _PrecedenceEvent(
                        earlier_flag=flag_i,
                        later_flag=flag_j,
                        earlier_state=state_i,
                        later_state=state_j,
                        earlier_line=line_i,
                        later_line=line_j,
                        earlier_summary=ops_i["summary"],
                        later_summary=ops_j["summary"],
                        shared_targets=shared_targets,
                        suppression_kind=suppression_kind,
                        confidence=confidence,
                        points=points,
                        reason=reason,
                        confidence_limitation=conf_limitation,
                        precedence_kind="if_elif",
                        required_outer_flags=outer_req,
                    )
                )

    def _record_if_else_precedence(
        self,
        *,
        earlier_line: int,
        later_line: int,
        earlier_flag: str,
        later_flag: str,
        earlier_state: bool,
        later_state: bool,
        ops_earlier: dict[str, Any],
        ops_later: dict[str, Any],
        required_outer_flags: tuple[tuple[str, bool], ...] = (),
    ) -> None:
        key = (earlier_flag, later_flag, earlier_line, later_line)
        if key in self._seen_precedence_keys:
            return
        self._seen_precedence_keys.add(key)

        shared_targets = tuple(sorted(ops_earlier["writes"] & ops_later["writes"]))
        suppression_kind, confidence, points, reason, conf_limitation = (
            _classify_precedence_pair(
                earlier_flag=earlier_flag,
                later_flag=later_flag,
                earlier_state=earlier_state,
                later_state=later_state,
                ops_earlier=ops_earlier,
                ops_later=ops_later,
                shared_targets=shared_targets,
            )
        )
        if required_outer_flags and suppression_kind == "potentially_harmful_suppression":
            suppression_kind = "uncertain_precedence"
            confidence = "LOW"
            points = 0
        if reason.startswith("Mutual exclusion in if/elif"):
            reason = reason.replace("if/elif", "if/else", 1)
        self.precedence_events.append(
            _PrecedenceEvent(
                earlier_flag=earlier_flag,
                later_flag=later_flag,
                earlier_state=earlier_state,
                later_state=later_state,
                earlier_line=earlier_line,
                later_line=later_line,
                earlier_summary=ops_earlier["summary"],
                later_summary=ops_later["summary"],
                shared_targets=shared_targets,
                suppression_kind=suppression_kind,
                confidence=confidence,
                points=points,
                reason=reason,
                confidence_limitation=conf_limitation,
                precedence_kind="if_else",
                required_outer_flags=required_outer_flags,
            )
        )

    def _record_early_exit_precedence(
        self,
        *,
        earlier_line: int,
        later_line: int,
        earlier_flag: str,
        later_flag: str,
        earlier_state: bool,
        later_state: bool,
        ops_earlier: dict[str, Any],
        ops_later: dict[str, Any],
        exit_kind: str,
        required_outer_flags: tuple[tuple[str, bool], ...] = (),
    ) -> None:
        key = (earlier_flag, later_flag, earlier_line, later_line)
        if key in self._seen_precedence_keys:
            return
        self._seen_precedence_keys.add(key)

        shared_targets = tuple(sorted(ops_earlier["writes"] & ops_later["writes"]))
        suppression_kind, confidence, points, reason, conf_limitation = (
            _classify_early_exit_precedence(
                earlier_flag=earlier_flag,
                later_flag=later_flag,
                earlier_state=earlier_state,
                later_state=later_state,
                ops_earlier=ops_earlier,
                ops_later=ops_later,
                shared_targets=shared_targets,
                exit_kind=exit_kind,
                required_outer_flags=required_outer_flags,
            )
        )
        self.precedence_events.append(
            _PrecedenceEvent(
                earlier_flag=earlier_flag,
                later_flag=later_flag,
                earlier_state=earlier_state,
                later_state=later_state,
                earlier_line=earlier_line,
                later_line=later_line,
                earlier_summary=ops_earlier["summary"],
                later_summary=ops_later["summary"],
                shared_targets=shared_targets,
                suppression_kind=suppression_kind,
                confidence=confidence,
                points=points,
                reason=reason,
                confidence_limitation=conf_limitation,
                precedence_kind=f"early_{exit_kind}",
                required_outer_flags=required_outer_flags,
            )
        )

    def _summarize_branch_ops(self, statements: list[ast.stmt]) -> dict[str, Any]:
        writes: set[str] = set()
        callees: set[str] = set()
        has_raise = False
        has_return = False
        for stmt in statements:
            for sub in ast.walk(stmt):
                if isinstance(sub, ast.Raise):
                    has_raise = True
                elif isinstance(sub, ast.Return):
                    has_return = True
                elif isinstance(sub, ast.Call):
                    if (
                        extract_request_feature_flag(sub) is not None
                        or extract_waffle_flag(
                            sub, self.waffle_bindings, shadowed=self._shadowed_names
                        )
                        is not None
                        or extract_project_has_feature_flag(
                            sub,
                            self.feature_bindings,
                            current_file=self.file_name,
                            current_class=self.class_name,
                            registry=self.feature_registry,
                            shadowed=self._shadowed_names,
                        )
                        is not None
                    ):
                        continue
                    cname = _call_name(sub.func)
                    if cname and cname != "is_enabled":
                        callees.add(cname)
                elif isinstance(sub, (ast.Assign, ast.AnnAssign)):
                    targets = sub.targets if isinstance(sub, ast.Assign) else [sub.target]
                    for tgt in targets:
                        if isinstance(tgt, ast.Name) and tgt.id in self.module_names:
                            writes.add(tgt.id)
                        elif isinstance(tgt, ast.Attribute):
                            asym = self._resolve_attr_symbol(tgt)
                            if asym:
                                writes.add(asym)
                        elif isinstance(tgt, ast.Subscript):
                            key = _string_constant(tgt.slice)
                            if key:
                                writes.add(key)

        parts = []
        if writes:
            parts.append(f"writes {', '.join(sorted(writes))}")
        if callees:
            parts.append(f"calls {', '.join(sorted(callees))}")
        if has_raise:
            parts.append("raises exception")
        elif has_return:
            parts.append("returns value")
        summary = "; ".join(parts) if parts else "executes conditional block"
        return {
            "writes": writes,
            "callees": callees,
            "has_raise": has_raise,
            "has_return": has_return,
            "summary": summary,
        }


def _controlling_flag_from_path(branch_path: BranchContext) -> str | None:
    if not branch_path:
        return None
    for flag_name, state in reversed(branch_path):
        if state:
            return flag_name
    return branch_path[-1][0]


def _merge_branch_path(
    base: BranchContext, additions: list[tuple[str, bool]]
) -> BranchContext | None:
    ordered: list[tuple[str, bool]] = list(base)
    index_by_flag = {flag: idx for idx, (flag, _state) in enumerate(ordered)}
    for flag_name, flag_state in additions:
        if flag_name in index_by_flag:
            idx = index_by_flag[flag_name]
            if ordered[idx][1] is not flag_state:
                return None
        else:
            index_by_flag[flag_name] = len(ordered)
            ordered.append((flag_name, flag_state))
    return tuple(ordered)


def _contains_raise(statements: list[ast.stmt]) -> bool:
    for stmt in statements:
        for sub in ast.walk(stmt):
            if isinstance(sub, ast.Raise):
                return True
    return False


def _is_none_constant(node: ast.expr) -> bool:
    return isinstance(node, ast.Constant) and node.value is None


_FALLBACK_CUES = ("FALLBACK", "LEGACY", "DEFAULT", "BASIC", "STANDARD", "BACKUP")
_ENFORCEMENT_CUES = (
    "STRICT",
    "AUDIT",
    "ENFORCE",
    "VERIFY",
    "VALIDATE",
    "REVIEW",
    "REQUIRE",
    "COMPLIANCE",
    "SECURITY",
    "GUARD",
    "CHECK",
    "BLOCK",
    "AUTH",
)
_SHORTCUT_CUES = ("CACHE", "FAST", "BYPASS", "SKIP", "SHORTCUT", "QUICK", "DEFER")


def _contains_cue(text: str, cues: tuple[str, ...]) -> bool:
    upper = text.upper()
    return any(cue in upper for cue in cues)


def _classify_precedence_pair(
    earlier_flag: str,
    later_flag: str,
    earlier_state: bool,
    later_state: bool,
    ops_earlier: dict[str, Any],
    ops_later: dict[str, Any],
    shared_targets: tuple[str, ...],
) -> tuple[str, str, int, str, str]:
    later_non_exc_callees = [c for c in ops_later["callees"] if not c.endswith("Error")]
    later_text = " ".join([later_flag, *later_non_exc_callees, *ops_later["writes"]])
    earlier_text = " ".join([earlier_flag, *ops_earlier["callees"], *ops_earlier["writes"]])

    later_is_fallback = _contains_cue(later_flag, _FALLBACK_CUES)
    later_is_safety = _contains_cue(later_text, _ENFORCEMENT_CUES)
    earlier_is_shortcut = _contains_cue(earlier_text, _SHORTCUT_CUES)
    competing_outcome = bool(shared_targets) or (
        ops_earlier["has_return"] and ops_later["has_return"]
    )

    if later_is_fallback and not later_is_safety:
        return (
            "intentional_priority",
            "LOW",
            0,
            (
                f"When {earlier_flag}={earlier_state} and {later_flag}={later_state}, "
                f"earlier branch takes priority over fallback branch '{later_flag}'."
            ),
            "Static priority classification relies on fallback naming/structure; verify intended precedence.",
        )

    if (competing_outcome and (later_is_safety or earlier_is_shortcut)) or (
        later_is_safety and earlier_is_shortcut
    ):
        return (
            "potentially_harmful_suppression",
            "MEDIUM",
            20,
            (
                f"When both {earlier_flag}={earlier_state} and {later_flag}={later_state}, "
                f"the earlier if-branch suppresses elif {later_flag} ({ops_later['summary']})."
            ),
            "Static analysis cannot confirm business intent; severity is MEDIUM and requires runtime/domain confirmation.",
        )

    if shared_targets or (ops_earlier["callees"] != ops_later["callees"]):
        pts = 4 if shared_targets else 0
        return (
            "uncertain_precedence",
            "LOW",
            pts,
            (
                f"Mutual exclusion in if/elif causes {earlier_flag}={earlier_state} to skip "
                f"elif {later_flag}={later_state} ({ops_later['summary']})."
            ),
            "Uncertain whether this if/elif order is intentional priority selection or accidental feature suppression.",
        )

    return (
        "uncertain_precedence",
        "LOW",
        0,
        f"if/elif chain orders {earlier_flag} ahead of {later_flag}.",
        "No divergent state or enforcement cue detected; static certainty is LOW.",
    )


def _classify_early_exit_precedence(
    *,
    earlier_flag: str,
    later_flag: str,
    earlier_state: bool,
    later_state: bool,
    ops_earlier: dict[str, Any],
    ops_later: dict[str, Any],
    shared_targets: tuple[str, ...],
    exit_kind: str,
    required_outer_flags: tuple[tuple[str, bool], ...] = (),
) -> tuple[str, str, int, str, str]:
    later_non_exc_callees = [c for c in ops_later["callees"] if not c.endswith("Error")]
    later_text = " ".join([later_flag, *later_non_exc_callees, *ops_later["writes"]])
    later_is_fallback = _contains_cue(later_flag, _FALLBACK_CUES)
    later_is_safety = _contains_cue(later_text, _ENFORCEMENT_CUES)
    exit_verb = "early raise" if exit_kind == "raise" else "early return"
    outer_note = (
        f" (nested inside {', '.join(f'{f}={s}' for f, s in required_outer_flags)})"
        if required_outer_flags
        else ""
    )

    if later_is_fallback and not later_is_safety:
        return (
            "intentional_priority",
            "LOW",
            0,
            (
                f"When {earlier_flag}={earlier_state}{outer_note}, {exit_verb} ({ops_earlier['summary']}) "
                f"takes priority before fallback check {later_flag}={later_state}."
            ),
            "Static priority classification relies on fallback naming and sequential early-exit structure; verify intended precedence.",
        )

    if later_is_safety and not required_outer_flags:
        return (
            "potentially_harmful_suppression",
            "MEDIUM",
            20,
            (
                f"When {earlier_flag}={earlier_state} and {later_flag}={later_state}, "
                f"the earlier {exit_verb} suppresses {later_flag} ({ops_later['summary']})."
            ),
            "Static analysis cannot confirm business intent or runtime failure; severity is MEDIUM and requires domain confirmation.",
        )

    pts = 4 if (shared_targets and not required_outer_flags) else 0
    return (
        "uncertain_precedence",
        "LOW",
        pts,
        (
            f"Sequential {exit_verb} when {earlier_flag}={earlier_state}{outer_note} short-circuits "
            f"before {later_flag}={later_state} ({ops_later['summary']})."
        ),
        (
            f"Cannot confirm statically whether suppressing {later_flag} via {exit_verb} is intentional "
            f"or whether both features can conflict at runtime."
        ),
    )


def _always_raises(statements: list[ast.stmt]) -> bool:
    if not statements:
        return False
    last = statements[-1]
    if isinstance(last, ast.Raise):
        return True
    if isinstance(last, ast.If) and last.body and last.orelse:
        return _always_raises(last.body) and _always_raises(last.orelse)
    return False


def _merge_branch_context(
    base: BranchContext, additions: list[tuple[str, bool]]
) -> BranchContext | None:
    mapping = dict(base)
    for flag_name, flag_state in additions:
        if flag_name in mapping and mapping[flag_name] is not flag_state:
            return None
        mapping[flag_name] = flag_state
    return tuple(sorted(mapping.items()))


def _and_dnf(
    left: tuple[BranchContext, ...], right: tuple[BranchContext, ...]
) -> tuple[BranchContext, ...]:
    merged: list[BranchContext] = []
    for cl in left:
        for cr in right:
            combined = _merge_branch_context(cl, list(cr))
            if combined is not None and combined not in merged:
                merged.append(combined)
    return tuple(merged)


def _negate_dnf(clauses: tuple[BranchContext, ...]) -> tuple[BranchContext, ...]:
    """Negate a DNF flag expression into normalized DNF."""
    if not clauses:
        return ()
    # De Morgan across OR: NOT (C1 OR C2 ...) == (NOT C1) AND (NOT C2) ...
    acc: tuple[BranchContext, ...] = ((),)
    for clause in clauses:
        if not clause:
            return ()
        clause_neg = tuple(((flag, not state),) for flag, state in clause)
        acc = _and_dnf(acc, clause_neg)
        if not acc:
            return ()
    return acc


def _classify_clauses_logic(
    clauses: tuple[BranchContext, ...],
    parent_logic: str = "",
    uncertain: tuple[str, ...] = (),
) -> str:
    if uncertain:
        return "UNCERTAIN"
    if len(clauses) > 1:
        return "OR"
    if clauses and len(clauses[0]) >= 2:
        return "AND"
    if clauses and clauses[0]:
        return parent_logic if parent_logic in {"OR", "UNCERTAIN"} else "SINGLE"
    return parent_logic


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


def _index_symbol_flag_guards(
    function_facts: dict[str, _FunctionFacts],
) -> tuple[dict[str, tuple[str, bool]], dict[str, tuple[str, bool]]]:
    """Infer conservative positive (`if sym:`) and negative (`if not sym:`) symbol-to-flag dependencies."""
    writes_by_symbol: dict[str, list[_SymbolEvent]] = {}
    for facts in function_facts.values():
        for ev in facts.symbol_events:
            if ev.mode == "WRITE":
                writes_by_symbol.setdefault(ev.symbol, []).append(ev)

    pos_map: dict[str, tuple[str, bool]] = {}
    neg_map: dict[str, tuple[str, bool]] = {}
    for sym, writes in writes_by_symbol.items():
        has_uncond_non_none = any(
            not ev.branch_context and ev.value_kind == "non_none" for ev in writes
        )
        if has_uncond_non_none:
            continue
        single_writes = [ev for ev in writes if len(ev.branch_context) == 1]
        true_flags = {
            ev.branch_context[0][0]
            for ev in single_writes
            if ev.branch_context[0][1] is True and ev.value_kind == "non_none"
        }
        false_flags = {
            ev.branch_context[0][0]
            for ev in single_writes
            if ev.branch_context[0][1] is False and ev.value_kind == "non_none"
        }
        other_writes = [ev for ev in writes if len(ev.branch_context) > 1 and ev.value_kind == "non_none"]
        if other_writes:
            continue
        # `if sym:` can hold only when a unique flag writes non-None on True and none writes it on False
        if len(true_flags) == 1 and not false_flags:
            pos_map[sym] = (next(iter(true_flags)), True)
        # `if not sym:` can hold only when a unique flag sets non-None on False and omits it on True
        if len(false_flags) == 1 and not true_flags:
            neg_map[sym] = (next(iter(false_flags)), True)
    return pos_map, neg_map


def _resolve_event_flag_clauses(
    ev: _SymbolEvent | _ExceptionEvent,
    pos_guard_flag_map: dict[str, tuple[str, bool]],
    neg_guard_flag_map: dict[str, tuple[str, bool]],
) -> tuple[BranchContext, ...]:
    """Return effective DNF flag clauses combining AST branch context and verified symbol guards."""
    clauses = (
        ev.condition_clauses
        if ev.condition_clauses
        else ((ev.branch_context,) if ev.branch_context else ((),))
    )
    additions: list[tuple[str, bool]] = []
    for sym in ev.positive_guard_symbols:
        mapped = pos_guard_flag_map.get(sym)
        if mapped is not None and mapped not in additions:
            additions.append(mapped)
    for sym in ev.negative_guard_symbols:
        mapped = neg_guard_flag_map.get(sym)
        if mapped is not None and mapped not in additions:
            additions.append(mapped)
    if not additions:
        return clauses
    return _and_dnf(clauses, (tuple(sorted(additions)),))


def _compatible_clauses_for_pair(
    clauses: tuple[BranchContext, ...],
    expected_pair: dict[str, bool],
) -> tuple[list[BranchContext], list[BranchContext]]:
    """Split clauses compatible with expected_pair into (pairwise_only, requires_extra_flag)."""
    pairwise_only: list[BranchContext] = []
    requires_extra: list[BranchContext] = []
    pair_keys = set(expected_pair.keys())
    for clause in clauses:
        mapping = dict(clause)
        if any(mapping.get(k) is (not v) for k, v in expected_pair.items()):
            continue
        extras = {f: st for f, st in mapping.items() if f not in pair_keys and st is True}
        # Preserve negative explicit third-flag requirements inside conjunctive multi-flag guards
        neg_extras = {f: st for f, st in mapping.items() if f not in pair_keys and st is False}
        if extras or (neg_extras and len(clause) >= 3):
            requires_extra.append(clause)
        else:
            pairwise_only.append(clause)
    return pairwise_only, requires_extra


def _resolve_pure_helper_functions(
    function_facts: dict[str, _FunctionFacts],
    graph: nx.DiGraph,
    flag_direct_fns: dict[str, set[str]],
) -> set[str]:
    """Identify project functions that are statically demonstrable as pure side-effect-free helpers."""
    all_direct = {fn_id for fns in flag_direct_fns.values() for fn_id in fns}
    candidates: dict[str, tuple[str, ...]] = {}
    for fn_id, facts in function_facts.items():
        if not facts.is_pure_candidate:
            continue
        if fn_id in all_direct or _is_infrastructure_function(graph, fn_id):
            continue
        if any(
            attrs.get("relation") in {"writes", "reads", "raises", "dispatches_async"}
            for _u, _v, attrs in graph.out_edges(fn_id, data=True)
        ):
            continue
        call_targets = [
            v
            for _u, v, attrs in graph.out_edges(fn_id, data=True)
            if attrs.get("relation") == "calls"
        ]
        if any(v not in function_facts for v in call_targets):
            continue
        deps = tuple(dict.fromkeys([*facts.pure_callee_deps, *call_targets]))
        candidates[fn_id] = deps

    pure: set[str] = {fn_id for fn_id, deps in candidates.items() if not deps}
    changed = True
    while changed:
        changed = False
        for fn_id, deps in candidates.items():
            if fn_id in pure:
                continue
            if all(dep in pure for dep in deps):
                pure.add(fn_id)
                changed = True
    return pure


def _evaluate_pair(
    flag_a: str,
    flag_b: str,
    graph: nx.DiGraph,
    flag_direct_fns: dict[str, set[str]],
    flag_reachable_fns: dict[str, set[str]],
    function_facts: dict[str, _FunctionFacts],
    shared_var_index: dict[str, set[str]],
    next_evidence_id: Any,
    unresolved_scopes: set[str] | None = None,
    descendants_cache: dict[str, frozenset[str]] | None = None,
    orchestrator_index: "_OrchestratorIndex | None" = None,
    async_dispatch_info: _AsyncDispatchInfo | None = None,
    pos_guard_flag_map: dict[str, tuple[str, bool]] | None = None,
    neg_guard_flag_map: dict[str, tuple[str, bool]] | None = None,
    caller_guard_contexts: dict[tuple[str, str], list[tuple[BranchContext, str | None, bool]]] | None = None,
    dict_container_resolver: Any = None,
    pure_helper_fns: set[str] | None = None,
) -> RiskInteraction:
    pair_flags = [flag_a, flag_b]
    pair_id = "+".join(sorted(pair_flags))
    pure_set = pure_helper_fns or set()

    reach_a = flag_reachable_fns.get(flag_a, set())
    reach_b = flag_reachable_fns.get(flag_b, set())
    direct_overlap = sorted(reach_a & reach_b)
    meaningful_overlap = [fn_id for fn_id in direct_overlap if fn_id not in pure_set]
    common_orchestrators = _find_common_orchestrators(
        graph,
        flag_a,
        flag_b,
        reach_a,
        reach_b,
        function_facts,
        descendants_cache=descendants_cache,
        flag_direct_fns=flag_direct_fns,
        orchestrator_index=orchestrator_index,
    )

    evidence: list[RiskEvidence] = []

    # 1. Shared Functions & Pipeline Coupling (max 20)
    s_func = 0
    if meaningful_overlap:
        resolved_overlap = [fn_id for fn_id in meaningful_overlap if fn_id in function_facts]
        if unresolved_scopes is not None:
            unresolved_scopes.update(fn_id for fn_id in meaningful_overlap if fn_id not in function_facts)
        if resolved_overlap:
            fn_pts = min(15, 10 + 5 * (len(resolved_overlap) - 1))
            s_func += fn_pts
            anchor_overlap_id = resolved_overlap[0]
            first_fn = function_facts[anchor_overlap_id]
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
                        graph, flag_a, flag_b, anchor_overlap_id, via_caller=False
                    ),
                    summary=(
                        f"Both {flag_a} and {flag_b} reach shared function "
                        f"'{first_fn.file_name}:{first_fn.function_name}'."
                    ),
                    details={"relationship": "direct_overlap", "functions": resolved_overlap},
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

    # Asynchronous Celery dispatch boundary (no guaranteed order, no in-process shared-state/exception coupling)
    if not meaningful_overlap and not common_orchestrators and async_dispatch_info is not None:
        s_func = 10
        evidence.append(
            RiskEvidence(
                evidence_id=next_evidence_id(),
                signal_type="SHARED_FUNCTION",
                severity="LOW",
                points=10,
                file_path=async_dispatch_info.file_path,
                function_name=async_dispatch_info.function_name,
                line_number=async_dispatch_info.line_number,
                symbol=async_dispatch_info.symbol,
                involved_flags=pair_flags,
                graph_path=list(async_dispatch_info.graph_path),
                summary=async_dispatch_info.summary,
                details=dict(async_dispatch_info.details),
            )
        )
        risk_score = min(100, s_func)
        risk_level = _classify_risk_level(risk_score)
        affected_fn_ids = set(async_dispatch_info.affected_fn_ids) | reach_a | reach_b
        affected_modules = sorted(
            {
                function_facts[fn_id].file_name
                for fn_id in affected_fn_ids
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
        return RiskInteraction(
            pair_id=pair_id,
            flags=pair_flags,
            risk_score=risk_score,
            risk_level=risk_level,
            should_generate_tests=False,
            priority=None,
            score_breakdown={
                "shared_function": s_func,
                "shared_state": 0,
                "conditional_path": 0,
                "exception_path": 0,
            },
            affected_modules=affected_modules,
            affected_functions=affected_functions,
            shared_symbols=[],
            reachable_exceptions=[],
            evidence=evidence,
            recommended_test_focus=None,
        )

    pos_guard_flag_map = pos_guard_flag_map or {}
    neg_guard_flag_map = neg_guard_flag_map or {}

    # 2. Shared State & Variables (max 35)
    third_flag_observations: list[dict[str, Any]] = []
    uncertain_observations: list[str] = []
    or_logic_seen = False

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
        unresolved_scopes=unresolved_scopes,
        pos_guard_flag_map=pos_guard_flag_map,
        neg_guard_flag_map=neg_guard_flag_map,
        third_flag_observations=third_flag_observations,
        caller_guard_contexts=caller_guard_contexts,
        dict_container_resolver=dict_container_resolver,
        uncertain_observations=uncertain_observations,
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

    # 3. Conditional Execution Path Coupling (max 20 normally; up to 30 with precedence suppression)
    s_cond = 0
    same_fn_flags = sorted(flag_direct_fns.get(flag_a, set()) & flag_direct_fns.get(flag_b, set()))
    resolved_same_fn = [fn_id for fn_id in same_fn_flags if fn_id in function_facts]
    if unresolved_scopes is not None:
        unresolved_scopes.update(fn_id for fn_id in same_fn_flags if fn_id not in function_facts)
    if resolved_same_fn:
        # Collect multi-flag logic / uncertain notes inside shared function facts
        for fn_id in resolved_same_fn:
            facts = function_facts.get(fn_id)
            if not facts:
                continue
            for ev in facts.symbol_events:
                if ev.condition_logic == "OR":
                    or_logic_seen = True
                if ev.uncertain_conditions:
                    uncertain_observations.extend(ev.uncertain_conditions)
            for exc in facts.exception_events:
                if exc.condition_logic == "OR":
                    or_logic_seen = True
                if exc.uncertain_conditions:
                    uncertain_observations.extend(exc.uncertain_conditions)

        all_same_fn_exclusive = all(
            _are_flags_mutually_exclusive_in_fn(function_facts[fn_id], flag_a, flag_b)
            for fn_id in resolved_same_fn
        )
        has_harmful_prec = any(
            prec.suppression_kind == "potentially_harmful_suppression"
            and {prec.earlier_flag, prec.later_flag} == {flag_a, flag_b}
            for fn_id in resolved_same_fn
            for prec in function_facts[fn_id].precedence_events
        )
        if not (all_same_fn_exclusive and not has_harmful_prec):
            s_cond += 10
            anchor_same_fn_id = resolved_same_fn[0]
            fn_facts = function_facts[anchor_same_fn_id]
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
                    graph_path=[f"flag:{flag_a}", anchor_same_fn_id, f"flag:{flag_b}"],
                    summary=f"Both flags branch inside the same function '{fn_facts.function_name}'.",
                    details={"branch_scope": "intra_function"},
                )
            )

    pair_set = {flag_a, flag_b}
    for fn_id in resolved_same_fn:
        fn_facts = function_facts.get(fn_id)
        if not fn_facts:
            continue
        for prec in fn_facts.precedence_events:
            if {prec.earlier_flag, prec.later_flag} != pair_set:
                continue
            prec_pts = min(prec.points, 30 - s_cond)
            s_cond += prec_pts
            severity = "MEDIUM" if prec.suppression_kind == "potentially_harmful_suppression" else "LOW"
            if prec.precedence_kind == "early_raise":
                why_text = (
                    f"Earlier branch '{prec.earlier_flag}' terminates via early raise, "
                    f"preventing '{prec.later_flag}' ({prec.later_summary}) from executing when both are enabled."
                )
            elif prec.precedence_kind == "early_return":
                why_text = (
                    f"Earlier branch '{prec.earlier_flag}' returns early, "
                    f"preventing '{prec.later_flag}' ({prec.later_summary}) from executing when both are enabled."
                )
            elif prec.precedence_kind == "if_else":
                why_text = (
                    f"Enabling '{prec.earlier_flag}' selects the mutually exclusive branch, "
                    f"preventing '{prec.later_flag}' ({prec.later_summary}) from executing in the same invocation."
                )
            else:
                why_text = (
                    f"Earlier branch '{prec.earlier_flag}' short-circuits the elif chain, "
                    f"preventing '{prec.later_flag}' ({prec.later_summary}) from executing when both are enabled."
                )
            prec_details: dict[str, Any] = {
                "precedence_kind": prec.precedence_kind,
                "suppression_kind": prec.suppression_kind,
                "confidence": prec.confidence,
                "confidence_limitation": prec.confidence_limitation,
                "earlier_flag": prec.earlier_flag,
                "later_flag": prec.later_flag,
                "earlier_line": prec.earlier_line,
                "later_line": prec.later_line,
                "suppressed_when": {
                    prec.earlier_flag: prec.earlier_state,
                    prec.later_flag: prec.later_state,
                },
                "earlier_operation": prec.earlier_summary,
                "suppressed_operation": prec.later_summary,
                "shared_targets": list(prec.shared_targets),
                "why_it_matters": why_text,
            }
            if prec.required_outer_flags:
                prec_details["outer_guards"] = {
                    f: st for f, st in prec.required_outer_flags
                }
            evidence.append(
                RiskEvidence(
                    evidence_id=next_evidence_id(),
                    signal_type="CONDITIONAL_PRECEDENCE",
                    severity=severity,
                    points=prec_pts,
                    file_path=fn_facts.file_name,
                    function_name=fn_facts.function_name,
                    line_number=prec.later_line,
                    symbol=",".join(prec.shared_targets) if prec.shared_targets else fn_facts.function_name,
                    involved_flags=[prec.earlier_flag, prec.later_flag],
                    graph_path=[f"flag:{prec.earlier_flag}", fn_id, f"flag:{prec.later_flag}"],
                    summary=prec.reason,
                    details=prec_details,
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
        pos_guard_flag_map=pos_guard_flag_map,
        neg_guard_flag_map=neg_guard_flag_map,
        third_flag_observations=third_flag_observations,
        uncertain_observations=uncertain_observations,
        caller_guard_contexts=caller_guard_contexts,
    )
    evidence.extend(exc_evidences)

    # Also detect OR-branch / uncertain notes across reachable facts
    for fn_id in sorted(reach_a | reach_b):
        facts = function_facts.get(fn_id)
        if not facts:
            continue
        for ev in facts.symbol_events:
            if ev.condition_logic == "OR" and (flag_a in dict(ev.branch_context) or flag_b in dict(ev.branch_context)):
                or_logic_seen = True
            if ev.uncertain_conditions:
                uncertain_observations.extend(ev.uncertain_conditions)
        for exc in facts.exception_events:
            if exc.condition_logic == "OR" and any(flag_a in dict(c) or flag_b in dict(c) for c in exc.condition_clauses):
                or_logic_seen = True
            if exc.uncertain_conditions:
                uncertain_observations.extend(exc.uncertain_conditions)
        if facts.uncertain_orm_events:
            uncertain_observations.extend(facts.uncertain_orm_events)

    multi_flag_context: dict[str, Any] | None = None
    dedup_uncertain = tuple(dict.fromkeys(uncertain_observations))
    relevant_third_obs = [
        obs
        for obs in third_flag_observations
        if any(
            flag_a in clause and flag_b in clause
            for clause in obs.get("required_conditions", [])
        )
    ]
    if relevant_third_obs and s_state == 0 and s_exc == 0:
        relevant_third_obs.sort(
            key=lambda obs: (
                0 if obs.get("target") not in {"shared state read", "read operation", "write operation"} else 1,
                -max((len(c) for c in obs.get("required_conditions", [])), default=0),
                obs.get("line_number") or 0,
            )
        )
        first_obs = relevant_third_obs[0]
        extra_flags_map = dict(first_obs["additional_required_flags"])
        extra_desc = ", ".join(f"{k}={v}" for k, v in sorted(extra_flags_map.items()))
        multi_flag_context = {
            "interaction_scope": "conditional_third_flag",
            "requires_third_flag": True,
            "condition_logic": first_obs["condition_logic"],
            "required_conditions": first_obs["required_conditions"],
            "additional_required_flags": extra_flags_map,
            "positive_guards": first_obs["positive_guards"],
            "negative_guards": first_obs["negative_guards"],
            "uncertain_conditions": list(dedup_uncertain),
            "summary": (
                f"{flag_a} and {flag_b} alone are not sufficient; reaching {first_obs['target']} "
                f"additionally requires {extra_desc}."
            ),
        }
        evidence.append(
            RiskEvidence(
                evidence_id=next_evidence_id(),
                signal_type="MULTI_FLAG_GUARD",
                severity="LOW",
                points=0,
                file_path=first_obs["file_path"],
                function_name=first_obs["function_name"],
                line_number=first_obs["line_number"],
                symbol=first_obs.get("symbol"),
                involved_flags=sorted(first_obs["required_conditions"][0].keys())
                if first_obs["required_conditions"]
                else pair_flags,
                graph_path=[f"flag:{flag_a}", first_obs["fn_id"], f"flag:{flag_b}"],
                summary=multi_flag_context["summary"],
                details=dict(multi_flag_context),
            )
        )
    elif dedup_uncertain or or_logic_seen:
        has_orm_uncertainty = any(
            "ORM" in msg or "model identity" in msg or "AUTH_USER_MODEL" in msg
            for msg in dedup_uncertain
        )
        has_bool_uncertainty = any("Mixed OR" in msg or "boolean" in msg for msg in dedup_uncertain)
        has_dict_uncertainty = any(
            "dictionary" in msg.lower() and "identity" in msg.lower()
            for msg in dedup_uncertain
        )
        if has_orm_uncertainty and has_bool_uncertainty:
            uncertain_summary = (
                "Static analysis observed both mixed boolean/non-flag OR condition uncertainty "
                "and ORM model-identity uncertainty."
            )
        elif has_orm_uncertainty:
            uncertain_summary = "Static analysis observed ORM call(s) with uncertain model identity."
        elif has_dict_uncertainty and not has_bool_uncertainty:
            uncertain_summary = (
                "Matching dictionary key name(s) lack verified shared dictionary-object identity across paths."
            )
        elif dedup_uncertain:
            uncertain_summary = "Static analysis observed mixed boolean/non-flag OR condition uncertainty."
        else:
            uncertain_summary = "Observed flag conditions allow alternative execution via OR branches."
        multi_flag_context = {
            "interaction_scope": "uncertain_condition" if dedup_uncertain else "pairwise_or",
            "requires_third_flag": False,
            "condition_logic": "UNCERTAIN" if dedup_uncertain else "OR",
            "required_conditions": [],
            "additional_required_flags": {},
            "positive_guards": [],
            "negative_guards": [],
            "uncertain_conditions": list(dedup_uncertain),
            "summary": uncertain_summary,
        }

    risk_score = min(100, s_func + s_state + s_cond + s_exc)
    orm_only_state = bool(shared_symbols) and all(sym.startswith("orm:") for sym in shared_symbols)
    weak_unconditional_only = bool(state_evidences) and all(
        (ev.details or {}).get("access_pattern")
        in {"WRITE_READ_UNCONDITIONAL", "ORM_WRITE_READ_UNCONDITIONAL"}
        for ev in state_evidences
    )
    if (
        (orm_only_state or weak_unconditional_only)
        and s_exc == 0
        and risk_score >= HIGH_RISK_THRESHOLD
    ):
        risk_score = HIGH_RISK_THRESHOLD - 5
    risk_level = _classify_risk_level(risk_score)
    should_generate = risk_level in {"MEDIUM", "HIGH"}

    affected_fn_ids = set(meaningful_overlap)
    if primary_orchestrator and (s_state > 0 or s_exc > 0 or meaningful_overlap):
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
        multi_flag_context=multi_flag_context,
    )


@dataclass
class _OrchestratorIndex:
    """Request-scoped reverse-reachability index for shared-orchestrator pruning."""

    non_infra_function_ids: frozenset[str]
    sync_succs: dict[str, tuple[str, ...]]
    flag_direct_ancestors: dict[str, frozenset[str]]
    flag_reach_ancestors: dict[str, frozenset[str]]
    candidate_checks: int = 0
    bfs_edge_steps: int = 0


def _reverse_bfs_inclusive(
    seeds: set[str],
    sync_preds: dict[str, list[str]],
    valid_nodes: set[str],
) -> tuple[frozenset[str], int]:
    """Return every node reaching at least one seed over >= 0 sync edges plus BFS step count."""
    visited: set[str] = {s for s in seeds if s in valid_nodes}
    queue: deque[str] = deque(visited)
    steps = 0
    while queue:
        cur = queue.popleft()
        for pred in sync_preds.get(cur, ()):
            steps += 1
            if pred not in visited:
                visited.add(pred)
                queue.append(pred)
    return frozenset(visited), steps


def _build_orchestrator_index(
    sync_graph: nx.DiGraph,
    flag_order: list[str],
    flag_direct_fns: dict[str, set[str]],
    flag_reachable_fns: dict[str, set[str]],
    function_facts: dict[str, _FunctionFacts],
    *,
    infra_fn_ids: frozenset[str],
) -> _OrchestratorIndex:
    """Precompute per-flag ancestor sets over sync edges once per detect_risks run."""
    valid_nodes = set(sync_graph.nodes)
    sync_preds: dict[str, list[str]] = {}
    sync_succs_list: dict[str, list[str]] = {}
    for u, v in sync_graph.edges():
        sync_succs_list.setdefault(u, []).append(v)
        sync_preds.setdefault(v, []).append(u)
    sync_succs = {u: tuple(vs) for u, vs in sync_succs_list.items()}

    non_infra_function_ids = frozenset(
        node_id
        for node_id, attrs in sync_graph.nodes(data=True)
        if attrs.get("kind") == "function"
        and node_id not in infra_fn_ids
        and node_id in function_facts
    )
    flag_direct_ancestors: dict[str, frozenset[str]] = {}
    flag_reach_ancestors: dict[str, frozenset[str]] = {}
    steps = 0
    for flag in flag_order:
        d_anc, d_steps = _reverse_bfs_inclusive(
            flag_direct_fns.get(flag, set()), sync_preds, valid_nodes
        )
        r_anc, r_steps = _reverse_bfs_inclusive(
            flag_reachable_fns.get(flag, set()), sync_preds, valid_nodes
        )
        flag_direct_ancestors[flag] = d_anc
        flag_reach_ancestors[flag] = r_anc
        steps += d_steps + r_steps

    return _OrchestratorIndex(
        non_infra_function_ids=non_infra_function_ids,
        sync_succs=sync_succs,
        flag_direct_ancestors=flag_direct_ancestors,
        flag_reach_ancestors=flag_reach_ancestors,
        candidate_checks=0,
        bfs_edge_steps=steps,
    )


def _graph_descendants(
    graph: nx.DiGraph,
    start: str,
    descendants_cache: dict[str, frozenset[str]] | None = None,
) -> frozenset[str]:
    """Return cached reachable descendants without triggering NetworkX view __len__ scans."""
    if descendants_cache is not None:
        cached = descendants_cache.get(start)
        if cached is not None:
            return cached
    if start not in graph:
        result: frozenset[str] = frozenset()
    else:
        visited: set[str] = set()
        queue: deque[str] = deque([start])
        while queue:
            cur = queue.popleft()
            for nxt in graph.successors(cur):
                if nxt not in visited:
                    visited.add(nxt)
                    queue.append(nxt)
        result = frozenset(visited)
    if descendants_cache is not None:
        descendants_cache[start] = result
    return result


def _earliest_call_line_from_ancestors(
    facts: _FunctionFacts,
    reach_ancestors: frozenset[str],
) -> int | None:
    for line_no, callee in facts.call_order:
        if callee in reach_ancestors:
            return line_no
    return None


def _find_common_orchestrators(
    graph: nx.DiGraph,
    flag_a: str,
    flag_b: str,
    reach_a: set[str],
    reach_b: set[str],
    function_facts: dict[str, _FunctionFacts],
    descendants_cache: dict[str, frozenset[str]] | None = None,
    flag_direct_fns: dict[str, set[str]] | None = None,
    orchestrator_index: _OrchestratorIndex | None = None,
) -> list[tuple[str, tuple[str, str] | None]]:
    """Return callers that invoke both flag subgraphs, preferring direct orchestrators."""
    if descendants_cache is None:
        descendants_cache = {}
    direct_a = flag_direct_fns.get(flag_a, set()) if flag_direct_fns is not None else None
    direct_b = flag_direct_fns.get(flag_b, set()) if flag_direct_fns is not None else None
    candidates: list[tuple[int, str, tuple[str, str] | None]] = []

    if (
        orchestrator_index is not None
        and direct_a is not None
        and direct_b is not None
        and flag_a in orchestrator_index.flag_direct_ancestors
        and flag_b in orchestrator_index.flag_direct_ancestors
    ):
        direct_anc_a = orchestrator_index.flag_direct_ancestors[flag_a]
        direct_anc_b = orchestrator_index.flag_direct_ancestors[flag_b]
        reach_anc_a = orchestrator_index.flag_reach_ancestors[flag_a]
        reach_anc_b = orchestrator_index.flag_reach_ancestors[flag_b]
        pruned_nodes = (
            orchestrator_index.non_infra_function_ids & direct_anc_a & direct_anc_b
        )
        orchestrator_index.candidate_checks += len(pruned_nodes)
        for node_id in pruned_nodes:
            facts = function_facts[node_id]
            first_a_line = _earliest_call_line_from_ancestors(facts, reach_anc_a)
            if first_a_line is None:
                continue
            first_b_line = _earliest_call_line_from_ancestors(facts, reach_anc_b)
            if first_b_line is None:
                continue
            if node_id in direct_a and node_id in direct_b:
                succs = orchestrator_index.sync_succs.get(node_id, ())
                if (
                    not any(s in direct_anc_a for s in succs)
                    and not any(s in direct_anc_b for s in succs)
                    and _are_flags_mutually_exclusive_in_fn(facts, flag_a, flag_b)
                ):
                    continue
            direct_callees = {callee for _ln, callee in facts.call_order}
            is_direct = bool((direct_callees & reach_a) and (direct_callees & reach_b))
            file_attr = graph.nodes[node_id].get("file", "")
            is_test_file = "test" in file_attr
            rank = (0 if is_direct else 1) + (2 if is_test_file else 0)
            order = None
            if first_a_line != first_b_line:
                order = (
                    (flag_a, flag_b) if first_a_line < first_b_line else (flag_b, flag_a)
                )
            candidates.append((rank, node_id, order))

        candidates.sort(key=lambda item: (item[0], item[1]))
        return [(node_id, order) for _rank, node_id, order in candidates]

    for node_id, attrs in graph.nodes(data=True):
        if attrs.get("kind") != "function" or _is_infrastructure_function(graph, node_id):
            continue
        facts = function_facts.get(node_id)
        if not facts:
            continue
        first_a_line = _earliest_call_line(facts, reach_a, graph, descendants_cache)
        first_b_line = _earliest_call_line(facts, reach_b, graph, descendants_cache)
        if first_a_line is None or first_b_line is None:
            continue
        if direct_a is not None and direct_b is not None:
            node_desc = _graph_descendants(graph, node_id, descendants_cache)
            subtree = {node_id} | node_desc
            if direct_a.isdisjoint(subtree) or direct_b.isdisjoint(subtree):
                continue
            if (
                node_id in direct_a
                and node_id in direct_b
                and direct_a.isdisjoint(node_desc)
                and direct_b.isdisjoint(node_desc)
                and _are_flags_mutually_exclusive_in_fn(facts, flag_a, flag_b)
            ):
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


def _are_flags_mutually_exclusive_in_fn(
    facts: _FunctionFacts,
    flag_a: str,
    flag_b: str,
) -> bool:
    """True when active branches for flag_a=True and flag_b=True cannot both run in one invocation."""
    clauses = list(facts.flag_branch_clauses)
    for ev in facts.symbol_events:
        if ev.branch_context:
            clauses.append(ev.branch_context)
    for ce in facts.call_events:
        if ce.branch_context:
            clauses.append(ce.branch_context)
    for exc in facts.exception_events:
        for cl in exc.condition_clauses or ((exc.branch_context,) if exc.branch_context else ()):
            if cl:
                clauses.append(cl)
    if not clauses:
        return False

    mappings = [dict(c) for c in clauses]
    a_can_run_with_b = any(
        m.get(flag_a) is True and m.get(flag_b) is not False
        for m in mappings
    )
    b_can_run_with_a = any(
        m.get(flag_b) is True and m.get(flag_a) is not False
        for m in mappings
    )
    return not a_can_run_with_b or not b_can_run_with_a


def _earliest_call_line(
    facts: _FunctionFacts,
    target_set: set[str],
    graph: nx.DiGraph,
    descendants_cache: dict[str, frozenset[str]] | None = None,
) -> int | None:
    for line_no, callee in facts.call_order:
        if callee in target_set:
            return line_no
        # Check transitive reachability from callee
        descendants = _graph_descendants(graph, callee, descendants_cache)
        if not target_set.isdisjoint(descendants):
            return line_no
    return None


def _compute_caller_guard_contexts(
    graph: nx.DiGraph,
    flag_order: list[str],
    direct: dict[str, set[str]],
    reachable: dict[str, set[str]],
    function_facts: dict[str, _FunctionFacts],
    *,
    infra_fn_ids: frozenset[str] | None = None,
) -> dict[tuple[str, str], list[tuple[BranchContext, str | None, bool]]]:
    """Propagate per-flag caller guard contexts across statically resolved sync call edges."""
    infra_set = (
        infra_fn_ids
        if infra_fn_ids is not None
        else _index_infrastructure_functions(graph)
    )
    all_direct_fns = {fn_id for fns in direct.values() for fn_id in fns}
    contexts: dict[tuple[str, str], list[tuple[BranchContext, str | None, bool]]] = {}

    for flag in flag_order:
        reach_set = reachable.get(flag, set())
        direct_set = direct.get(flag, set())
        if not direct_set:
            continue

        # Queue items: (fn_id, inherited_ctx, origin_call_site, has_caller_guard)
        seen_states: set[tuple[str, BranchContext, str | None, bool]] = set()
        queue: deque[tuple[str, BranchContext, str | None, bool]] = deque()
        for root_fn in sorted(direct_set):
            state = (root_fn, (), None, False)
            seen_states.add(state)
            queue.append(state)

        recorded: dict[str, list[tuple[BranchContext, str | None, bool]]] = {}
        while queue:
            cur_fn, cur_ctx, origin_site, has_guard = queue.popleft()
            if cur_fn not in direct_set:
                entries = recorded.setdefault(cur_fn, [])
                item = (cur_ctx, origin_site, has_guard)
                if item not in entries:
                    entries.append(item)

            facts = function_facts.get(cur_fn)
            if not facts or not facts.call_events:
                continue
            is_cur_direct = cur_fn in all_direct_fns
            for ce in facts.call_events:
                callee = ce.callee_id
                if callee not in reach_set or callee in infra_set:
                    continue
                ce_ctx = dict(ce.branch_context)
                if ce_ctx.get(flag) is False:
                    continue
                if is_cur_direct and ce_ctx and flag not in ce_ctx:
                    continue
                merged_ctx = _merge_branch_context(cur_ctx, list(ce.branch_context))
                if merged_ctx is None:
                    continue
                next_guard = has_guard or (dict(merged_ctx).get(flag) is True)
                next_origin = (
                    origin_site
                    if origin_site is not None
                    else (f"{cur_fn}#{ce.line_number}" if next_guard else None)
                )
                nxt_state = (callee, merged_ctx, next_origin, next_guard)
                if nxt_state not in seen_states:
                    seen_states.add(nxt_state)
                    queue.append(nxt_state)

        for fn_id, entries in recorded.items():
            contexts[(flag, fn_id)] = entries

    return contexts


def _split_container_suffix(cid: str) -> tuple[str, str]:
    idx = cid.find("[")
    if idx == -1:
        return cid, ""
    return cid[:idx], cid[idx:]


MAX_RETURN_CONTAINER_DEPTH = 3


class _DictContainerResolver:
    """Resolve dictionary container provenance across caller->callee and bounded multi-hop return chains."""

    def __init__(self, function_facts: dict[str, _FunctionFacts]) -> None:
        self.function_facts = function_facts
        self._incoming_params: dict[tuple[str, int, str], list[tuple[str, str]]] = {}
        self._origin_cache: dict[tuple[str, str], frozenset[tuple[str, str]]] = {}
        for facts in function_facts.values():
            for ce in (*facts.call_events, *facts.async_call_events):
                if not ce.arg_containers:
                    continue
                callee_facts = function_facts.get(ce.callee_id)
                if callee_facts is None:
                    continue
                for pos_idx, kw_name, ckind, cid in ce.arg_containers:
                    if pos_idx is not None and 0 <= pos_idx < len(callee_facts.param_names):
                        pname = callee_facts.param_names[pos_idx]
                        self._incoming_params.setdefault(
                            (ce.callee_id, pos_idx, pname), []
                        ).append((ckind, cid))
                    elif kw_name is not None:
                        if kw_name in callee_facts.param_names:
                            idx = callee_facts.param_names.index(kw_name)
                            self._incoming_params.setdefault(
                                (ce.callee_id, idx, kw_name), []
                            ).append((ckind, cid))
                        elif kw_name in callee_facts.kwonly_names:
                            self._incoming_params.setdefault(
                                (ce.callee_id, -1, kw_name), []
                            ).append((ckind, cid))

    def _resolve_with_suffix(
        self,
        kind: str,
        cid: str,
        suffix: str,
        visiting: frozenset[tuple[str, str]],
        *,
        depth: int = 0,
        max_depth: int = MAX_RETURN_CONTAINER_DEPTH,
    ) -> frozenset[tuple[str, str]]:
        base_origins = self.resolve_origins(kind, cid, visiting, depth=depth, max_depth=max_depth)
        if not suffix:
            return base_origins
        return frozenset((ok, f"{ocid}{suffix}") for ok, ocid in base_origins)

    def resolve_origins(
        self,
        kind: str,
        cid: str,
        visiting: frozenset[tuple[str, str]] = frozenset(),
        *,
        depth: int = 0,
        max_depth: int = MAX_RETURN_CONTAINER_DEPTH,
    ) -> frozenset[tuple[str, str]]:
        if not kind:
            return frozenset()
        cache_key = (kind, cid)
        if depth == 0 and not visiting and cache_key in self._origin_cache:
            return self._origin_cache[cache_key]
        if cache_key in visiting:
            return frozenset({cache_key})

        next_visiting = visiting | {cache_key}
        base_cid, suffix = _split_container_suffix(cid)

        if kind in {"mod_var", "self_attr", "local_dict", "return_val", "unknown"}:
            out: frozenset[tuple[str, str]] = frozenset({(kind, f"{base_cid}{suffix}")})
        elif kind == "return_call":
            resolved: set[tuple[str, str]] = {("return_call", f"{base_cid}{suffix}")}
            parts = base_cid.split("|", 3)
            if depth < max_depth and len(parts) == 4:
                _tag, caller_id, ln_str, callee_id = parts
                callee_facts = self.function_facts.get(callee_id)
                if callee_facts is not None:
                    for rk, rcid in callee_facts.returned_dict_containers:
                        rbase, rsuf = _split_container_suffix(rcid)
                        full_suf = f"{rsuf}{suffix}"
                        if rk in {"mod_var", "self_attr", "return_call", "return_val", "local_dict"}:
                            resolved.update(
                                self._resolve_with_suffix(
                                    rk,
                                    rbase,
                                    full_suf,
                                    next_visiting,
                                    depth=depth + 1,
                                    max_depth=max_depth,
                                )
                            )
                        elif rk == "param":
                            ret_parts = rbase.split("|", 3)
                            caller_facts = self.function_facts.get(caller_id)
                            if (
                                len(ret_parts) == 4
                                and caller_facts is not None
                                and ret_parts[2].lstrip("-").isdigit()
                                and ln_str.isdigit()
                            ):
                                target_pos = int(ret_parts[2])
                                target_name = ret_parts[3]
                                call_ln = int(ln_str)
                                for ce in (*caller_facts.call_events, *caller_facts.async_call_events):
                                    if ce.callee_id == callee_id and ce.line_number == call_ln:
                                        for pos_idx, kw_name, akind, acid in ce.arg_containers:
                                            if pos_idx == target_pos or kw_name == target_name:
                                                resolved.update(
                                                    self._resolve_with_suffix(
                                                        akind,
                                                        acid,
                                                        full_suf,
                                                        next_visiting,
                                                        depth=depth + 1,
                                                        max_depth=max_depth,
                                                    )
                                                )
            out = frozenset(resolved)
        elif kind == "param":
            parts = base_cid.split("|", 3)
            if depth < max_depth and len(parts) == 4 and parts[2].lstrip("-").isdigit():
                fn_id = parts[1]
                pos = int(parts[2])
                pname = parts[3]
                binders = self._incoming_params.get((fn_id, pos, pname), [])
                if binders:
                    resolved = set()
                    for bkind, bcid in binders:
                        resolved.update(
                            self._resolve_with_suffix(
                                bkind,
                                bcid,
                                suffix,
                                next_visiting,
                                depth=depth + 1,
                                max_depth=max_depth,
                            )
                        )
                    out = frozenset(resolved) if resolved else frozenset({cache_key})
                else:
                    out = frozenset({cache_key})
            else:
                out = frozenset({cache_key})
        else:
            out = frozenset({cache_key})

        if depth == 0 and not visiting:
            self._origin_cache[cache_key] = out
        return out

    def events_compatible(
        self,
        ea: _SymbolEvent,
        eb: _SymbolEvent,
    ) -> bool:
        if not (ea.is_dict_key and eb.is_dict_key):
            return True
        if not ea.container_kind or not eb.container_kind:
            return False
        oa = self.resolve_origins(ea.container_kind, ea.container_id)
        ob = self.resolve_origins(eb.container_kind, eb.container_id)
        if oa & ob:
            return True
        return False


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
    unresolved_scopes: set[str] | None = None,
    pos_guard_flag_map: dict[str, tuple[str, bool]] | None = None,
    neg_guard_flag_map: dict[str, tuple[str, bool]] | None = None,
    third_flag_observations: list[dict[str, Any]] | None = None,
    caller_guard_contexts: dict[tuple[str, str], list[tuple[BranchContext, str | None, bool]]] | None = None,
    dict_container_resolver: _DictContainerResolver | None = None,
    uncertain_observations: list[str] | None = None,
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
    unverified_dict_symbols: set[str] = set()
    resolver = dict_container_resolver or _DictContainerResolver(function_facts)

    for sym in candidate_symbols:
        events_a = _collect_symbol_events(
            sym,
            reach_a,
            function_facts,
            flag_a,
            flag_b,
            all_direct_fns,
            caller_guard_contexts=caller_guard_contexts,
        )
        events_b = _collect_symbol_events(
            sym,
            reach_b,
            function_facts,
            flag_b,
            flag_a,
            all_direct_fns,
            caller_guard_contexts=caller_guard_contexts,
        )
        if not events_a or not events_b:
            continue

        classification = _classify_symbol_conflict(
            flag_a,
            flag_b,
            events_a,
            events_b,
            pos_guard_flag_map=pos_guard_flag_map,
            neg_guard_flag_map=neg_guard_flag_map,
            function_facts=function_facts,
            third_flag_observations=third_flag_observations,
            dict_container_resolver=resolver,
            unverified_dict_symbols=unverified_dict_symbols,
        )
        if classification is None:
            continue

        pattern, pts, severity, anchor_fn_id, anchor_event, summary = classification
        total_pts += pts
        conflicting_symbols.append(sym)
        anchor_facts = function_facts.get(anchor_fn_id)
        if anchor_facts is not None:
            anchor_file = anchor_facts.file_name
            anchor_fn_name = anchor_facts.function_name
        else:
            if unresolved_scopes is not None:
                unresolved_scopes.add(anchor_fn_id)
            node_attrs = graph.nodes.get(anchor_fn_id, {})
            anchor_file = node_attrs.get("file", "")
            anchor_fn_name = node_attrs.get("label", anchor_fn_id)
        ev_details: dict[str, Any] = {"access_pattern": pattern, "symbol": sym}
        if "@" in anchor_event.event_id:
            ev_details["caller_guarded"] = True
            ev_details["caller_guard_site"] = anchor_event.event_id.split("@", 1)[1]
        if sym.startswith("orm:") or getattr(anchor_event, "is_orm", False):
            ev_details.update(
                {
                    "database_layer": "django_orm",
                    "model": sym.removeprefix("orm:"),
                    "orm_operation": anchor_event.orm_operation,
                    "row_level_certainty": "unresolved_static",
                    "transaction_order_guaranteed": False,
                }
            )
        evidences.append(
            RiskEvidence(
                evidence_id=next_evidence_id(),
                signal_type="SHARED_STATE",
                severity=severity,
                points=pts,
                file_path=anchor_file,
                function_name=anchor_fn_name,
                line_number=anchor_event.line_number,
                symbol=sym,
                involved_flags=[flag_a, flag_b],
                graph_path=_build_symbol_graph_path(
                    graph, flag_a, flag_b, events_a[0][0], events_b[0][0]
                ),
                summary=summary,
                details=ev_details,
            )
        )

    if unverified_dict_symbols and uncertain_observations is not None:
        keys_text = ", ".join(sorted(unverified_dict_symbols))
        uncertain_observations.append(
            f"Dictionary key name(s) ({keys_text}) match across flag branches, "
            "but static container identity could not link them to the same dictionary object "
            "(excluded from confirmed shared state)."
        )

    return min(35, total_pts), conflicting_symbols, evidences


def _fn_suppressed_under_other(
    facts: _FunctionFacts,
    target_flag: str,
    other_flag: str,
) -> bool:
    """True when target_flag=True inside facts is strictly suppressed whenever other_flag=True."""
    has_suppression = any(
        prec.earlier_flag == other_flag
        and prec.earlier_state is True
        and prec.later_flag == target_flag
        and prec.later_state is True
        for prec in facts.precedence_events
    )
    if not has_suppression:
        return False
    for ev in facts.symbol_events:
        ctx = dict(ev.branch_context)
        if ctx.get(target_flag) is True and ctx.get(other_flag) is not False:
            return False
    for ce in facts.call_events:
        ctx = dict(ce.branch_context)
        if ctx.get(target_flag) is True and ctx.get(other_flag) is not False:
            return False
    for exc in facts.exception_events:
        for clause in exc.condition_clauses or ((exc.branch_context,) if exc.branch_context else ()):
            ctx = dict(clause)
            if ctx.get(target_flag) is True and ctx.get(other_flag) is not False:
                return False
    return True


def _collect_symbol_events(
    symbol: str,
    fn_ids: set[str],
    function_facts: dict[str, _FunctionFacts],
    target_flag: str,
    other_flag: str,
    all_direct_fns: set[str],
    caller_guard_contexts: dict[tuple[str, str], list[tuple[BranchContext, str | None, bool]]] | None = None,
) -> list[tuple[str, _SymbolEvent]]:
    collected: list[tuple[str, _SymbolEvent]] = []
    for fn_id in sorted(fn_ids):
        facts = function_facts.get(fn_id)
        if not facts:
            continue
        is_direct_fn = fn_id in all_direct_fns
        suppressed_prologue = is_direct_fn and _fn_suppressed_under_other(
            facts, target_flag, other_flag
        )
        caller_entries = (
            caller_guard_contexts.get((target_flag, fn_id))
            if caller_guard_contexts is not None
            else None
        )
        for ev in facts.symbol_events:
            if ev.symbol != symbol:
                continue
            if suppressed_prologue and not ev.branch_context:
                continue
            if not caller_entries:
                ctx = dict(ev.branch_context)
                # In a function that directly checks flags, events inside an unrelated flag's branch
                # (i.e. neither unconditional nor mentioning target_flag) do not belong to target_flag.
                if is_direct_fn and ctx and target_flag not in ctx:
                    continue
                collected.append((fn_id, ev))
                continue

            for guard_ctx, origin_site, has_guard in caller_entries:
                if not has_guard:
                    ctx = dict(ev.branch_context)
                    if is_direct_fn and ctx and target_flag not in ctx:
                        continue
                    collected.append((fn_id, ev))
                    continue

                eff_ctx = _merge_branch_context(guard_ctx, list(ev.branch_context))
                if eff_ctx is None:
                    continue
                base_clauses = (
                    ev.condition_clauses
                    if ev.condition_clauses
                    else ((ev.branch_context,) if ev.branch_context else ((),))
                )
                eff_clauses = _and_dnf((guard_ctx,), base_clauses)
                if not eff_clauses:
                    continue
                eff_logic = _classify_clauses_logic(
                    eff_clauses, ev.condition_logic, ev.uncertain_conditions
                )
                site_suffix = f"@{origin_site}" if origin_site else ""
                collected.append(
                    (
                        fn_id,
                        _SymbolEvent(
                            symbol=ev.symbol,
                            mode=ev.mode,
                            line_number=ev.line_number,
                            flag_name=ev.flag_name or target_flag,
                            flag_state=True if ev.flag_state is None else ev.flag_state,
                            value_kind=ev.value_kind,
                            branch_context=eff_ctx,
                            event_id=f"{ev.event_id}{site_suffix}",
                            controlling_flag=ev.controlling_flag or target_flag,
                            condition_clauses=eff_clauses,
                            condition_logic=eff_logic,
                            positive_guard_symbols=ev.positive_guard_symbols,
                            negative_guard_symbols=ev.negative_guard_symbols,
                            uncertain_conditions=ev.uncertain_conditions,
                            orm_operation=ev.orm_operation,
                            is_orm=ev.is_orm,
                            is_dict_key=ev.is_dict_key,
                            container_kind=ev.container_kind,
                            container_id=ev.container_id,
                        ),
                    )
                )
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


def _record_third_flag_obs(
    target_obs: list[dict[str, Any]] | None,
    fn_id: str,
    anchor_event: _SymbolEvent | _ExceptionEvent,
    target_label: str,
    symbol: str | None,
    extra_clauses: list[BranchContext],
    pair_flags: set[str],
    function_facts: dict[str, _FunctionFacts] | None,
) -> None:
    if target_obs is None or not extra_clauses:
        return
    facts = function_facts.get(fn_id) if function_facts else None
    rep = extra_clauses[0]
    additional = {f: st for f, st in rep if f not in pair_flags}
    logic = getattr(anchor_event, "condition_logic", "") or (
        "OR" if len(extra_clauses) > 1 else "AND"
    )
    if logic == "SINGLE":
        logic = "AND"
    target_obs.append(
        {
            "fn_id": fn_id,
            "file_path": facts.file_name if facts else "",
            "function_name": facts.function_name if facts else fn_id,
            "line_number": anchor_event.line_number,
            "symbol": symbol,
            "target": target_label,
            "condition_logic": logic,
            "required_conditions": [dict(c) for c in extra_clauses],
            "additional_required_flags": additional,
            "positive_guards": list(getattr(anchor_event, "positive_guard_symbols", ())),
            "negative_guards": list(getattr(anchor_event, "negative_guard_symbols", ())),
        }
    )


def _filter_pair_sufficient_events(
    events: list[tuple[str, _SymbolEvent]],
    expected_pair: dict[str, bool],
    pos_guard_flag_map: dict[str, tuple[str, bool]],
    neg_guard_flag_map: dict[str, tuple[str, bool]],
    third_flag_observations: list[dict[str, Any]] | None = None,
    function_facts: dict[str, _FunctionFacts] | None = None,
    target_label: str = "state access",
) -> list[tuple[str, _SymbolEvent]]:
    """Split events into pairwise-reachable vs blocked by a required 3rd flag."""
    sufficient: list[tuple[str, _SymbolEvent]] = []
    pair_keys = set(expected_pair.keys())
    for fn, ev in events:
        if not ev.branch_context and not ev.positive_guard_symbols and not ev.negative_guard_symbols:
            sufficient.append((fn, ev))
            continue
        clauses = _resolve_event_flag_clauses(ev, pos_guard_flag_map, neg_guard_flag_map)
        pw_clauses, extra_clauses = _compatible_clauses_for_pair(clauses, expected_pair)
        if extra_clauses and not pw_clauses:
            _record_third_flag_obs(
                third_flag_observations,
                fn,
                ev,
                target_label=target_label,
                symbol=ev.symbol,
                extra_clauses=extra_clauses,
                pair_flags=pair_keys,
                function_facts=function_facts,
            )
            continue
        sufficient.append((fn, ev))
    return sufficient


def _classify_symbol_conflict(
    flag_a: str,
    flag_b: str,
    events_a: list[tuple[str, _SymbolEvent]],
    events_b: list[tuple[str, _SymbolEvent]],
    pos_guard_flag_map: dict[str, tuple[str, bool]] | None = None,
    neg_guard_flag_map: dict[str, tuple[str, bool]] | None = None,
    function_facts: dict[str, _FunctionFacts] | None = None,
    third_flag_observations: list[dict[str, Any]] | None = None,
    dict_container_resolver: _DictContainerResolver | None = None,
    unverified_dict_symbols: set[str] | None = None,
) -> tuple[str, int, str, str, _SymbolEvent, str] | None:
    """Detect whether a shared symbol varies across flag branches and conflicts."""
    pos_guard_flag_map = pos_guard_flag_map or {}
    neg_guard_flag_map = neg_guard_flag_map or {}
    is_orm_symbol = any(
        ev.is_orm or ev.symbol.startswith("orm:")
        for _fn, ev in [*events_a, *events_b]
    )
    rejected_due_to_container = False

    def _is_container_compatible(ea: _SymbolEvent, eb: _SymbolEvent) -> bool:
        if dict_container_resolver is None:
            return True
        return dict_container_resolver.events_compatible(ea, eb)

    # Check both directions for CONDITIONAL_OMIT -> READ (non-ORM in-process state only)
    if not is_orm_symbol:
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
            raw_cons_reads = [
                (fn, e)
                for fn, e in evs_cons
                if e.mode == "READ"
                and dict(e.branch_context).get(f_prod) is not False
                and (
                    not e.branch_context
                    or _event_compatible_with_both_enabled(e, f_cons, f_prod, required_state=True)
                )
                and any(e.event_id != fw.event_id for _ffn, fw in false_writes)
            ]
            cons_reads = _filter_pair_sufficient_events(
                raw_cons_reads,
                {f_prod: True, f_cons: True},
                pos_guard_flag_map,
                neg_guard_flag_map,
                third_flag_observations=third_flag_observations,
                function_facts=function_facts,
                target_label="shared state read",
            )
            unsafe_cons_reads = [
                (fn, e)
                for fn, e in cons_reads
                if not e.is_defensive_check and e.symbol not in e.guarded_by
            ]
            if false_writes and unsafe_cons_reads:
                compat_omit_pairs = [
                    (ffn, fw, rfn, er)
                    for ffn, fw in false_writes
                    for rfn, er in unsafe_cons_reads
                    if fw.event_id != er.event_id and _is_container_compatible(fw, er)
                ]
                compat_omit_pairs = [
                    (ffn, fw, rfn, er)
                    for ffn, fw, rfn, er in compat_omit_pairs
                    if not any(_is_container_compatible(fw, tw) for _tfn, tw in true_writes)
                ]
                if compat_omit_pairs:
                    fn_id, anchor, _rfn, _er = compat_omit_pairs[0]
                    return (
                        "CONDITIONAL_OMIT -> READ_REQUIRED",
                        30,
                        "HIGH",
                        fn_id,
                        anchor,
                        (
                            f"When {f_prod} is enabled, setting '{anchor.symbol}' is skipped "
                            f"(only populated when {f_prod} is off), while {f_cons}'s path reads it without a defensive presence guard."
                        ),
                    )
                if not true_writes:
                    rejected_due_to_container = True

    # Check flag-dependent WRITE_WRITE (ignore identical physical AST write shared under nested conditions)
    raw_writes_a = [
        (fn, e)
        for fn, e in events_a
        if e.mode == "WRITE" and _event_compatible_with_both_enabled(e, flag_a, flag_b, True)
    ]
    raw_writes_b = [
        (fn, e)
        for fn, e in events_b
        if e.mode == "WRITE" and _event_compatible_with_both_enabled(e, flag_b, flag_a, True)
    ]
    true_writes_a = _filter_pair_sufficient_events(
        raw_writes_a,
        {flag_a: True, flag_b: True},
        pos_guard_flag_map,
        neg_guard_flag_map,
        third_flag_observations=third_flag_observations,
        function_facts=function_facts,
        target_label="write operation",
    )
    true_writes_b = _filter_pair_sufficient_events(
        raw_writes_b,
        {flag_a: True, flag_b: True},
        pos_guard_flag_map,
        neg_guard_flag_map,
        third_flag_observations=third_flag_observations,
        function_facts=function_facts,
        target_label="write operation",
    )
    raw_write_pairs = [
        (fn_a, ea, fn_b, eb)
        for fn_a, ea in true_writes_a
        for fn_b, eb in true_writes_b
        if (fn_a != fn_b) or not ea.event_id or not eb.event_id or (ea.event_id != eb.event_id)
    ]
    distinct_write_pairs = [
        (fn_a, ea, fn_b, eb)
        for fn_a, ea, fn_b, eb in raw_write_pairs
        if _is_container_compatible(ea, eb)
    ]
    if raw_write_pairs and not distinct_write_pairs:
        rejected_due_to_container = True
    if distinct_write_pairs:
        fn_id, anchor, _fn_b, eb = distinct_write_pairs[0]
        if is_orm_symbol:
            model_name = anchor.symbol.removeprefix("orm:")
            op_a = anchor.orm_operation or "write"
            op_b = eb.orm_operation or "write"
            return (
                "ORM_WRITE_WRITE",
                20,
                "MEDIUM",
                fn_id,
                anchor,
                (
                    f"Both {flag_a} ({op_a}) and {flag_b} ({op_b}) perform ORM writes on model "
                    f"'{model_name}'; static analysis cannot verify overlapping database rows or transaction order."
                ),
            )
        return (
            "WRITE_WRITE",
            25,
            "HIGH",
            fn_id,
            anchor,
            f"Both {flag_a} and {flag_b} execute separate writes to shared symbol '{anchor.symbol}' when enabled.",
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
        cond_reads = _filter_pair_sufficient_events(
            [
                (fn, e)
                for fn, e in r_evs
                if e.mode == "READ" and _event_compatible_with_both_enabled(e, f_reader, f_writer, True)
            ],
            {f_writer: True, f_reader: True},
            pos_guard_flag_map,
            neg_guard_flag_map,
            third_flag_observations=third_flag_observations,
            function_facts=function_facts,
            target_label="read operation",
        )
        # Exclude intra-block self-pairs where both write and read belong exclusively to one inner flag branch
        raw_distinct_cond_wr = [
            (fn_w, ew, fn_r, er)
            for fn_w, ew in cond_writes
            for fn_r, er in cond_reads
            if (ew.event_id != er.event_id or not ew.event_id)
            and not (
                fn_w == fn_r
                and ew.branch_context == er.branch_context
                and ew.controlling_flag == er.controlling_flag
                and ew.controlling_flag is not None
            )
        ]
        distinct_cond_wr = [
            (fn_w, ew, fn_r, er)
            for fn_w, ew, fn_r, er in raw_distinct_cond_wr
            if _is_container_compatible(ew, er)
        ]
        if raw_distinct_cond_wr and not distinct_cond_wr:
            rejected_due_to_container = True
        # If writer explicitly sets value to None (disable/clear) and every consumer read is guarded, skip warning.
        only_nulling_writes = bool(distinct_cond_wr) and all(
            ew.value_kind == "none" for _fnw, ew, _fnr, _er in distinct_cond_wr
        )
        writer_also_sets_none = any(
            e.mode == "WRITE" and e.value_kind == "none" and dict(e.branch_context).get(f_writer) is False
            for _fn, e in w_evs
        )
        all_reads_guarded = bool(distinct_cond_wr) and all(
            (er.is_defensive_check or er.symbol in er.guarded_by)
            for _fnw, _ew, _fnr, er in distinct_cond_wr
        )
        if distinct_cond_wr and not ((only_nulling_writes or writer_also_sets_none) and all_reads_guarded):
            fn_id, anchor, _fnr, er = distinct_cond_wr[0]
            if is_orm_symbol:
                model_name = anchor.symbol.removeprefix("orm:")
                w_op = anchor.orm_operation or "write"
                r_op = er.orm_operation or "read"
                return (
                    "ORM_WRITE_READ",
                    15,
                    "MEDIUM",
                    fn_id,
                    anchor,
                    (
                        f"{f_writer} executes an ORM write ({w_op}) on model '{model_name}' while "
                        f"{f_reader}'s enabled branch executes an ORM read ({r_op}); static analysis "
                        "cannot verify shared database rows or transaction order."
                    ),
                )
            return (
                "WRITE_READ",
                20,
                "MEDIUM",
                fn_id,
                anchor,
                f"{f_writer} mutates '{anchor.symbol}' while {f_reader}'s enabled branch reads it.",
            )
        uncond_reads = [
            (fn, e)
            for fn, e in r_evs
            if e.mode == "READ" and not e.branch_context
        ]
        raw_cross_fn_uncond_reads = [
            (fn_w, ew, fn_r, er)
            for fn_w, ew in cond_writes
            for fn_r, er in uncond_reads
            if fn_r != fn_w
        ]
        compat_uncond_pairs = [
            (fn_w, ew, fn_r, er)
            for fn_w, ew, fn_r, er in raw_cross_fn_uncond_reads
            if _is_container_compatible(ew, er)
        ]
        if raw_cross_fn_uncond_reads and not compat_uncond_pairs:
            rejected_due_to_container = True
        if compat_uncond_pairs:
            fn_id, anchor, _fn_r, er = compat_uncond_pairs[0]
            if is_orm_symbol:
                model_name = anchor.symbol.removeprefix("orm:")
                w_op = anchor.orm_operation or "write"
                r_op = er.orm_operation or "read"
                return (
                    "ORM_WRITE_READ_UNCONDITIONAL",
                    8,
                    "LOW",
                    fn_id,
                    anchor,
                    (
                        f"{f_writer} performs an ORM write ({w_op}) on model '{model_name}', while "
                        f"{f_reader}'s reachable function queries it unconditionally ({r_op})."
                    ),
                )
            return (
                "WRITE_READ_UNCONDITIONAL",
                10,
                "LOW",
                fn_id,
                anchor,
                f"{f_writer} mutates '{anchor.symbol}', which is read unconditionally in {f_reader}'s function.",
            )

    if rejected_due_to_container and unverified_dict_symbols is not None:
        sample_ev = events_a[0][1] if events_a else events_b[0][1]
        unverified_dict_symbols.add(sample_ev.symbol)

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
    pos_guard_flag_map: dict[str, tuple[str, bool]] | None = None,
    neg_guard_flag_map: dict[str, tuple[str, bool]] | None = None,
    third_flag_observations: list[dict[str, Any]] | None = None,
    uncertain_observations: list[str] | None = None,
    caller_guard_contexts: dict[tuple[str, str], list[tuple[BranchContext, str | None, bool]]] | None = None,
) -> tuple[int, list[str], list[RiskEvidence]]:
    total_pts = 0
    labels: list[str] = []
    evidences: list[RiskEvidence] = []
    pos_guard_flag_map = pos_guard_flag_map or {}
    neg_guard_flag_map = neg_guard_flag_map or {}
    all_direct_fns = {fn_id for fns in flag_direct_fns.values() for fn_id in fns}
    seen_exc_keys: set[tuple[str, int, str]] = set()

    for flag_owner, other_flag, fn_ids in (
        (flag_a, flag_b, reach_a),
        (flag_b, flag_a, reach_b),
    ):
        for fn_id in sorted(fn_ids):
            facts = function_facts.get(fn_id)
            if not facts:
                continue
            is_direct_fn = fn_id in all_direct_fns
            caller_entries = (
                caller_guard_contexts.get((flag_owner, fn_id))
                if caller_guard_contexts is not None
                else None
            )
            guarded_caller_clauses: tuple[BranchContext, ...] = (
                tuple(dict.fromkeys(g_ctx for g_ctx, _os, has_g in caller_entries if has_g and g_ctx))
                if caller_entries
                else ()
            )
            has_unguarded_entry = bool(
                not caller_entries or any(not has_g for _g, _os, has_g in caller_entries)
            )
            for exc in facts.exception_events:
                if exc.uncertain_conditions and uncertain_observations is not None:
                    uncertain_observations.extend(exc.uncertain_conditions)
                base_clauses = (
                    exc.condition_clauses
                    if exc.condition_clauses
                    else ((exc.branch_context,) if exc.branch_context else ((),))
                )
                raw_eff_clauses = _resolve_event_flag_clauses(
                    exc, pos_guard_flag_map, neg_guard_flag_map
                )
                if guarded_caller_clauses:
                    inherited = _and_dnf(guarded_caller_clauses, raw_eff_clauses)
                    if has_unguarded_entry:
                        eff_clauses = tuple(dict.fromkeys([*raw_eff_clauses, *inherited]))
                    else:
                        eff_clauses = inherited or raw_eff_clauses
                else:
                    eff_clauses = raw_eff_clauses
                # Filter out clauses incompatible with BOTH enabled or irrelevant in direct fns
                relevant_clauses: list[BranchContext] = []
                for clause in eff_clauses:
                    ctx = dict(clause)
                    if ctx.get(flag_owner) is False or ctx.get(other_flag) is False:
                        continue
                    if ctx:
                        if flag_owner not in ctx and (is_direct_fn or other_flag not in ctx):
                            continue
                    relevant_clauses.append(clause)
                if base_clauses != ((),) and not relevant_clauses:
                    continue
                if not relevant_clauses and base_clauses == ((),):
                    relevant_clauses = [()]

                pw_clauses, extra_clauses = _compatible_clauses_for_pair(
                    tuple(relevant_clauses),
                    {flag_owner: True, other_flag: True},
                )
                # If every compatible clause requires a third flag outside the pair, defer to multi-flag guard!
                if extra_clauses and not pw_clauses:
                    _record_third_flag_obs(
                        third_flag_observations,
                        fn_id,
                        exc,
                        target_label=exc.label,
                        symbol=exc.exception_type,
                        extra_clauses=extra_clauses,
                        pair_flags={flag_a, flag_b},
                        function_facts=function_facts,
                    )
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

                dedup_key = (fn_id, exc.line_number, exc.label)
                if dedup_key in seen_exc_keys:
                    continue
                seen_exc_keys.add(dedup_key)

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
                            "condition_logic": exc.condition_logic or "SINGLE",
                            "positive_guards": list(exc.positive_guard_symbols),
                            "negative_guards": list(exc.negative_guard_symbols),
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
