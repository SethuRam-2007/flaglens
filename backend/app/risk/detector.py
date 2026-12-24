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
    _class_aliases,
    _classify_method_kind,
    _function_aliases,
    _index_classes,
    _index_functions,
    _method_receiver,
    _module_aliases,
    build_graph,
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
    precedence_events: list[_PrecedenceEvent] = field(default_factory=list)
    async_call_events: list[_CallEvent] = field(default_factory=list)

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

    graph, source_graph_label = _load_or_build_graph(
        source_dir,
        graph_path,
        skip_syntax_errors=skip_syntax_errors,
        parsed_project=parsed_project,
        discovery_bundle=discovery_bundle,
        precomputed_graph=precomputed_graph,
    )
    parsed_files = parsed_project.parsed_files
    known_flags, flag_order = _extract_flags(
        source_dir,
        graph,
        skip_syntax_errors=skip_syntax_errors,
        discovery_bundle=discovery_bundle,
    )
    flag_aliases_by_file = _collect_flag_aliases(parsed_files, known_flags)
    function_facts = _analyze_functions(
        parsed_files,
        graph,
        known_flags,
        flag_aliases_by_file,
        discovery_bundle=discovery_bundle,
    )

    flag_direct_fns, flag_reachable_fns = _compute_flag_reachability(
        graph, flag_order, function_facts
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
    async_dispatch_map = (
        _compute_async_dispatch_map(
            graph, flag_order, flag_direct_fns, flag_reachable_fns, function_facts
        )
        if has_async_edges
        else {}
    )
    shared_var_index = _index_graph_shared_variables(graph)
    # Scoped strictly to this read-only graph traversal inside detect_risks.
    descendants_cache: dict[str, frozenset[str]] = {}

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
            async_dispatch_info=async_dispatch_map.get((flag_a, flag_b))
            or async_dispatch_map.get((flag_b, flag_a)),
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
) -> dict[tuple[str, str], _AsyncDispatchInfo]:
    """Identify pairs linked asynchronously via Celery `.delay()` / `.apply_async()` edges."""
    all_direct_fns = {fn_id for fns in direct.values() for fn_id in fns}
    async_downstream: dict[str, set[str]] = {flag: set() for flag in flag_order}
    async_parents: dict[str, dict[str, str]] = {flag: {} for flag in flag_order}

    for flag in flag_order:
        seeds: deque[str] = deque()
        visited_async: set[str] = set()
        for src_fn in sorted(reachable.get(flag, set())):
            facts = function_facts.get(src_fn)
            allowed_async = _allowed_async_targets_for_flag(
                facts, flag, src_fn in all_direct_fns
            )
            for _src, nxt, attrs in graph.out_edges(src_fn, data=True):
                if attrs.get("relation") != "dispatches_async":
                    continue
                if allowed_async is not None and nxt not in allowed_async:
                    continue
                if _is_infrastructure_function(graph, nxt) or nxt in visited_async:
                    continue
                visited_async.add(nxt)
                async_parents[flag][nxt] = src_fn
                seeds.append(nxt)

        while seeds:
            cur = seeds.popleft()
            async_downstream[flag].add(cur)
            for _src, nxt, attrs in graph.out_edges(cur, data=True):
                if attrs.get("relation") not in {"calls", "dispatches_async"}:
                    continue
                if _is_infrastructure_function(graph, nxt) or nxt in visited_async:
                    continue
                visited_async.add(nxt)
                async_parents[flag][nxt] = cur
                seeds.append(nxt)

    def _fn_display(fn_id: str) -> str:
        attrs = graph.nodes.get(fn_id, {})
        file_name = attrs.get("file", "")
        label = attrs.get("label", fn_id)
        return f"{file_name}:{label}" if file_name else label

    def _dispatch_line(dispatcher_id: str, target_id: str) -> int | None:
        facts = function_facts.get(dispatcher_id)
        if not facts:
            return None
        for ce in facts.async_call_events:
            if ce.callee_id == target_id:
                return ce.line_number
        return None

    # Precompute mixed sync+async descendants for shared unflagged dispatchers.
    fn_mixed_descendants: dict[str, set[str]] = {}
    for node_id, attrs in graph.nodes(data=True):
        if attrs.get("kind") != "function" or _is_infrastructure_function(graph, node_id):
            continue
        has_async_out = any(
            eattrs.get("relation") == "dispatches_async"
            for _, _, eattrs in graph.out_edges(node_id, data=True)
        )
        if not has_async_out:
            continue
        seen: set[str] = set()
        q: deque[str] = deque([node_id])
        while q:
            cur = q.popleft()
            for _s, nxt, eattrs in graph.out_edges(cur, data=True):
                if eattrs.get("relation") not in {"calls", "dispatches_async"}:
                    continue
                if nxt not in seen and not _is_infrastructure_function(graph, nxt):
                    seen.add(nxt)
                    q.append(nxt)
        if seen:
            fn_mixed_descendants[node_id] = seen

    pair_links: dict[tuple[str, str], _AsyncDispatchInfo] = {}
    for flag_a, flag_b in combinations(flag_order, 2):
        reach_a = reachable.get(flag_a, set())
        reach_b = reachable.get(flag_b, set())
        if reach_a & reach_b:
            continue

        a_to_b = sorted(async_downstream[flag_a] & (reach_b | async_downstream[flag_b]))
        b_to_a = sorted(async_downstream[flag_b] & (reach_a | async_downstream[flag_a]))

        if a_to_b or b_to_a:
            if a_to_b:
                src_flag, dst_flag = flag_a, flag_b
                target_fn = a_to_b[0]
                dispatcher_fn = async_parents[flag_a].get(target_fn, target_fn)
                matched = a_to_b
            else:
                src_flag, dst_flag = flag_b, flag_a
                target_fn = b_to_a[0]
                dispatcher_fn = async_parents[flag_b].get(target_fn, target_fn)
                matched = b_to_a

            disp_attrs = graph.nodes.get(dispatcher_fn, {})
            path = [f"flag:{src_flag}", dispatcher_fn]
            if target_fn != dispatcher_fn:
                path.append(target_fn)
            path.append(f"flag:{dst_flag}")

            pair_links[(flag_a, flag_b)] = _AsyncDispatchInfo(
                file_path=disp_attrs.get("file", ""),
                function_name=disp_attrs.get("label", dispatcher_fn),
                line_number=_dispatch_line(dispatcher_fn, target_fn),
                symbol=disp_attrs.get("label", dispatcher_fn),
                graph_path=path,
                summary=(
                    f"Asynchronous Celery task dispatch connects {src_flag} to {dst_flag} via "
                    f"'{_fn_display(dispatcher_fn)}' -> '{_fn_display(target_fn)}' "
                    f"(execution order and cross-process shared state are not guaranteed)."
                ),
                details={
                    "relationship": "async_task_dispatch",
                    "async_dispatch": True,
                    "ordered_flags": None,
                    "execution_order_guaranteed": False,
                    "dispatchers": [dispatcher_fn],
                    "targets": matched,
                },
                affected_fn_ids=frozenset({dispatcher_fn, *matched}),
            )
            continue

        # Check unflagged / upstream shared dispatchers (e.g., orchestrator calling task_a.delay() and task_b.delay()).
        combined_a = reach_a | async_downstream[flag_a]
        combined_b = reach_b | async_downstream[flag_b]
        shared_dispatchers = sorted(
            node_id
            for node_id, desc in fn_mixed_descendants.items()
            if (desc & combined_a) and (desc & combined_b)
        )
        if shared_dispatchers:
            disp_id = shared_dispatchers[0]
            disp_attrs = graph.nodes.get(disp_id, {})
            disp_facts = function_facts.get(disp_id)
            first_line = (
                disp_facts.async_call_events[0].line_number
                if disp_facts and disp_facts.async_call_events
                else None
            )
            pair_links[(flag_a, flag_b)] = _AsyncDispatchInfo(
                file_path=disp_attrs.get("file", ""),
                function_name=disp_attrs.get("label", disp_id),
                line_number=first_line,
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
                    "dispatchers": shared_dispatchers,
                },
                affected_fn_ids=frozenset({disp_id}),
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


def _analyze_functions(
    parsed_files: list[tuple[str, ast.Module]] | tuple[tuple[str, ast.Module], ...],
    graph: nx.DiGraph,
    known_flags: set[str],
    flag_aliases_by_file: dict[str, dict[str, str]],
    *,
    discovery_bundle: DiscoveryBundle | None = None,
) -> dict[str, _FunctionFacts]:
    module_names_by_file = {
        file_name: _module_level_names(tree) for file_name, tree in parsed_files
    }
    known_files = {file_name for file_name, _ in parsed_files}
    functions_by_file = _index_functions(parsed_files)
    classes_by_file = _index_classes(parsed_files)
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
    facts: dict[str, _FunctionFacts] = {}
    for file_name, tree in parsed_files:
        aliases = flag_aliases_by_file.get(file_name, {})
        waffle_bindings = (
            discovery_bundle.waffle_bindings_by_file[file_name]
            if discovery_bundle is not None
            and file_name in discovery_bundle.waffle_bindings_by_file
            else collect_waffle_bindings(tree)
        )
        feature_bindings = (
            discovery_bundle.feature_bindings_by_file[file_name]
            if discovery_bundle is not None
            and file_name in discovery_bundle.feature_bindings_by_file
            else collect_file_feature_bindings(file_name, tree, feature_registry)
        )
        module_names = module_names_by_file.get(file_name, set())
        fn_aliases = _function_aliases(tree, file_name, known_files, functions_by_file)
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
                waffle_bindings=waffle_bindings,
                feature_bindings=feature_bindings,
                feature_registry=feature_registry,
                async_target_ids=async_target_ids_by_fn.get(fn_id, set()),
                function_aliases=fn_aliases,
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
            )
            mod_analyzer.analyze_statements(tree.body)
            facts[module_fn_id] = mod_analyzer.result()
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
        waffle_bindings: WaffleBindings | None = None,
        feature_bindings: FileFeatureBindings | None = None,
        feature_registry: FeatureRegistry | None = None,
        async_target_ids: set[str] | None = None,
        function_aliases: dict[str, tuple[str, str]] | None = None,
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
        self.waffle_bindings = waffle_bindings
        self.feature_bindings = feature_bindings
        self.feature_registry = feature_registry
        self.async_target_ids = async_target_ids or set()
        self.function_aliases = function_aliases or {}
        self._shadowed_names: set[str] = set()

        self.local_symbol_aliases: dict[str, str] = {}
        self.local_instance_types: dict[str, tuple[str, str]] = {}
        self._pending_local_reads: dict[str, tuple[str, int, BranchContext, BranchContext]] = {}
        self._local_read_uses: dict[str, list[tuple[int, BranchContext, BranchContext, bool]]] = {}
        self._processed_elif_ids: set[int] = set()
        self._event_seq: int = 0
        self.call_order: list[tuple[int, str]] = []
        self.call_events: list[_CallEvent] = []
        self.async_call_events: list[_CallEvent] = []
        self.symbol_events: list[_SymbolEvent] = []
        self.exception_events: list[_ExceptionEvent] = []
        self.precedence_events: list[_PrecedenceEvent] = []

    def analyze(self, fn_node: ast.FunctionDef | ast.AsyncFunctionDef) -> None:
        all_args = list(fn_node.args.posonlyargs) + list(fn_node.args.args) + list(fn_node.args.kwonlyargs)
        if fn_node.args.vararg is not None:
            all_args.append(fn_node.args.vararg)
        if fn_node.args.kwarg is not None:
            all_args.append(fn_node.args.kwarg)
        self._shadowed_names = {arg.arg for arg in all_args}
        for arg in all_args:
            if arg.annotation is not None:
                inferred = self._infer_class_ref(arg.annotation)
                if inferred is not None:
                    self.local_instance_types[arg.arg] = inferred
        self.analyze_statements(fn_node.body)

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
        )

    def _walk_block(
        self,
        statements: list[ast.stmt],
        branch_ctx: BranchContext,
        branch_path: BranchContext,
        guards: list[tuple[str, ...]],
        pos_guards: frozenset[str],
    ) -> None:
        current_ctx = branch_ctx
        current_path = branch_path
        current_pos_guards = pos_guards
        for stmt in statements:
            if isinstance(stmt, ast.If):
                flag_conds = self._extract_flag_conditions(stmt.test)
                if flag_conds:
                    if id(stmt) not in self._processed_elif_ids:
                        self._record_if_elif_precedence(stmt)
                    body_ctx = _merge_branch_context(current_ctx, flag_conds)
                    body_path = _merge_branch_path(current_path, flag_conds)
                    non_flag_guard_syms = self._extract_guard_symbols(
                        stmt.test, skip_flag_calls=True
                    )
                    pos_cond_syms = (
                        self._extract_positive_guard_symbols(stmt.test, skip_flag_calls=True)
                        if not _contains_raise(stmt.orelse)
                        else ()
                    )
                    if non_flag_guard_syms:
                        self._scan_expr(
                            stmt.test,
                            body_ctx if body_ctx is not None else current_ctx,
                            branch_path=body_path if body_path is not None else current_path,
                            pos_guards=current_pos_guards,
                            defensive_syms=set(pos_cond_syms),
                            skip_flag_calls=True,
                        )
                    body_guards = guards + ([non_flag_guard_syms] if non_flag_guard_syms else [])
                    body_pos_guards = current_pos_guards | set(pos_cond_syms)
                    if body_ctx is not None and body_path is not None:
                        self._walk_block(
                            stmt.body,
                            body_ctx,
                            body_path,
                            body_guards,
                            body_pos_guards,
                        )

                    if len(flag_conds) == 1 and not non_flag_guard_syms:
                        f_name, f_state = flag_conds[0]
                        else_ctx = _merge_branch_context(current_ctx, [(f_name, not f_state)])
                        else_path = _merge_branch_path(current_path, [(f_name, not f_state)])
                        if stmt.orelse:
                            if else_ctx is not None and else_path is not None:
                                self._walk_block(
                                    stmt.orelse,
                                    else_ctx,
                                    else_path,
                                    guards,
                                    current_pos_guards,
                                )
                        elif _always_exits(stmt.body) and else_ctx is not None and else_path is not None:
                            current_ctx = else_ctx
                            current_path = else_path
                    elif stmt.orelse:
                        self._walk_block(
                            stmt.orelse,
                            current_ctx,
                            current_path,
                            guards,
                            current_pos_guards,
                        )
                    continue

                guard_syms = self._extract_guard_symbols(stmt.test)
                pos_cond_syms = (
                    self._extract_positive_guard_symbols(stmt.test)
                    if not _contains_raise(stmt.orelse)
                    else ()
                )
                neg_early_syms = (
                    self._extract_negative_guard_symbols(stmt.test)
                    if _always_exits(stmt.body) and not _contains_raise(stmt.body) and not stmt.orelse
                    else ()
                )
                defensive_syms = set(pos_cond_syms) | set(neg_early_syms)
                self._scan_expr(
                    stmt.test,
                    current_ctx,
                    branch_path=current_path,
                    pos_guards=current_pos_guards,
                    defensive_syms=defensive_syms,
                )
                next_guards = guards + ([guard_syms] if guard_syms else [])
                body_pos_guards = current_pos_guards | set(pos_cond_syms)
                self._walk_block(stmt.body, current_ctx, current_path, next_guards, body_pos_guards)
                if stmt.orelse:
                    self._walk_block(
                        stmt.orelse, current_ctx, current_path, next_guards, current_pos_guards
                    )
                elif neg_early_syms:
                    current_pos_guards = current_pos_guards | set(neg_early_syms)
                continue

            if isinstance(stmt, ast.Raise):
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
                self._walk_block(stmt.body, current_ctx, current_path, guards, current_pos_guards)
                if stmt.orelse:
                    self._walk_block(
                        stmt.orelse, current_ctx, current_path, guards, current_pos_guards
                    )
                continue

            if isinstance(stmt, ast.While):
                self._scan_expr(
                    stmt.test, current_ctx, branch_path=current_path, pos_guards=current_pos_guards
                )
                self._walk_block(stmt.body, current_ctx, current_path, guards, current_pos_guards)
                continue

            if isinstance(stmt, ast.With):
                for item in stmt.items:
                    self._scan_expr(
                        item.context_expr,
                        current_ctx,
                        branch_path=current_path,
                        pos_guards=current_pos_guards,
                    )
                self._walk_block(stmt.body, current_ctx, current_path, guards, current_pos_guards)
                continue

            if isinstance(stmt, ast.Try):
                self._walk_block(stmt.body, current_ctx, current_path, guards, current_pos_guards)
                for handler in stmt.handlers:
                    self._walk_block(
                        handler.body, current_ctx, current_path, guards, current_pos_guards
                    )
                self._walk_block(stmt.orelse, current_ctx, current_path, guards, current_pos_guards)
                self._walk_block(
                    stmt.finalbody, current_ctx, current_path, guards, current_pos_guards
                )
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
            self._pending_local_reads[local_name] = (
                pure_symbol,
                stmt.lineno,
                branch_ctx,
                branch_path,
            )
            self._local_read_uses[local_name] = []
            return

        if value is not None:
            self._scan_value_expr(value, branch_ctx, branch_path=branch_path, pos_guards=pos_guards)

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
                        branch_path=branch_path,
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
                    self._emit_symbol_event(
                        symbol=key,
                        mode="WRITE",
                        line_number=stmt.lineno,
                        branch_ctx=branch_ctx,
                        value_kind=val_kind,
                        branch_path=branch_path,
                    )
                self._scan_expr(
                    target.value, branch_ctx, branch_path=branch_path, pos_guards=pos_guards
                )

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
                        branch_path=branch_path,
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
        self._scan_value_expr(
            stmt.value, branch_ctx, branch_path=branch_path, pos_guards=pos_guards
        )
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
                        branch_path=branch_path,
                    )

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
                    self._emit_symbol_event(
                        symbol=key,
                        mode="WRITE",
                        line_number=stmt.lineno,
                        branch_ctx=branch_ctx,
                        value_kind="none",
                        branch_path=branch_path,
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
                ):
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
                else:
                    async_target_id = self._resolve_async_target(sub.func)
                    if async_target_id:
                        self.async_call_events.append(
                            _CallEvent(
                                line_number=sub.lineno,
                                callee_id=async_target_id,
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
                        self._emit_read_event(
                            key, sub.lineno, branch_ctx, branch_path, pos_guards, def_syms
                        )
            elif isinstance(sub, ast.Attribute) and isinstance(sub.ctx, ast.Load):
                if id(sub) in call_func_ids:
                    continue
                attr_sym = self._resolve_attr_symbol(sub)
                if attr_sym:
                    self._emit_read_event(
                        attr_sym, sub.lineno, branch_ctx, branch_path, pos_guards, def_syms
                    )
            elif isinstance(sub, ast.Subscript) and isinstance(sub.ctx, ast.Load):
                key = _string_constant(sub.slice)
                if key:
                    self._emit_read_event(
                        key, sub.lineno, branch_ctx, branch_path, pos_guards, def_syms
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
        )

    def _flush_pending_local_read(self, local_name: str) -> None:
        pending = self._pending_local_reads.pop(local_name, None)
        uses = self._local_read_uses.pop(local_name, [])
        if pending is None or not uses:
            return
        symbol, def_lineno, def_ctx, def_path = pending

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
        branch_path: BranchContext = (),
        is_defensive_check: bool = False,
        guarded_by: tuple[str, ...] = (),
    ) -> None:
        self._event_seq += 1
        flag_name, flag_state = _primary_flag_pair(branch_ctx)
        effective_path = branch_path or branch_ctx
        self.symbol_events.append(
            _SymbolEvent(
                symbol=symbol,
                mode=mode,
                line_number=line_number,
                flag_name=flag_name,
                flag_state=flag_state,
                value_kind=value_kind,
                branch_context=branch_ctx,
                event_id=f"{self.function_id}#{self._event_seq}",
                controlling_flag=_controlling_flag_from_path(effective_path),
                is_defensive_check=is_defensive_check,
                guarded_by=guarded_by,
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
        req_flag = extract_request_feature_flag(test)
        if req_flag is not None:
            if req_flag in self.known_flags:
                return req_flag, True
            return None
        waffle_flag = extract_waffle_flag(
            test, self.waffle_bindings, shadowed=self._shadowed_names
        )
        if waffle_flag is not None:
            if waffle_flag in self.known_flags:
                return waffle_flag, True
            return None
        has_feat_flag = extract_project_has_feature_flag(
            test,
            self.feature_bindings,
            current_file=self.file_name,
            current_class=self.class_name,
            registry=self.feature_registry,
            shadowed=self._shadowed_names,
        )
        if has_feat_flag is not None:
            if has_feat_flag in self.known_flags:
                return has_feat_flag, True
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
        if isinstance(target_expr, ast.Attribute) and isinstance(target_expr.value, ast.Name):
            if target_expr.value.id in self._shadowed_names:
                return None
            owner_file = self.module_aliases.get(target_expr.value.id)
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

    def _record_if_elif_precedence(self, root_if: ast.If) -> None:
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
    unresolved_scopes: set[str] | None = None,
    descendants_cache: dict[str, frozenset[str]] | None = None,
    async_dispatch_info: _AsyncDispatchInfo | None = None,
) -> RiskInteraction:
    pair_flags = [flag_a, flag_b]
    pair_id = "+".join(sorted(pair_flags))

    reach_a = flag_reachable_fns.get(flag_a, set())
    reach_b = flag_reachable_fns.get(flag_b, set())
    direct_overlap = sorted(reach_a & reach_b)
    common_orchestrators = _find_common_orchestrators(
        graph,
        flag_a,
        flag_b,
        reach_a,
        reach_b,
        function_facts,
        descendants_cache=descendants_cache,
    )

    evidence: list[RiskEvidence] = []

    # 1. Shared Functions & Pipeline Coupling (max 20)
    s_func = 0
    if direct_overlap:
        resolved_overlap = [fn_id for fn_id in direct_overlap if fn_id in function_facts]
        if unresolved_scopes is not None:
            unresolved_scopes.update(fn_id for fn_id in direct_overlap if fn_id not in function_facts)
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
    if not direct_overlap and not common_orchestrators and async_dispatch_info is not None:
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
        unresolved_scopes=unresolved_scopes,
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
                    details={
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
                        "why_it_matters": (
                            f"Earlier branch '{prec.earlier_flag}' short-circuits the elif chain, "
                            f"preventing '{prec.later_flag}' ({prec.later_summary}) from executing when both are enabled."
                        ),
                    },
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
    descendants_cache: dict[str, frozenset[str]] | None = None,
) -> list[tuple[str, tuple[str, str] | None]]:
    """Return callers that invoke both flag subgraphs, preferring direct orchestrators."""
    if descendants_cache is None:
        descendants_cache = {}
    candidates: list[tuple[int, str, tuple[str, str] | None]] = []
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
    descendants_cache: dict[str, frozenset[str]] | None = None,
) -> int | None:
    for line_no, callee in facts.call_order:
        if callee in target_set:
            return line_no
        # Check transitive reachability from callee
        if descendants_cache is not None:
            descendants = descendants_cache.get(callee)
            if descendants is None:
                descendants = (
                    frozenset(nx.descendants(graph, callee))
                    if callee in graph
                    else frozenset()
                )
                descendants_cache[callee] = descendants
        else:
            descendants = nx.descendants(graph, callee) if callee in graph else ()
        if not target_set.isdisjoint(descendants):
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
    unresolved_scopes: set[str] | None = None,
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
            and any(e.event_id != fw.event_id for _ffn, fw in false_writes)
        ]
        unsafe_cons_reads = [
            (fn, e)
            for fn, e in cons_reads
            if not e.is_defensive_check and e.symbol not in e.guarded_by
        ]
        if false_writes and not true_writes and unsafe_cons_reads:
            fn_id, anchor = false_writes[0]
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

    # Check flag-dependent WRITE_WRITE (ignore identical physical AST write shared under nested conditions)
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
    distinct_write_pairs = [
        (fn_a, ea, fn_b, eb)
        for fn_a, ea in true_writes_a
        for fn_b, eb in true_writes_b
        if (fn_a != fn_b) or not ea.event_id or not eb.event_id or (ea.event_id != eb.event_id)
    ]
    if distinct_write_pairs:
        fn_id, anchor, _, _ = distinct_write_pairs[0]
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
        cond_reads = [
            (fn, e)
            for fn, e in r_evs
            if e.mode == "READ" and _event_compatible_with_both_enabled(e, f_reader, f_writer, True)
        ]
        # Exclude intra-block self-pairs where both write and read belong exclusively to one inner flag branch
        distinct_cond_wr = [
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
        # If writer explicitly sets value to None (disable/clear) and every consumer read is guarded, skip warning.
        only_nulling_writes = bool(distinct_cond_wr) and all(
            ew.value_kind == "none" for _fnw, ew, _fnr, _er in distinct_cond_wr
        )
        all_reads_guarded = bool(distinct_cond_wr) and all(
            (er.is_defensive_check or er.symbol in er.guarded_by)
            for _fnw, _ew, _fnr, er in distinct_cond_wr
        )
        if distinct_cond_wr and not (only_nulling_writes and all_reads_guarded):
            fn_id, anchor, _, _ = distinct_cond_wr[0]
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
