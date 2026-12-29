"""Static-only CI/CD command-line analyzer and quality gate for FlagLens v7.

Reuses FlagLens's existing AST discovery, NetworkX dependency analyzer,
branch/class-aware risk detector, and explainability engine without executing
any analyzed source code.

Exit codes:
    0 -> Analysis succeeded and quality gate passed (including informational 'none' mode)
    1 -> Analyzer or CLI input error (invalid project path, internal failure)
    2 -> Analysis succeeded, but findings violated configured --fail-on policy

Example usage (from repository root):
    python backend/flaglens_ci.py --project sample_app --output-dir flaglens-reports --fail-on none
"""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
import json
from pathlib import Path
import re
import sys
import tempfile
import time
from typing import Any

BACKEND_DIR = Path(__file__).resolve().parent
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from app.dependencies.analyzer import (  # noqa: E402
    build_dependency_context,
    build_graph,
    collect_unsupported_constructs,
    save_graph,
)
from app.discovery.scanner import (  # noqa: E402
    discover_flags_with_diagnostics,
    get_discovery_bundle,
)
from app.explainability.explainer import generate_explanations  # noqa: E402
from app.risk.detector import (  # noqa: E402
    DEFAULT_RISK_LIMITATIONS,
    detect_risks,
    report_to_dict,
    save_risks,
)

ANALYZER_VERSION = "FlagLens-v7-0.7.0"
EXIT_OK = 0
EXIT_ANALYZER_ERROR = 1
EXIT_QUALITY_GATE_FAILED = 2

_SAFE_NAME_RE = re.compile(r"[^A-Za-z0-9._-]+")


def _sanitize_project_id(project_dir: Path, custom_name: str | None = None) -> str:
    raw = custom_name.strip() if custom_name else project_dir.name
    cleaned = _SAFE_NAME_RE.sub("-", raw).strip("-")
    return cleaned or "analyzed-project"


def _evaluate_quality_gate(
    risks: list[dict[str, Any]],
    fail_on: str,
) -> dict[str, Any]:
    """Apply the configured risk threshold policy without altering scoring rules."""
    high_pairs = [r["pair_id"] for r in risks if r.get("risk_level") == "HIGH"]
    medium_pairs = [r["pair_id"] for r in risks if r.get("risk_level") == "MEDIUM"]

    if fail_on == "none":
        return {
            "policy": "none",
            "mode": "informational",
            "passed": True,
            "blocked": False,
            "exit_code": EXIT_OK,
            "threshold_applied": "None (informational only; static heuristics never block CI under default policy)",
            "blocking_pairs": [],
            "reason": (
                "Informational mode enabled (--fail-on none). Findings are reported for developer review "
                "without failing the CI workflow."
            ),
        }

    if fail_on == "medium":
        blocking = high_pairs + medium_pairs
        blocked = bool(blocking)
        return {
            "policy": "medium",
            "mode": "blocking",
            "passed": not blocked,
            "blocked": blocked,
            "exit_code": EXIT_QUALITY_GATE_FAILED if blocked else EXIT_OK,
            "threshold_applied": "MEDIUM or HIGH (risk_score >= 35)",
            "blocking_pairs": blocking,
            "reason": (
                f"Blocked by --fail-on medium policy: {len(blocking)} pair(s) reached MEDIUM or HIGH heuristic risk."
                if blocked
                else "No MEDIUM or HIGH findings detected."
            ),
        }

    # fail_on == "high"
    blocked = bool(high_pairs)
    return {
        "policy": "high",
        "mode": "blocking",
        "passed": not blocked,
        "blocked": blocked,
        "exit_code": EXIT_QUALITY_GATE_FAILED if blocked else EXIT_OK,
        "threshold_applied": "HIGH only (risk_score >= 70)",
        "blocking_pairs": high_pairs,
        "reason": (
            f"Blocked by --fail-on high policy: {len(high_pairs)} pair(s) reached HIGH heuristic risk."
            if blocked
            else "No HIGH findings detected."
        ),
    }


def _extract_source_locations(evidence_list: list[dict[str, Any]]) -> list[dict[str, Any]]:
    locations: list[dict[str, Any]] = []
    seen: set[tuple[Any, ...]] = set()
    for ev in evidence_list:
        file_path = ev.get("file_path") or ""
        fn_name = ev.get("function_name") or ""
        line_no = ev.get("line_number")
        symbol = ev.get("symbol")
        signal_type = ev.get("signal_type") or ""
        key = (file_path, fn_name, line_no, symbol, signal_type)
        if key in seen:
            continue
        seen.add(key)
        locations.append(
            {
                "file_path": file_path,
                "function_name": fn_name,
                "line_number": line_no,
                "symbol": symbol,
                "signal_type": signal_type,
            }
        )
    return locations


def _extract_confidence_notes(evidence_list: list[dict[str, Any]]) -> list[str]:
    notes: list[str] = []
    for ev in evidence_list:
        details = ev.get("details") or {}
        limitation = details.get("confidence_limitation")
        if limitation and limitation not in notes:
            notes.append(limitation)
    return notes


def run_ci_analysis(
    project_dir: Path,
    output_dir: Path,
    fail_on: str = "none",
    report_format: str = "both",
    project_name: str | None = None,
) -> tuple[int, dict[str, Any]]:
    """Run static-only FlagLens analysis, build JSON/MD reports, and evaluate quality gate."""
    resolved_project = Path(project_dir).resolve()
    if not resolved_project.exists() or not resolved_project.is_dir():
        raise FileNotFoundError(f"Project directory not found or not a directory: {project_dir}")

    if fail_on not in {"none", "medium", "high"}:
        raise ValueError(f"Unsupported --fail-on policy: {fail_on}")
    if report_format not in {"both", "json", "markdown"}:
        raise ValueError(f"Unsupported --format option: {report_format}")

    project_id = _sanitize_project_id(resolved_project, project_name)
    started = time.perf_counter()

    # Strictly static AST + graph inspection inside a temporary scratch directory.
    # Analyzed project files are never imported, executed, or mutated.
    with tempfile.TemporaryDirectory() as tmpdir:
        scratch_dir = Path(tmpdir)
        usages, diagnostics = discover_flags_with_diagnostics(resolved_project)
        bundle = get_discovery_bundle(diagnostics)
        parsed_project = bundle.parsed_project if bundle is not None else None
        dep_ctx = build_dependency_context(
            resolved_project,
            parsed_project=parsed_project,
            skip_syntax_errors=True,
        )
        unsupported_constructs = collect_unsupported_constructs(
            resolved_project,
            parsed_project=parsed_project,
            dependency_context=dep_ctx,
        )

        graph = build_graph(
            resolved_project,
            skip_syntax_errors=True,
            parsed_project=parsed_project,
            discovery_bundle=bundle,
            dependency_context=dep_ctx,
        )
        graph_path = save_graph(graph, scratch_dir / "graph.json")

        limitations = list(DEFAULT_RISK_LIMITATIONS) + [
            "CI analysis runs strictly in static-analysis-only mode; analyzed code is never executed.",
            "Heuristic risk scores (0-100) prioritize review and are not proven probabilities of production failure.",
        ]

        risk_report = detect_risks(
            resolved_project,
            graph_path=graph_path,
            skip_syntax_errors=True,
            warnings=list(diagnostics.warnings),
            limitations=limitations,
            parsed_project=parsed_project,
            discovery_bundle=bundle,
            precomputed_graph=graph,
            dependency_context=dep_ctx,
        )
        risks_path = save_risks(risk_report, scratch_dir / "risks.json")
        explanations_report = generate_explanations(
            risks_path=risks_path,
            results_path=None,
            project_root=resolved_project,
        )

    elapsed_ms = round((time.perf_counter() - started) * 1000.0, 2)
    risks_dict = report_to_dict(risk_report)
    exp_by_pair = {item.pair_id: item.to_dict() for item in explanations_report.explanations}

    detected_flags_list = [
        {
            "flag_name": usage.flag_name,
            "file_name": usage.file_name,
            "function_name": usage.function_name,
            "line_number": usage.line_number,
        }
        for usage in usages
    ]
    unique_flag_names = list(dict.fromkeys(usage.flag_name for usage in usages))

    findings: list[dict[str, Any]] = []
    for item in risks_dict["risks"]:
        pair_id = item["pair_id"]
        evidence_list = item.get("evidence", [])
        exp_item = exp_by_pair.get(pair_id, {})
        categories = list(dict.fromkeys(ev.get("signal_type", "") for ev in evidence_list if ev.get("signal_type")))
        findings.append(
            {
                "pair_id": pair_id,
                "flags": item["flags"],
                "severity": item["risk_level"],
                "risk_score": item["risk_score"],
                "score_is_heuristic": True,
                "score_breakdown": item["score_breakdown"],
                "evidence_categories": categories,
                "shared_symbols": item["shared_symbols"],
                "reachable_exceptions": item["reachable_exceptions"],
                "affected_modules": item["affected_modules"],
                "affected_functions": item["affected_functions"],
                "source_locations": _extract_source_locations(evidence_list),
                "evidence": evidence_list,
                "explanation": exp_item.get("explanation", ""),
                "evidence_highlights": exp_item.get("evidence_highlights", []),
                "confidence_notes": _extract_confidence_notes(evidence_list),
            }
        )

    gate = _evaluate_quality_gate(risks_dict["risks"], fail_on)
    timestamp = datetime.now(timezone.utc).astimezone().isoformat(timespec="seconds")

    report_payload: dict[str, Any] = {
        "schema_version": "1.0",
        "project_id": project_id,
        "analysis_timestamp": timestamp,
        "analyzer_version": ANALYZER_VERSION,
        "static_analysis_only": True,
        "runtime_verification_executed": False,
        "quality_gate": gate,
        "summary": {
            "python_files_analyzed": diagnostics.files_scanned,
            "total_lines": diagnostics.total_lines,
            "flags_detected": len(unique_flag_names),
            "flag_check_sites": len(detected_flags_list),
            "pairs_evaluated": risk_report.total_pairs_analyzed,
            "graph_nodes": graph.number_of_nodes(),
            "graph_edges": graph.number_of_edges(),
            "shared_variables": len(graph.graph.get("shared_variables", [])),
            "high": risk_report.summary.get("high", 0),
            "medium": risk_report.summary.get("medium", 0),
            "low": risk_report.summary.get("low", 0),
            "analysis_time_ms": elapsed_ms,
        },
        "detected_flags": detected_flags_list,
        "evaluated_flag_pairs": [f["pair_id"] for f in findings],
        "risk_findings": findings,
        "explanations": [
            {
                "pair_id": f["pair_id"],
                "flags": f["flags"],
                "severity": f["severity"],
                "risk_score": f["risk_score"],
                "explanation": f["explanation"],
            }
            for f in findings
        ],
        "unsupported_pattern_warnings": {
            "warnings": list(risk_report.warnings),
            "unsupported_patterns": list(diagnostics.unsupported_patterns),
            "unsupported_constructs": unsupported_constructs,
            "syntax_errors": list(diagnostics.syntax_errors),
        },
        "analysis_limitations": list(risk_report.limitations),
    }

    output_dir.mkdir(parents=True, exist_ok=True)
    if report_format in {"both", "json"}:
        (output_dir / "flaglens-report.json").write_text(
            json.dumps(report_payload, indent=2) + "\n",
            encoding="utf-8",
        )
    if report_format in {"both", "markdown"}:
        markdown_text = render_markdown_report(report_payload)
        (output_dir / "flaglens-report.md").write_text(
            markdown_text,
            encoding="utf-8",
        )

    return int(gate["exit_code"]), report_payload


def _format_location(loc: dict[str, Any]) -> str:
    base = f"{loc.get('file_path', '')}:{loc.get('function_name', '')}"
    if loc.get("line_number") is not None:
        base = f"{base}:{loc['line_number']}"
    if loc.get("symbol"):
        base = f"{base} (`{loc['symbol']}`)"
    return base


def _render_findings_section(title: str, items: list[dict[str, Any]]) -> list[str]:
    lines = [f"## {title} ({len(items)})", ""]
    if not items:
        lines.extend(["None detected.", ""])
        return lines

    for item in items:
        cats = ", ".join(item["evidence_categories"]) or "NONE"
        lines.append(
            f"### `{item['pair_id']}` — **{item['severity']}** (Heuristic Score: {item['risk_score']}/100)"
        )
        lines.append("")
        lines.append(f"- **Evidence Categories**: `{cats}`")
        if item["shared_symbols"]:
            lines.append(
                f"- **Shared State**: {', '.join(f'`{s}`' for s in item['shared_symbols'])}"
            )
        if item["source_locations"]:
            locs = "; ".join(_format_location(loc) for loc in item["source_locations"])
            lines.append(f"- **Code Locations**: {locs}")
        if item["explanation"]:
            lines.append("")
            lines.append(item["explanation"])
        if item["confidence_notes"]:
            lines.append("")
            lines.append(f"> Note: {' '.join(item['confidence_notes'])}")
        lines.append("")
    return lines


def render_markdown_report(payload: dict[str, Any]) -> str:
    """Format a developer-friendly Markdown CI summary without raw code dumps."""
    summary = payload["summary"]
    gate = payload["quality_gate"]
    findings = payload["risk_findings"]
    unsup = payload["unsupported_pattern_warnings"]

    high_items = [f for f in findings if f["severity"] == "HIGH"]
    med_items = [f for f in findings if f["severity"] == "MEDIUM"]
    low_items = [f for f in findings if f["severity"] == "LOW"]

    gate_status = "BLOCKED" if gate["blocked"] else "PASSED"
    lines = [
        f"# FlagLens CI Report: `{payload['project_id']}`",
        "",
        "> Static Analysis: **Completed** | Runtime Verification: **Not Executed** (static AST inspection only)",
        "",
        "## Analysis Summary",
        "",
        "| Metric | Value |",
        "| --- | --- |",
        f"| Project ID | `{payload['project_id']}` |",
        f"| Analysis Timestamp | `{payload['analysis_timestamp']}` |",
        f"| Analyzer Version | `{payload['analyzer_version']}` |",
        f"| Python Files Analyzed | {summary['python_files_analyzed']} |",
        f"| Feature Flags Detected | {summary['flags_detected']} ({summary['flag_check_sites']} check sites) |",
        f"| Flag Pairs Evaluated | {summary['pairs_evaluated']} |",
        f"| Dependency Graph | {summary['graph_nodes']} nodes / {summary['graph_edges']} edges |",
        f"| Findings Summary | HIGH={summary['high']}, MEDIUM={summary['medium']}, LOW={summary['low']} |",
        f"| Analysis Time | {summary['analysis_time_ms']} ms |",
        "",
        "## Quality Gate Outcome",
        "",
        f"- **Policy (`--fail-on`)**: `{gate['policy']}` ({gate['mode']})",
        f"- **Threshold Applied**: {gate['threshold_applied']}",
        f"- **Result**: **{gate_status}** (exit code `{gate['exit_code']}`)",
        f"- **Details**: {gate['reason']}",
        "",
        "> Important: Risk scores (0–100) are heuristic prioritization rankings, not proven probabilities of production failure.",
        "",
    ]

    lines.extend(_render_findings_section("HIGH Risk Findings", high_items))
    lines.extend(_render_findings_section("MEDIUM Risk Findings", med_items))

    lines.extend([f"## LOW Risk Findings ({len(low_items)})", ""])
    if not low_items:
        lines.extend(["None detected.", ""])
    else:
        lines.extend(["| Pair | Heuristic Score | Evidence Categories | Affected Functions |", "| --- | ---: | --- | --- |"])
        for item in low_items:
            cats = ", ".join(item["evidence_categories"]) or "NONE"
            fns = ", ".join(item["affected_functions"]) or "-"
            lines.append(f"| `{item['pair_id']}` | {item['risk_score']}/100 | {cats} | {fns} |")
        lines.append("")

    lines.extend(["## Unsupported Constructs & Warnings", ""])
    warn_items: list[str] = list(unsup.get("warnings", []))
    for pat in unsup.get("unsupported_patterns", []):
        warn_items.append(f"Unsupported pattern: {pat.get('summary', pat.get('pattern', ''))}")
    for con in unsup.get("unsupported_constructs", []):
        warn_items.append(f"Unsupported AST construct: {con}")
    for err in unsup.get("syntax_errors", []):
        warn_items.append(
            f"Syntax error in `{err.get('file_name', 'unknown')}`: {err.get('error', 'SyntaxError')}"
        )

    dedup_warns = list(dict.fromkeys(w for w in warn_items if w))
    if dedup_warns:
        for w in dedup_warns:
            lines.append(f"- {w}")
    else:
        lines.append("- None detected.")
    lines.append("")

    lines.extend(["## Analysis Limitations", ""])
    for lim in payload.get("analysis_limitations", []):
        lines.append(f"- {lim}")
    lines.append("")

    return "\n".join(lines)


def _build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Run FlagLens static-only feature-flag interaction analysis for CI/CD."
    )
    parser.add_argument(
        "--project",
        required=True,
        help="Path to the local Python project directory to analyze statically.",
    )
    parser.add_argument(
        "--output-dir",
        default="flaglens-reports",
        help="Directory where flaglens-report.json and flaglens-report.md are written.",
    )
    parser.add_argument(
        "--fail-on",
        choices=["none", "medium", "high"],
        default="none",
        help="Quality gate blocking threshold (default: none / informational).",
    )
    parser.add_argument(
        "--format",
        choices=["both", "json", "markdown"],
        default="both",
        help="Report format(s) to generate (default: both).",
    )
    parser.add_argument(
        "--project-name",
        default=None,
        help="Optional display identifier for the analyzed project.",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = _build_arg_parser()
    args = parser.parse_args(argv)
    try:
        exit_code, payload = run_ci_analysis(
            project_dir=Path(args.project),
            output_dir=Path(args.output_dir),
            fail_on=args.fail_on,
            report_format=args.format,
            project_name=args.project_name,
        )
    except Exception as exc:
        print(f"[FlagLens CI Error] {exc}", file=sys.stderr)
        return EXIT_ANALYZER_ERROR

    s = payload["summary"]
    gate = payload["quality_gate"]
    print(
        f"[FlagLens CI] project={payload['project_id']} files={s['python_files_analyzed']} "
        f"flags={s['flags_detected']} pairs={s['pairs_evaluated']} "
        f"HIGH={s['high']} MEDIUM={s['medium']} LOW={s['low']} "
        f"gate={gate['policy']} status={'BLOCKED' if gate['blocked'] else 'PASSED'}"
    )
    return exit_code


if __name__ == "__main__":
    sys.exit(main())
