"""Generate human-readable risk explanations from Module 3 and Module 5 outputs."""

from dataclasses import asdict, dataclass
from datetime import datetime, timezone
import json
from pathlib import Path
from typing import Any


SCHEMA_VERSION = "1.0"


@dataclass(frozen=True)
class ExplanationItem:
    """Human-readable explanation and supporting evidence for one flag pair."""

    pair_id: str
    flags: list[str]
    risk_level: str
    risk_score: int
    verification_status: str
    test_status: str | None
    exception: dict[str, str | None] | None
    shared_symbols: list[str]
    affected_modules: list[str]
    affected_functions: list[str]
    explanation: str
    evidence_highlights: list[str]

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class ExplanationReport:
    """Top-level report written to data/explanations.json."""

    schema_version: str
    generated_at: str
    source_risks: str
    source_results: str | None
    total_explanations: int
    explanations: list[ExplanationItem]

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "generated_at": self.generated_at,
            "source_risks": self.source_risks,
            "source_results": self.source_results,
            "total_explanations": self.total_explanations,
            "explanations": [item.to_dict() for item in self.explanations],
        }


def generate_explanations(
    risks_path: str | Path,
    results_path: str | Path | None = None,
    project_root: str | Path | None = None,
) -> ExplanationReport:
    """Combine data/risks.json and data/test_results.json into explanations."""
    risks_file = Path(risks_path)
    if not risks_file.is_file():
        raise FileNotFoundError(f"Risk report not found: {risks_file}")

    root_dir = Path(project_root) if project_root is not None else risks_file.resolve().parents[1]
    risks_payload = json.loads(risks_file.read_text(encoding="utf-8"))

    results_by_pair: dict[tuple[str, ...], dict[str, Any]] = {}
    results_rel: str | None = None
    if results_path is not None:
        results_file = Path(results_path)
        if results_file.is_file():
            results_rel = _relative_posix(results_file, root_dir)
            results_payload = json.loads(results_file.read_text(encoding="utf-8"))
            for item in results_payload.get("results", []):
                key = tuple(sorted(item.get("flags", [])))
                results_by_pair[key] = item

    explanations: list[ExplanationItem] = []
    for risk in risks_payload.get("risks", []):
        flags = list(risk.get("flags", []))
        pair_key = tuple(sorted(flags))
        test_result = results_by_pair.get(pair_key)
        explanations.append(_build_explanation_item(risk, test_result))

    return ExplanationReport(
        schema_version=SCHEMA_VERSION,
        generated_at=datetime.now(timezone.utc).astimezone().isoformat(timespec="seconds"),
        source_risks=_relative_posix(risks_file, root_dir),
        source_results=results_rel,
        total_explanations=len(explanations),
        explanations=explanations,
    )


def save_explanations(report: ExplanationReport, output_path: str | Path) -> Path:
    """Write ExplanationReport to data/explanations.json."""
    target = Path(output_path)
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(
        json.dumps(report.to_dict(), indent=2) + "\n",
        encoding="utf-8",
    )
    return target


def format_report(report: ExplanationReport) -> str:
    """Format explanations for terminal display."""
    blocks = []
    for item in report.explanations:
        header = f"{' + '.join(item.flags)} [{item.risk_level} {item.risk_score}/100 | {item.verification_status}]"
        blocks.append(f"{header}\n{item.explanation}")
    return "\n\n".join(blocks)


def _build_explanation_item(
    risk: dict[str, Any],
    test_result: dict[str, Any] | None,
) -> ExplanationItem:
    flags = list(risk.get("flags", []))
    flag_a = flags[0] if len(flags) > 0 else "FLAG_A"
    flag_b = flags[1] if len(flags) > 1 else "FLAG_B"
    risk_level = risk.get("risk_level", "LOW")
    risk_score = int(risk.get("risk_score", 0))
    shared_symbols = list(risk.get("shared_symbols", []))
    evidence_list = list(risk.get("evidence", []))

    prec_evs = [item for item in evidence_list if item.get("signal_type") == "CONDITIONAL_PRECEDENCE"]
    async_evs = [
        item
        for item in evidence_list
        if item.get("signal_type") == "SHARED_FUNCTION"
        and (
            bool((item.get("details") or {}).get("async_dispatch"))
            or (item.get("details") or {}).get("relationship") in {"async_task_dispatch", "async_dispatch"}
        )
    ]
    multi_ctx = risk.get("multi_flag_context") or {}
    multi_guard_evs = [item for item in evidence_list if item.get("signal_type") == "MULTI_FLAG_GUARD"]
    requires_third = bool(multi_ctx.get("requires_third_flag"))
    cond_logic = multi_ctx.get("condition_logic")
    extra_map = multi_ctx.get("additional_required_flags") or {}
    extra_text = ", ".join(f"{k}={v}" for k, v in sorted(extra_map.items()))
    sentences: list[str] = []
    uncertain_notes = list(multi_ctx.get("uncertain_conditions") or [])
    has_orm_state = any(sym.startswith("orm:") for sym in shared_symbols) or any(
        (item.get("details") or {}).get("database_layer") == "django_orm"
        for item in evidence_list
    )
    has_orm_uncertainty = any(
        "ORM" in note or "model identity" in note or "AUTH_USER_MODEL" in note
        for note in uncertain_notes
    )
    has_bool_uncertainty = any("Mixed OR" in note or "boolean" in note for note in uncertain_notes)
    has_dict_uncertainty = any(
        "dictionary" in note.lower() and "identity" in note.lower()
        for note in uncertain_notes
    )
    has_exclusive_prec_only = bool(prec_evs) and not shared_symbols and not any(
        ev.get("signal_type") == "CONDITIONAL_PATH" for ev in evidence_list
    ) and not any(
        (ev.get("details") or {}).get("suppression_kind") == "potentially_harmful_suppression"
        for ev in prec_evs
    )
    if requires_third:
        sentences.append(
            f"{flag_a} and {flag_b} were classified as {risk_level} risk "
            f"(score {risk_score}/100) based on static AST signals, because the observed condition is conditional on a third flag "
            f"({extra_text}); {flag_a} and {flag_b} alone are not sufficient to trigger it."
        )
    elif cond_logic == "UNCERTAIN" or uncertain_notes:
        if has_orm_state:
            sym_text = ", ".join(shared_symbols)
            if has_orm_uncertainty and has_bool_uncertainty:
                sentences.append(
                    f"{flag_a} and {flag_b} were classified as {risk_level} risk "
                    f"(score {risk_score}/100) because static AST analysis links them through shared Django ORM model access ({sym_text}); "
                    "static analysis also observed both mixed boolean/non-flag OR condition uncertainty and ORM model-identity uncertainty noted below "
                    "(exact database rows and transaction order are not established statically)."
                )
            elif has_bool_uncertainty:
                sentences.append(
                    f"{flag_a} and {flag_b} were classified as {risk_level} risk "
                    f"(score {risk_score}/100) because static AST analysis links them through shared Django ORM model access ({sym_text}); "
                    "mixed boolean/non-flag OR condition uncertainty is also noted below "
                    "(exact database rows and transaction order are not established statically)."
                )
            else:
                sentences.append(
                    f"{flag_a} and {flag_b} were classified as {risk_level} risk "
                    f"(score {risk_score}/100) because static AST analysis links them through shared Django ORM model access ({sym_text}); "
                    "additional uncertain static details are noted below (exact database rows and transaction order are not established statically)."
                )
        elif shared_symbols:
            sym_text = ", ".join(shared_symbols)
            if has_orm_uncertainty and has_bool_uncertainty:
                sentences.append(
                    f"{flag_a} and {flag_b} were classified as {risk_level} risk "
                    f"(score {risk_score}/100) because static AST analysis links them through the shared variable {sym_text}, "
                    "with both mixed boolean/non-flag OR condition uncertainty and static ORM model-identity uncertainty noted below."
                )
            elif has_orm_uncertainty:
                sentences.append(
                    f"{flag_a} and {flag_b} were classified as {risk_level} risk "
                    f"(score {risk_score}/100) because static AST analysis links them through the shared variable {sym_text}, "
                    "alongside static ORM call(s) whose model identity cannot be resolved without runtime types."
                )
            else:
                sentences.append(
                    f"{flag_a} and {flag_b} were classified as {risk_level} risk "
                    f"(score {risk_score}/100) because static AST analysis links them through the shared variable {sym_text}, "
                    "subject to uncertain static conditions that cannot be resolved without runtime context."
                )
        elif has_orm_uncertainty and has_bool_uncertainty:
            sentences.append(
                f"{flag_a} and {flag_b} were classified as {risk_level} risk "
                f"(heuristic score {risk_score}/100) with both unsupported or uncertain boolean conditions and static ORM call(s) whose model identity cannot be resolved without runtime types."
            )
        elif has_orm_uncertainty and not has_bool_uncertainty:
            if has_exclusive_prec_only:
                sentences.append(
                    f"{flag_a} and {flag_b} were classified as {risk_level} risk "
                    f"(heuristic score {risk_score}/100) with mutually exclusive conditional precedence inside the same function and no confirmed shared-state conflict; "
                    "static analysis also observed ORM call(s) whose model identity cannot be resolved without runtime types."
                )
            else:
                sentences.append(
                    f"{flag_a} and {flag_b} were classified as {risk_level} risk "
                    f"(heuristic score {risk_score}/100) with static ORM call(s) whose model identity cannot be resolved without runtime types."
                )
        elif has_dict_uncertainty and not has_bool_uncertainty:
            sentences.append(
                f"{flag_a} and {flag_b} were classified as {risk_level} risk "
                f"(heuristic score {risk_score}/100) with structural coupling only; matching dictionary key name(s) could not be linked to a shared dictionary object."
            )
        else:
            sentences.append(
                f"{flag_a} and {flag_b} were classified as {risk_level} risk "
                f"(heuristic score {risk_score}/100) with unsupported or uncertain boolean conditions."
            )
    elif has_orm_state and shared_symbols:
        sym_text = ", ".join(shared_symbols)
        sentences.append(
            f"{flag_a} and {flag_b} were classified as {risk_level} risk "
            f"(score {risk_score}/100) because they access shared Django ORM model state ({sym_text}); "
            "static analysis distinguishes model reads/writes but cannot guarantee overlapping rows or runtime transaction order."
        )
    elif shared_symbols:
        sym_text = ", ".join(shared_symbols)
        sentences.append(
            f"{flag_a} and {flag_b} were classified as {risk_level} risk "
            f"(score {risk_score}/100) because they interact through the shared variable "
            f"{sym_text}."
        )
    elif async_evs:
        sentences.append(
            f"{flag_a} and {flag_b} were classified as {risk_level} risk "
            f"(score {risk_score}/100) because static call analysis found an asynchronous Celery task dispatch "
            f"connecting {flag_a} and {flag_b}, with no shared in-process state detected."
        )
    elif prec_evs:
        prec_kinds = {
            (item.get("details") or {}).get("precedence_kind", "if_elif")
            for item in prec_evs
        }
        if all(pk.startswith("early_") for pk in prec_kinds):
            prec_desc = "sequential early-return/raise conditional precedence"
        elif any(pk.startswith("early_") for pk in prec_kinds):
            prec_desc = "conditional branch/early-exit precedence"
        elif "if_else" in prec_kinds:
            prec_desc = "mutually exclusive if/else conditional precedence"
        else:
            prec_desc = "mutually exclusive if/elif conditional precedence"
        if has_exclusive_prec_only:
            sentences.append(
                f"{flag_a} and {flag_b} were classified as {risk_level} risk "
                f"(heuristic score {risk_score}/100) with {prec_desc}; the mutually exclusive branches cannot execute together in the same invocation and no shared-state conflict was detected."
            )
        else:
            sentences.append(
                f"{flag_a} and {flag_b} were classified as {risk_level} risk "
                f"(heuristic score {risk_score}/100) due to {prec_desc}."
            )
    else:
        sentences.append(
            f"{flag_a} and {flag_b} were classified as {risk_level} risk "
            f"(score {risk_score}/100) with no conflicting shared state detected."
        )

    if cond_logic == "OR":
        sentences.append(
            "Observed flag conditions use OR logic, so enabling just one participating flag can independently satisfy the OR branch; "
            "static evidence shows shared code or state across branches rather than proving both flags must be enabled simultaneously to trigger a failure."
        )
    if requires_third:
        req_clauses = multi_ctx.get("required_conditions") or []
        logic = cond_logic or "AND"
        if req_clauses:
            clause_strs = [
                " AND ".join(f"{k}={v}" for k, v in sorted(clause.items()))
                for clause in req_clauses
            ]
            sentences.append(
                f"Multi-flag condition ({logic}): {' OR '.join(clause_strs)}."
            )
        pos_g = multi_ctx.get("positive_guards") or []
        neg_g = multi_ctx.get("negative_guards") or []
        if pos_g or neg_g:
            guard_parts = [f"positive({', '.join(pos_g)})"] if pos_g else []
            if neg_g:
                guard_parts.append(f"negative({', '.join(neg_g)})")
            sentences.append(f"Inferred guard polarities: {'; '.join(guard_parts)}.")
    for note in multi_ctx.get("uncertain_conditions") or []:
        if "dictionary" in note.lower() and "identity" in note.lower():
            sentences.append(f"Low-confidence observation: {note}")
        else:
            sentences.append(f"Uncertain condition: {note}")
    for mg in multi_guard_evs:
        msg = mg.get("summary") or ""
        if msg and msg not in sentences:
            sentences.append(msg)
    for async_ev in async_evs:
        loc = f"{async_ev.get('file_path')}:{async_ev.get('function_name')}"
        if async_ev.get("line_number") is not None:
            loc = f"{loc}:{async_ev['line_number']}"
        sentences.append(
            f"[ASYNC_DISPATCH] At {loc}: {async_ev.get('summary', '')} "
            "Static AST evidence establishes the queued task dispatch only; runtime execution order, "
            "worker scheduling, and cross-process state effects are not guaranteed."
        )

    highlights: list[str] = []
    for ev in evidence_list:
        loc = f"{ev.get('file_path')}:{ev.get('function_name')}"
        if ev.get("line_number") is not None:
            loc = f"{loc}:{ev['line_number']}"
        highlights.append(f"[{ev.get('signal_type')}] {loc} — {ev.get('summary')}")

    # Add clear cause-and-effect details from evidence
    for ev in evidence_list:
        sig = ev.get("signal_type")
        details = ev.get("details") or {}
        if sig == "SHARED_STATE" and details.get("access_pattern") == "CONDITIONAL_OMIT -> READ_REQUIRED":
            sym = details.get("symbol") or ev.get("symbol")
            sentences.append(ev.get("summary", ""))
            # Add consumer requirement sentence if exception evidence exists
            exc_evs = [item for item in evidence_list if item.get("signal_type") == "EXCEPTION_PATH"]
            for exc_ev in exc_evs:
                exc_details = exc_ev.get("details") or {}
                owner = ", ".join(exc_ev.get("involved_flags", []))
                exc_label = _format_exception(
                    exc_details.get("exception_type"),
                    exc_details.get("exception_message"),
                )
                if requires_third and extra_text:
                    sentences.append(
                        f"Only when {owner} is enabled alongside the remaining required guards ({extra_text}) does {sym} become mandatory ({exc_label})."
                    )
                else:
                    sentences.append(
                        f"When {owner} is enabled, {sym} becomes mandatory ({exc_label})."
                    )
        elif sig == "SHARED_STATE":
            sentences.append(ev.get("summary", ""))
            if cond_logic == "OR":
                sentences.append(
                    "Note: Because at least one write/read is inside an OR-guarded branch, this shared-state access can happen when only one flag is active."
                )
        elif sig == "CONDITIONAL_PRECEDENCE":
            loc = f"{ev.get('file_path')}:{ev.get('function_name')}:{ev.get('line_number')}"
            sup_when = details.get("suppressed_when") or {}
            cond_text = ", ".join(f"{k}={v}" for k, v in sup_when.items())
            why = details.get("why_it_matters") or ""
            conf = details.get("confidence", "LOW")
            limitation = details.get("confidence_limitation") or ""
            sentences.append(
                f"[CONDITIONAL_PRECEDENCE | Confidence: {conf}] At {loc} (when {cond_text}): "
                f"{ev.get('summary', '')} {why} {limitation}".strip()
            )

    verification_status = "NOT_EXECUTED"
    test_status: str | None = None
    exception_info: dict[str, str | None] | None = None

    if test_result is not None:
        verification_status = test_result.get("verification_status", "EXECUTED")
        test_status = test_result.get("status")
        exc_type = test_result.get("exception_type")
        exc_msg = test_result.get("exception_message")
        if exc_type:
            exception_info = {"type": exc_type, "message": exc_msg}
            exc_label = _format_exception(exc_type, exc_msg)
            sentences.append(
                f"Executing the generated test confirmed the prediction and produced {exc_label}."
            )
        else:
            sentences.append(
                f"Executing the generated test completed with status {test_status}."
            )
    elif not risk.get("should_generate_tests"):
        verification_status = "SKIPPED_LOW_RISK"
        sentences.append(
            "Targeted interaction testing was skipped because the pair scored below the risk threshold. "
            "Static inference only: runtime verification was not executed, and a LOW score reflects limited static signals rather than proven runtime safety."
        )
    else:
        verification_status = "NOT_EXECUTED"
        sentences.append(
            "Runtime verification was not executed (static-analysis-only mode). Risk score and evidence reflect AST and dependency graph signals rather than confirmed execution."
        )

    explanation_text = "\n\n".join(part for part in sentences if part)

    return ExplanationItem(
        pair_id=risk.get("pair_id", "+".join(sorted(flags))),
        flags=flags,
        risk_level=risk_level,
        risk_score=risk_score,
        verification_status=verification_status,
        test_status=test_status,
        exception=exception_info,
        shared_symbols=shared_symbols,
        affected_modules=list(risk.get("affected_modules", [])),
        affected_functions=list(risk.get("affected_functions", [])),
        explanation=explanation_text,
        evidence_highlights=highlights,
    )


def _format_exception(exc_type: str | None, exc_message: str | None) -> str:
    if exc_type and exc_message:
        return f"{exc_type}: {exc_message}"
    return exc_type or "Exception"


def _relative_posix(path: Path, root_dir: Path) -> str:
    try:
        return path.resolve().relative_to(root_dir.resolve()).as_posix()
    except ValueError:
        return path.as_posix()
