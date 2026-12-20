"""Isolated workspace management and static-analysis orchestration for FlagLens."""

from datetime import datetime, timezone
import json
from pathlib import Path
import re
import shutil
import tempfile
import time
from typing import Any
from uuid import uuid4

from app.dependencies.analyzer import (
    build_graph,
    collect_unsupported_constructs,
    graph_to_dict,
    save_graph,
)
from app.discovery.scanner import discover_flags_with_diagnostics
from app.explainability.explainer import generate_explanations, save_explanations
from app.projects.archive import ArchiveValidationError, extract_python_archive
from app.risk.detector import DEFAULT_RISK_LIMITATIONS, detect_risks, save_risks

SAMPLE_PROJECT_ID = "sample_app"
_SAFE_PROJECT_ID_RE = re.compile(r"^[A-Za-z0-9_-]{1,80}$")


class ProjectNotFoundError(FileNotFoundError):
    """Raised when a requested project_id does not exist."""


class ProjectExecutionForbiddenError(ValueError):
    """Raised when runtime execution is requested for an untrusted uploaded project."""


def default_workspaces_root() -> Path:
    """Store uploaded project workspaces outside application source directories."""
    return Path(tempfile.gettempdir()) / "flaglens_workspaces"


class ProjectManager:
    """Manage bundled sample_app and isolated per-upload project workspaces."""

    def __init__(
        self,
        project_root: Path,
        workspaces_root: Path | None = None,
    ) -> None:
        self.project_root = project_root.resolve()
        self.workspaces_root = (
            Path(workspaces_root).resolve()
            if workspaces_root is not None
            else default_workspaces_root().resolve()
        )
        self.sample_source_dir = self.project_root / "sample_app"
        self.sample_data_dir = self.project_root / "data"

    def create_uploaded_project(
        self,
        archive_bytes: bytes,
        filename: str | None,
        project_name: str | None = None,
    ) -> dict[str, Any]:
        """Validate a ZIP upload and create an isolated analysis workspace."""
        stamp = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
        project_id = f"proj_{stamp}_{uuid4().hex[:8]}"
        workspace_dir = self.workspaces_root / project_id
        source_dir = workspace_dir / "source"
        data_dir = workspace_dir / "data"

        derived_name = _derive_project_name(project_name, filename, project_id)
        try:
            extracted = extract_python_archive(
                archive_bytes=archive_bytes,
                filename=filename,
                dest_source_dir=source_dir,
            )
        except ArchiveValidationError:
            shutil.rmtree(workspace_dir, ignore_errors=True)
            raise
        except Exception:
            shutil.rmtree(workspace_dir, ignore_errors=True)
            raise

        data_dir.mkdir(parents=True, exist_ok=True)
        metadata: dict[str, Any] = {
            "project_id": project_id,
            "project_name": derived_name,
            "archive_filename": filename or f"{derived_name}.zip",
            "source_type": "uploaded",
            "execution_allowed": False,
            "upload_status": "accepted",
            "uploaded_at": _now_iso(),
            "accepted_python_files": len(extracted.accepted_files),
            "accepted_files": extracted.accepted_files,
            "skipped_files": extracted.skipped_files,
            "warnings": extracted.warnings,
            "validation_errors": [],
            "total_bytes": extracted.total_extracted_bytes,
            "total_lines": extracted.total_lines,
            "analysis_status": "pending",
            "static_analysis_status": "Pending",
            "runtime_verification_status": "Not Executed",
            "analyzed_at": None,
            "analysis_error": None,
            "evaluation": None,
        }
        self._save_metadata(workspace_dir, metadata)
        return metadata

    def list_projects(self) -> list[dict[str, Any]]:
        """List the bundled sample_app and all isolated uploaded projects."""
        items: list[dict[str, Any]] = [self.get_project(SAMPLE_PROJECT_ID)]
        if self.workspaces_root.is_dir():
            uploaded: list[dict[str, Any]] = []
            for entry in self.workspaces_root.iterdir():
                if not entry.is_dir():
                    continue
                meta_path = entry / "metadata.json"
                if not meta_path.is_file():
                    continue
                try:
                    uploaded.append(json.loads(meta_path.read_text(encoding="utf-8")))
                except (OSError, json.JSONDecodeError):
                    continue
            uploaded.sort(key=lambda item: item.get("uploaded_at", ""), reverse=True)
            items.extend(uploaded)
        return items

    def get_project(self, project_id: str | None) -> dict[str, Any]:
        """Return metadata for sample_app or an uploaded project."""
        pid = project_id or SAMPLE_PROJECT_ID
        if pid == SAMPLE_PROJECT_ID:
            py_files = (
                sorted(
                    p.relative_to(self.sample_source_dir).as_posix()
                    for p in self.sample_source_dir.rglob("*.py")
                    if "__pycache__" not in p.parts
                )
                if self.sample_source_dir.is_dir()
                else []
            )
            has_analysis = (self.sample_data_dir / "risks.json").is_file()
            has_results = (self.sample_data_dir / "test_results.json").is_file()
            return {
                "project_id": SAMPLE_PROJECT_ID,
                "project_name": "Sample E-Commerce App (Trusted Demo)",
                "archive_filename": None,
                "source_type": "sample",
                "execution_allowed": True,
                "upload_status": "bundled",
                "uploaded_at": None,
                "accepted_python_files": len(py_files),
                "accepted_files": py_files,
                "skipped_files": [],
                "warnings": [],
                "validation_errors": [],
                "total_bytes": sum(
                    (self.sample_source_dir / rel).stat().st_size for rel in py_files
                )
                if py_files
                else 0,
                "total_lines": None,
                "analysis_status": "completed" if has_analysis else "pending",
                "static_analysis_status": "Completed" if has_analysis else "Pending",
                "runtime_verification_status": "Executed" if has_results else "Not Executed",
                "analyzed_at": None,
                "analysis_error": None,
                "evaluation": self._read_json_optional(self.sample_data_dir / "evaluation.json"),
            }

        workspace_dir = self._resolve_uploaded_workspace(pid)
        return self._load_metadata(workspace_dir)

    def resolve_dirs(self, project_id: str | None) -> tuple[str, Path, Path, bool]:
        """Return (project_id, source_dir, data_dir, is_uploaded)."""
        pid = project_id or SAMPLE_PROJECT_ID
        if pid == SAMPLE_PROJECT_ID:
            return SAMPLE_PROJECT_ID, self.sample_source_dir, self.sample_data_dir, False

        workspace_dir = self._resolve_uploaded_workspace(pid)
        return pid, workspace_dir / "source", workspace_dir / "data", True

    def analyze_project(
        self,
        project_id: str | None = None,
        source_dir_override: Path | None = None,
    ) -> dict[str, Any]:
        """Run static Discovery -> Graph -> Risk -> Explanations in project isolation."""
        pid, default_source_dir, data_dir, is_uploaded = self.resolve_dirs(project_id)
        if source_dir_override is not None:
            resolved_override = Path(source_dir_override).resolve()
            if is_uploaded or resolved_override != self.sample_source_dir.resolve():
                raise ValueError(
                    "Arbitrary source_dir overrides are not permitted; only approved project workspaces may be analyzed."
                )
            source_dir = resolved_override
        else:
            source_dir = default_source_dir
        if not source_dir.is_dir():
            raise ProjectNotFoundError(f"Source directory not found: {source_dir}")

        started = time.perf_counter()
        try:
            usages, diagnostics = discover_flags_with_diagnostics(source_dir)
            unsupported_constructs = collect_unsupported_constructs(source_dir)

            graph = build_graph(source_dir, skip_syntax_errors=is_uploaded)
            graph_path = save_graph(graph, data_dir / "graph.json")

            combined_warnings = list(diagnostics.warnings)
            if is_uploaded:
                meta = self._load_metadata(self._resolve_uploaded_workspace(pid))
                for warning in meta.get("warnings", []):
                    if warning not in combined_warnings:
                        combined_warnings.insert(0, warning)

            limitations = list(DEFAULT_RISK_LIMITATIONS)
            if is_uploaded:
                limitations.append(
                    "Uploaded projects run in static-analysis-only mode; runtime execution is disabled."
                )
            limitations.extend(unsupported_constructs)

            risk_report = detect_risks(
                source_dir,
                graph_path=graph_path,
                skip_syntax_errors=is_uploaded,
                warnings=combined_warnings,
                limitations=limitations,
            )
            risks_path = save_risks(risk_report, data_dir / "risks.json")

            results_path = None if is_uploaded else (data_dir / "test_results.json")
            explanations_report = generate_explanations(
                risks_path=risks_path,
                results_path=results_path if (results_path and results_path.is_file()) else None,
                project_root=self.project_root if not is_uploaded else source_dir.parent,
            )
            save_explanations(explanations_report, data_dir / "explanations.json")

            flag_names = list(dict.fromkeys(usage.flag_name for usage in usages))
            flags_payload = {
                "project_id": pid,
                "total": len(flag_names),
                "flags": flag_names,
                "usages": [
                    {
                        "flag_name": usage.flag_name,
                        "file_name": usage.file_name,
                        "function_name": usage.function_name,
                        "line_number": usage.line_number,
                    }
                    for usage in usages
                ],
                "warnings": combined_warnings,
                "syntax_errors": diagnostics.syntax_errors,
                "unsupported_patterns": diagnostics.unsupported_patterns,
            }
            (data_dir / "flags.json").write_text(
                json.dumps(flags_payload, indent=2) + "\n", encoding="utf-8"
            )

            elapsed_ms = round((time.perf_counter() - started) * 1000.0, 2)
            py_bytes = sum(
                p.stat().st_size
                for p in source_dir.rglob("*.py")
                if "__pycache__" not in p.parts
            )
            evaluation = {
                "project_id": pid,
                "source_type": "uploaded" if is_uploaded else "sample",
                "analysis_time_ms": elapsed_ms,
                "python_files": diagnostics.files_scanned,
                "total_lines": diagnostics.total_lines,
                "project_size_bytes": py_bytes,
                "flags_detected": len(flag_names),
                "flag_usages": len(usages),
                "pairs_analyzed": risk_report.total_pairs_analyzed,
                "graph_nodes": graph.number_of_nodes(),
                "graph_edges": graph.number_of_edges(),
                "shared_variables": len(graph.graph.get("shared_variables", [])),
                "risk_summary": dict(risk_report.summary),
                "syntax_errors": diagnostics.syntax_errors,
                "unsupported_patterns": diagnostics.unsupported_patterns,
                "unsupported_constructs": unsupported_constructs,
                "warnings": combined_warnings,
                "limitations": limitations,
            }
            (data_dir / "evaluation.json").write_text(
                json.dumps(evaluation, indent=2) + "\n", encoding="utf-8"
            )

            if is_uploaded:
                workspace_dir = self._resolve_uploaded_workspace(pid)
                meta = self._load_metadata(workspace_dir)
                meta["analysis_status"] = "completed"
                meta["static_analysis_status"] = "Completed"
                meta["runtime_verification_status"] = "Not Executed"
                meta["analyzed_at"] = _now_iso()
                meta["analysis_error"] = None
                meta["evaluation"] = evaluation
                self._save_metadata(workspace_dir, meta)

            return {
                "status": "analyzed",
                "project_id": pid,
                "project_name": self.get_project(pid)["project_name"],
                "source_type": "uploaded" if is_uploaded else "sample",
                "source_dir": str(source_dir) if not is_uploaded else f"workspace://{pid}/source",
                "static_analysis_status": "Completed",
                "runtime_verification_status": (
                    "Not Executed"
                    if is_uploaded
                    else ("Executed" if (data_dir / "test_results.json").is_file() else "Not Executed")
                ),
                "flags_discovered": len(flag_names),
                "flags": flag_names,
                "graph": {
                    "nodes": graph.number_of_nodes(),
                    "edges": graph.number_of_edges(),
                    "shared_variables": len(graph.graph.get("shared_variables", [])),
                },
                "risks": risk_report.summary,
                "warnings": combined_warnings,
                "evaluation": evaluation,
            }
        except Exception as exc:
            if is_uploaded:
                workspace_dir = self._resolve_uploaded_workspace(pid)
                meta = self._load_metadata(workspace_dir)
                meta["analysis_status"] = "failed"
                meta["static_analysis_status"] = "Failed"
                meta["analysis_error"] = str(exc)
                self._save_metadata(workspace_dir, meta)
            raise

    def get_flags_payload(self, project_id: str | None) -> dict[str, Any]:
        pid, source_dir, data_dir, is_uploaded = self.resolve_dirs(project_id)
        if is_uploaded:
            flags_path = data_dir / "flags.json"
            if not flags_path.is_file():
                raise FileNotFoundError(
                    f"flags.json not found for project '{pid}'. Run POST /analyze?project_id={pid} first."
                )
            return json.loads(flags_path.read_text(encoding="utf-8"))

        if not source_dir.is_dir():
            raise ProjectNotFoundError("sample_app directory not found.")
        usages, diagnostics = discover_flags_with_diagnostics(source_dir)
        flag_names = list(dict.fromkeys(usage.flag_name for usage in usages))
        return {
            "project_id": pid,
            "total": len(flag_names),
            "flags": flag_names,
            "usages": [
                {
                    "flag_name": usage.flag_name,
                    "file_name": usage.file_name,
                    "function_name": usage.function_name,
                    "line_number": usage.line_number,
                }
                for usage in usages
            ],
            "warnings": diagnostics.warnings,
            "syntax_errors": diagnostics.syntax_errors,
            "unsupported_patterns": diagnostics.unsupported_patterns,
        }

    def get_graph_payload(self, project_id: str | None) -> dict[str, Any]:
        pid, source_dir, data_dir, is_uploaded = self.resolve_dirs(project_id)
        graph_path = data_dir / "graph.json"
        if graph_path.is_file():
            return json.loads(graph_path.read_text(encoding="utf-8"))
        if is_uploaded:
            raise FileNotFoundError(
                f"graph.json not found for project '{pid}'. Run POST /analyze?project_id={pid} first."
            )
        graph = build_graph(source_dir)
        save_graph(graph, graph_path)
        return graph_to_dict(graph)

    def get_risks_payload(self, project_id: str | None) -> dict[str, Any]:
        pid, source_dir, data_dir, is_uploaded = self.resolve_dirs(project_id)
        risks_path = data_dir / "risks.json"
        if risks_path.is_file():
            return json.loads(risks_path.read_text(encoding="utf-8"))
        if is_uploaded:
            raise FileNotFoundError(
                f"risks.json not found for project '{pid}'. Run POST /analyze?project_id={pid} first."
            )
        graph_path = data_dir / "graph.json"
        report = detect_risks(
            source_dir,
            graph_path=graph_path if graph_path.is_file() else None,
        )
        save_risks(report, risks_path)
        return report.to_dict()

    def get_explanations_payload(self, project_id: str | None) -> dict[str, Any]:
        pid, _source_dir, data_dir, is_uploaded = self.resolve_dirs(project_id)
        explanations_path = data_dir / "explanations.json"
        if explanations_path.is_file():
            return json.loads(explanations_path.read_text(encoding="utf-8"))

        risks_path = data_dir / "risks.json"
        if not risks_path.is_file():
            raise FileNotFoundError(
                f"explanations.json and risks.json not found for project '{pid}'. Run POST /analyze first."
            )
        results_path = None if is_uploaded else (data_dir / "test_results.json")
        report = generate_explanations(
            risks_path=risks_path,
            results_path=results_path if (results_path and results_path.is_file()) else None,
            project_root=self.project_root,
        )
        save_explanations(report, explanations_path)
        return report.to_dict()

    def ensure_execution_allowed(self, project_id: str | None) -> None:
        pid = project_id or SAMPLE_PROJECT_ID
        if pid != SAMPLE_PROJECT_ID:
            self._resolve_uploaded_workspace(pid)
            raise ProjectExecutionForbiddenError(
                "Runtime test generation and execution are disabled for uploaded projects. "
                "FlagLens analyzes uploaded Python code strictly in static-analysis-only mode."
            )

    def _resolve_uploaded_workspace(self, project_id: str) -> Path:
        if not _SAFE_PROJECT_ID_RE.match(project_id):
            raise ProjectNotFoundError(f"Invalid project ID: {project_id}")
        workspace_dir = (self.workspaces_root / project_id).resolve()
        if not workspace_dir.is_relative_to(self.workspaces_root):
            raise ProjectNotFoundError(f"Invalid project ID: {project_id}")
        if not (workspace_dir / "metadata.json").is_file():
            raise ProjectNotFoundError(f"Project not found: {project_id}")
        return workspace_dir

    def _load_metadata(self, workspace_dir: Path) -> dict[str, Any]:
        return json.loads((workspace_dir / "metadata.json").read_text(encoding="utf-8"))

    def _save_metadata(self, workspace_dir: Path, metadata: dict[str, Any]) -> None:
        (workspace_dir / "metadata.json").write_text(
            json.dumps(metadata, indent=2) + "\n", encoding="utf-8"
        )

    @staticmethod
    def _read_json_optional(path: Path) -> dict[str, Any] | None:
        if not path.is_file():
            return None
        try:
            return json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            return None


def _derive_project_name(
    requested: str | None, filename: str | None, fallback: str
) -> str:
    raw = (requested or "").strip()
    if not raw and filename:
        raw = Path(filename).stem.strip()
    cleaned = re.sub(r"[^A-Za-z0-9._ -]+", "_", raw).strip()
    return cleaned[:80] if cleaned else fallback


def _now_iso() -> str:
    return datetime.now(timezone.utc).astimezone().isoformat(timespec="seconds")
