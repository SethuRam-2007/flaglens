"""FastAPI endpoints backed by real FlagLens pipeline outputs."""

import json
from pathlib import Path
from typing import Any

from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel

from app.dependencies.analyzer import build_graph, graph_to_dict, save_graph
from app.discovery.scanner import discover_flags
from app.explainability.explainer import generate_explanations, save_explanations
from app.risk.detector import detect_risks, save_risks
from app.testgen.generator import generate_tests, save_metadata
from app.verification.verifier import run_verification, save_results


class AnalyzeRequest(BaseModel):
    """Optional request payload to override source directory."""

    source_dir: str | None = None


def create_app(project_root: str | Path | None = None) -> FastAPI:
    """Create and configure the FlagLens FastAPI application."""
    root = (
        Path(project_root).resolve()
        if project_root is not None
        else Path(__file__).resolve().parents[3]
    )
    data_dir = root / "data"
    default_source_dir = root / "sample_app"
    generated_tests_dir = root / "generated_tests"

    app = FastAPI(
        title="FlagLens API",
        description="Feature flag discovery, dependency mapping, risk detection, targeted test generation, verification, and explainability.",
        version="1.0.0",
    )
    app.add_middleware(
        CORSMiddleware,
        allow_origins=["*"],
        allow_credentials=True,
        allow_methods=["*"],
        allow_headers=["*"],
    )

    def _resolve_source_dir(override: str | None = None) -> Path:
        if not override:
            return default_source_dir
        candidate = Path(override)
        if not candidate.is_absolute():
            candidate = root / candidate
        return candidate

    def _read_json_or_404(file_path: Path, hint: str) -> dict[str, Any]:
        if not file_path.is_file():
            raise HTTPException(status_code=404, detail=f"{file_path.name} not found. {hint}")
        return json.loads(file_path.read_text(encoding="utf-8"))

    @app.get("/health")
    def health() -> dict[str, str]:
        return {"status": "ok"}

    @app.post("/analyze")
    def analyze(request: AnalyzeRequest | None = None) -> dict[str, Any]:
        source_dir = _resolve_source_dir(request.source_dir if request else None)
        if not source_dir.is_dir():
            raise HTTPException(status_code=400, detail=f"Source directory not found: {source_dir}")

        usages = discover_flags(source_dir)
        graph = build_graph(source_dir)
        graph_path = save_graph(graph, data_dir / "graph.json")

        risk_report = detect_risks(source_dir, graph_path=graph_path)
        risks_path = save_risks(risk_report, data_dir / "risks.json")

        results_path = data_dir / "test_results.json"
        explanations_report = generate_explanations(
            risks_path=risks_path,
            results_path=results_path if results_path.is_file() else None,
            project_root=root,
        )
        save_explanations(explanations_report, data_dir / "explanations.json")

        flag_names = list(dict.fromkeys(usage.flag_name for usage in usages))
        return {
            "status": "analyzed",
            "source_dir": str(source_dir),
            "flags_discovered": len(flag_names),
            "flags": flag_names,
            "graph": {
                "nodes": graph.number_of_nodes(),
                "edges": graph.number_of_edges(),
                "shared_variables": len(graph.graph.get("shared_variables", [])),
            },
            "risks": risk_report.summary,
        }

    @app.get("/flags")
    def get_flags() -> dict[str, Any]:
        if not default_source_dir.is_dir():
            raise HTTPException(status_code=404, detail="sample_app directory not found.")
        usages = discover_flags(default_source_dir)
        flag_names = list(dict.fromkeys(usage.flag_name for usage in usages))
        return {
            "total": len(flag_names),
            "flags": flag_names,
            "usages": [
                {
                    "flag_name": usage.flag_name,
                    "file_name": usage.file_name,
                    "function_name": usage.function_name,
                }
                for usage in usages
            ],
        }

    @app.get("/graph")
    def get_graph() -> dict[str, Any]:
        graph_path = data_dir / "graph.json"
        if graph_path.is_file():
            return json.loads(graph_path.read_text(encoding="utf-8"))
        graph = build_graph(default_source_dir)
        save_graph(graph, graph_path)
        return graph_to_dict(graph)

    @app.get("/risks")
    def get_risks() -> dict[str, Any]:
        risks_path = data_dir / "risks.json"
        if risks_path.is_file():
            return json.loads(risks_path.read_text(encoding="utf-8"))
        graph_path = data_dir / "graph.json"
        report = detect_risks(
            default_source_dir,
            graph_path=graph_path if graph_path.is_file() else None,
        )
        save_risks(report, risks_path)
        return report.to_dict()

    @app.post("/generate-tests")
    def api_generate_tests() -> dict[str, Any]:
        risks_path = data_dir / "risks.json"
        if not risks_path.is_file():
            graph_path = data_dir / "graph.json"
            risk_report = detect_risks(
                default_source_dir,
                graph_path=graph_path if graph_path.is_file() else None,
            )
            save_risks(risk_report, risks_path)

        result = generate_tests(
            risks_path=risks_path,
            source_dir=default_source_dir,
            output_dir=generated_tests_dir,
            project_root=root,
        )
        save_metadata(result, data_dir / "generated_tests.json")
        return result.to_metadata_dict()

    @app.post("/run-tests")
    def api_run_tests() -> dict[str, Any]:
        metadata_path = data_dir / "generated_tests.json"
        if not metadata_path.is_file():
            raise HTTPException(
                status_code=400,
                detail="generated_tests.json not found. Run POST /generate-tests first.",
            )

        verification_report = run_verification(
            metadata_path=metadata_path,
            project_root=root,
            source_dir=default_source_dir,
        )
        results_path = save_results(verification_report, data_dir / "test_results.json")

        risks_path = data_dir / "risks.json"
        if risks_path.is_file():
            explanations_report = generate_explanations(
                risks_path=risks_path,
                results_path=results_path,
                project_root=root,
            )
            save_explanations(explanations_report, data_dir / "explanations.json")

        return verification_report.to_dict()

    @app.get("/results")
    def get_results() -> dict[str, Any]:
        return _read_json_or_404(
            data_dir / "test_results.json",
            "Run POST /run-tests first.",
        )

    @app.get("/explanations")
    def get_explanations() -> dict[str, Any]:
        explanations_path = data_dir / "explanations.json"
        if explanations_path.is_file():
            return json.loads(explanations_path.read_text(encoding="utf-8"))

        risks_path = data_dir / "risks.json"
        if not risks_path.is_file():
            raise HTTPException(
                status_code=404,
                detail="explanations.json and risks.json not found. Run POST /analyze first.",
            )
        results_path = data_dir / "test_results.json"
        report = generate_explanations(
            risks_path=risks_path,
            results_path=results_path if results_path.is_file() else None,
            project_root=root,
        )
        save_explanations(report, explanations_path)
        return report.to_dict()

    return app


app = create_app()
