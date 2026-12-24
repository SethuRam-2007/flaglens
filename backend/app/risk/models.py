"""Data models for Module 3 (Risk Detection Engine)."""

from dataclasses import asdict, dataclass, field
from typing import Any


@dataclass(frozen=True)
class RiskEvidence:
    """One concrete piece of structural or data-flow evidence for a flag pair."""

    evidence_id: str
    signal_type: str
    severity: str
    points: int
    file_path: str
    function_name: str
    line_number: int | None
    symbol: str | None
    involved_flags: list[str]
    graph_path: list[str]
    summary: str
    details: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class RiskInteraction:
    """Risk assessment for one unordered pair of feature flags."""

    pair_id: str
    flags: list[str]
    risk_score: int
    risk_level: str
    should_generate_tests: bool
    priority: int | None
    score_breakdown: dict[str, int]
    affected_modules: list[str]
    affected_functions: list[str]
    shared_symbols: list[str]
    reachable_exceptions: list[str]
    evidence: list[RiskEvidence]
    recommended_test_focus: dict[str, Any] | None
    multi_flag_context: dict[str, Any] | None = None

    def to_dict(self) -> dict[str, Any]:
        payload = asdict(self)
        payload["evidence"] = [item.to_dict() for item in self.evidence]
        if self.multi_flag_context is None:
            payload.pop("multi_flag_context", None)
        return payload


@dataclass(frozen=True)
class RiskReport:
    """Top-level risk report written to data/risks.json."""

    schema_version: str
    generated_at: str
    source_graph: str
    total_flags: int
    total_pairs_analyzed: int
    summary: dict[str, int]
    risks: list[RiskInteraction]
    warnings: list[str] = field(default_factory=list)
    limitations: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "generated_at": self.generated_at,
            "source_graph": self.source_graph,
            "total_flags": self.total_flags,
            "total_pairs_analyzed": self.total_pairs_analyzed,
            "summary": dict(self.summary),
            "risks": [item.to_dict() for item in self.risks],
            "warnings": list(self.warnings),
            "limitations": list(self.limitations),
        }
