"""Reproducible Research Evaluation Framework for FlagLens (Priority 0).

Implements:
1. Machine-readable research evaluation schema with explicit ground-truth provenance.
2. Strict anti-leakage validation separating independent human verification,
   AI-assisted exploratory assessments, synthetic benchmark fixtures, and
   unverified predictions.
3. Provenance-gated binary evaluation metrics (HIGH/MEDIUM -> positive, LOW -> negative)
   against confirmed ground truth (confirmed_risky / confirmed_non_risky) with
   explicit zero-denominator handling.
4. Reproducible read-only static evaluation of pinned external repositories
   (hypothesis/h, mozilla/kitsune, readthedocs/readthedocs.org) without cloning
   arbitrary URLs or executing analyzed code.

From the flaglens folder:

    python backend/evaluate_research.py --deterministic
"""

from __future__ import annotations

import argparse
import csv
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
import json
from pathlib import Path
import platform
import subprocess
import sys
import time
from typing import Any

BACKEND_DIR = Path(__file__).resolve().parent
PROJECT_ROOT = BACKEND_DIR.parent
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from app.dependencies.analyzer import build_graph, collect_unsupported_constructs  # noqa: E402
from app.discovery.scanner import discover_flags_with_bundle, parse_project  # noqa: E402
from app.risk.detector import (  # noqa: E402
    HIGH_RISK_THRESHOLD,
    MEDIUM_RISK_THRESHOLD,
    detect_risks,
)
from evaluate_external import (  # noqa: E402
    DEFAULT_LABELS_CSV,
    DEFAULT_PREDICTIONS_JSON,
    _safe_div,
    load_predictions,
)

SCHEMA_VERSION = "1.0"
BENCHMARK_DIR = PROJECT_ROOT / "benchmark"
AI_REVIEW_CSV = BENCHMARK_DIR / "independent_ai_source_review.csv"

REFERENCE_LABELS = frozenset(
    {
        "confirmed_risky",
        "confirmed_non_risky",
        "uncertain",
        "insufficient_evidence",
    }
)
ELIGIBLE_REFERENCE_LABELS = frozenset({"confirmed_risky", "confirmed_non_risky"})
EXCLUDED_REFERENCE_LABELS = frozenset({"uncertain", "insufficient_evidence"})

PROVENANCE_CATEGORIES = frozenset(
    {
        "independent_verified",
        "AI_assisted_exploratory",
        "synthetic_test_fixture",
        "unverified",
    }
)

VALID_RISK_LEVELS = frozenset({"HIGH", "MEDIUM", "LOW"})
POSITIVE_RISK_LEVELS = frozenset({"HIGH", "MEDIUM"})
NEGATIVE_RISK_LEVELS = frozenset({"LOW"})

UNAVAILABLE_METRICS_MESSAGE = (
    "Independent accuracy metrics unavailable: "
    "insufficient independently verified ground-truth labels."
)

STATIC_ANALYSIS_LIMITATIONS = (
    "Risk scores (0-100) are static heuristic rankings, not proven probabilities of runtime failure.",
    "External repositories are analyzed strictly via read-only AST parsing; analyzed source code is never imported or executed.",
    "Dynamic flag expressions, unmodeled runtime/IPC/DB state, and external worker/frontend execution remain unresolved.",
)

PINNED_EXTERNAL_REPOSITORIES: dict[str, dict[str, str]] = {
    "hypothesis/h": {
        "repository": "hypothesis/h",
        "repository_url": "https://github.com/hypothesis/h",
        "repository_commit": "30ef997a35b1570748e4b015cecba707727a1f15",
        "dir_name": "h",
    },
    "mozilla/kitsune": {
        "repository": "mozilla/kitsune",
        "repository_url": "https://github.com/mozilla/kitsune",
        "repository_commit": "b17e2457a9e6e875f7524dbd0605a2880a3b7a23",
        "dir_name": "kitsune",
    },
    "readthedocs/readthedocs.org": {
        "repository": "readthedocs/readthedocs.org",
        "repository_url": "https://github.com/readthedocs/readthedocs.org",
        "repository_commit": "6bf287910ec97e59e3afed4451555150bd8c28c1",
        "dir_name": "readthedocs.org",
    },
}


class ResearchEvaluationError(ValueError):
    """Raised when evaluation records or repository provenance fail validation."""


@dataclass(frozen=True)
class ResearchEvaluationRecord:
    """One machine-readable pair record in the research evaluation dataset."""

    repository_url: str
    repository_commit: str
    python_version: str
    analyzer_commit: str
    analysis_configuration: dict[str, Any]
    pair_id: str
    flag_a: str
    flag_b: str
    predicted_risk: str
    predicted_score: int
    prediction_evidence: list[dict[str, Any]]
    reference_label: str
    label_provenance: str
    verification_status: str
    label_evidence: list[str] | str
    uncertainty_notes: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class RepositoryRunMetadata:
    """Reproducibility telemetry recorded for one pinned repository analysis run."""

    repository: str
    repository_url: str
    repository_commit: str
    analyzer_commit: str
    python_version: str
    analysis_configuration: dict[str, Any]
    flag_count: int
    candidate_pair_count: int
    risk_distribution: dict[str, int]
    analysis_execution_time_ms: float
    warnings: list[str] = field(default_factory=list)
    limitations: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def default_analysis_configuration(*, skip_syntax_errors: bool = True) -> dict[str, Any]:
    """Return canonical immutable analyzer settings used for reproducibility."""
    return {
        "static_only": True,
        "skip_syntax_errors": bool(skip_syntax_errors),
        "single_parse_ast": True,
        "medium_risk_threshold": MEDIUM_RISK_THRESHOLD,
        "high_risk_threshold": HIGH_RISK_THRESHOLD,
    }


def resolve_git_commit(repo_path: Path) -> str | None:
    """Return resolved 40-char HEAD SHA for a local Git checkout, or None."""
    if not (repo_path / ".git").exists():
        return None
    proc = subprocess.run(
        ["git", "-C", str(repo_path), "rev-parse", "HEAD"],
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        return None
    sha = proc.stdout.strip()
    return sha or None


def resolve_analyzer_commit() -> str:
    """Resolve current FlagLens repository commit SHA cleanly."""
    return resolve_git_commit(PROJECT_ROOT) or "unknown"


def _clean_text(value: Any) -> str:
    return "" if value is None else str(value).strip()


def validate_record(record: ResearchEvaluationRecord | dict[str, Any]) -> ResearchEvaluationRecord:
    """Validate required fields, provenance, risk levels, and anti-leakage rules."""
    if isinstance(record, dict):
        required_keys = {
            "repository_url",
            "repository_commit",
            "python_version",
            "analyzer_commit",
            "analysis_configuration",
            "pair_id",
            "flag_a",
            "flag_b",
            "predicted_risk",
            "predicted_score",
            "prediction_evidence",
            "reference_label",
            "label_provenance",
            "verification_status",
            "label_evidence",
        }
        missing = sorted(k for k in required_keys if k not in record)
        if missing:
            raise ResearchEvaluationError(
                f"Evaluation record missing required field(s): {', '.join(missing)}"
            )
        raw_score = record["predicted_score"]
        if isinstance(raw_score, bool) or not isinstance(raw_score, (int, float)):
            raise ResearchEvaluationError(
                f"{_clean_text(record.get('pair_id')) or '<unknown>'}: predicted_score must be an integer."
            )
        rec = ResearchEvaluationRecord(
            repository_url=_clean_text(record["repository_url"]),
            repository_commit=_clean_text(record["repository_commit"]),
            python_version=_clean_text(record["python_version"]),
            analyzer_commit=_clean_text(record["analyzer_commit"]),
            analysis_configuration=dict(record["analysis_configuration"]),
            pair_id=_clean_text(record["pair_id"]),
            flag_a=_clean_text(record["flag_a"]),
            flag_b=_clean_text(record["flag_b"]),
            predicted_risk=_clean_text(record["predicted_risk"]),
            predicted_score=int(raw_score),
            prediction_evidence=list(record["prediction_evidence"]),
            reference_label=_clean_text(record["reference_label"]),
            label_provenance=_clean_text(record["label_provenance"]),
            verification_status=_clean_text(record["verification_status"]),
            label_evidence=record["label_evidence"],
            uncertainty_notes=_clean_text(record.get("uncertainty_notes")),
        )
    else:
        rec = record

    if not rec.pair_id:
        raise ResearchEvaluationError("pair_id must be a non-empty string.")
    if not rec.repository_url.strip():
        raise ResearchEvaluationError(f"{rec.pair_id}: repository_url is required.")
    if not rec.repository_commit.strip():
        raise ResearchEvaluationError(f"{rec.pair_id}: repository_commit is required.")
    if not rec.python_version.strip():
        raise ResearchEvaluationError(f"{rec.pair_id}: python_version is required.")
    if not rec.analyzer_commit.strip():
        raise ResearchEvaluationError(f"{rec.pair_id}: analyzer_commit is required.")
    if not rec.flag_a.strip() or not rec.flag_b.strip():
        raise ResearchEvaluationError(f"{rec.pair_id}: flag_a and flag_b are required.")

    if rec.predicted_risk not in VALID_RISK_LEVELS:
        raise ResearchEvaluationError(
            f"{rec.pair_id}: invalid predicted_risk {rec.predicted_risk!r}. "
            f"Allowed values: {', '.join(sorted(VALID_RISK_LEVELS))}."
        )
    if not (0 <= rec.predicted_score <= 100):
        raise ResearchEvaluationError(
            f"{rec.pair_id}: predicted_score must be in [0, 100], got {rec.predicted_score!r}."
        )

    if not rec.label_provenance.strip():
        raise ResearchEvaluationError(f"{rec.pair_id}: missing label_provenance.")
    if rec.label_provenance not in PROVENANCE_CATEGORIES:
        raise ResearchEvaluationError(
            f"{rec.pair_id}: invalid label_provenance {rec.label_provenance!r}. "
            f"Allowed values: {', '.join(sorted(PROVENANCE_CATEGORIES))}."
        )

    if not rec.reference_label.strip():
        raise ResearchEvaluationError(f"{rec.pair_id}: missing reference_label.")
    if rec.reference_label not in REFERENCE_LABELS:
        raise ResearchEvaluationError(
            f"{rec.pair_id}: invalid reference_label {rec.reference_label!r}. "
            f"Allowed values: {', '.join(sorted(REFERENCE_LABELS))}."
        )

    return rec


def validate_records(
    records: list[ResearchEvaluationRecord | dict[str, Any]],
) -> list[ResearchEvaluationRecord]:
    """Validate all records and enforce unique pair_id across the dataset."""
    validated: list[ResearchEvaluationRecord] = []
    seen_ids: set[str] = set()
    for raw in records:
        rec = validate_record(raw)
        if rec.pair_id in seen_ids:
            raise ResearchEvaluationError(f"Duplicate pair_id detected: '{rec.pair_id}'.")
        seen_ids.add(rec.pair_id)
        validated.append(rec)
    return validated


def record_from_prediction(
    *,
    repository_url: str,
    repository_commit: str,
    pair_id: str,
    flag_a: str,
    flag_b: str,
    predicted_risk: str,
    predicted_score: int,
    prediction_evidence: list[dict[str, Any]],
    analyzer_commit: str | None = None,
    python_version: str | None = None,
    analysis_configuration: dict[str, Any] | None = None,
    uncertainty_notes: str = "Awaiting independent human source verification.",
) -> ResearchEvaluationRecord:
    """Create an unverified record from a prediction without auto-labeling ground truth."""
    return validate_record(
        ResearchEvaluationRecord(
            repository_url=repository_url,
            repository_commit=repository_commit,
            python_version=python_version or platform.python_version(),
            analyzer_commit=analyzer_commit or resolve_analyzer_commit(),
            analysis_configuration=(
                analysis_configuration or default_analysis_configuration()
            ),
            pair_id=pair_id,
            flag_a=flag_a,
            flag_b=flag_b,
            predicted_risk=predicted_risk,
            predicted_score=predicted_score,
            prediction_evidence=prediction_evidence,
            reference_label="insufficient_evidence",
            label_provenance="unverified",
            verification_status="pending",
            label_evidence=[],
            uncertainty_notes=uncertainty_notes,
        )
    )


def _binary_metrics_for_subset(eligible: list[ResearchEvaluationRecord]) -> dict[str, Any]:
    tp = fp = tn = fn = 0
    for rec in eligible:
        pred_pos = rec.predicted_risk in POSITIVE_RISK_LEVELS
        truth_pos = rec.reference_label == "confirmed_risky"
        if truth_pos and pred_pos:
            tp += 1
        elif not truth_pos and pred_pos:
            fp += 1
        elif not truth_pos and not pred_pos:
            tn += 1
        else:
            fn += 1

    precision = _safe_div(tp, tp + fp)
    recall = _safe_div(tp, tp + fn)
    if precision is None or recall is None:
        f1_score: float | None = None
    elif (precision + recall) == 0.0:
        f1_score = 0.0
    else:
        f1_score = round((2.0 * precision * recall) / (precision + recall), 4)

    return {
        "tp": tp,
        "fp": fp,
        "tn": tn,
        "fn": fn,
        "precision": precision,
        "recall": recall,
        "f1_score": f1_score,
        "confusion_matrix": {
            "actual_positive": {"predicted_positive": tp, "predicted_negative": fn},
            "actual_negative": {"predicted_positive": fp, "predicted_negative": tn},
        },
    }


def _exclusion_reason(rec: ResearchEvaluationRecord) -> str | None:
    """Return exclusion reason string if record is ineligible for independent metrics."""
    if rec.label_provenance == "synthetic_test_fixture":
        return "synthetic_test_fixture"
    if rec.label_provenance == "AI_assisted_exploratory":
        return "AI_assisted_exploratory"
    if rec.label_provenance == "unverified":
        return "unverified"
    if rec.reference_label == "uncertain":
        return "uncertain"
    if rec.reference_label == "insufficient_evidence":
        return "insufficient_evidence"
    if rec.label_provenance == "independent_verified" and rec.reference_label in ELIGIBLE_REFERENCE_LABELS:
        return None
    return "unverified"


def compute_research_metrics(
    records: list[ResearchEvaluationRecord | dict[str, Any]],
) -> dict[str, Any]:
    """Compute provenance-gated independent accuracy metrics and separate synthetic stats."""
    validated = validate_records(records)

    eligible: list[ResearchEvaluationRecord] = []
    synthetic_rows: list[ResearchEvaluationRecord] = []
    exclusion_counts: dict[str, int] = {
        "uncertain": 0,
        "insufficient_evidence": 0,
        "AI_assisted_exploratory": 0,
        "unverified": 0,
        "synthetic_test_fixture": 0,
    }
    excluded_items: list[dict[str, str]] = []

    for rec in sorted(validated, key=lambda r: (r.repository_url, r.pair_id)):
        reason = _exclusion_reason(rec)
        if rec.label_provenance == "synthetic_test_fixture":
            synthetic_rows.append(rec)
        if reason is not None:
            exclusion_counts[reason] = exclusion_counts.get(reason, 0) + 1
            excluded_items.append(
                {
                    "pair_id": rec.pair_id,
                    "reference_label": rec.reference_label,
                    "label_provenance": rec.label_provenance,
                    "reason": reason,
                }
            )
            continue
        eligible.append(rec)

    total_records = len(validated)
    eligible_count = len(eligible)
    excluded_count = len(excluded_items)

    if eligible_count == 0:
        independent_section: dict[str, Any] = {
            "status": "UNAVAILABLE",
            "message": UNAVAILABLE_METRICS_MESSAGE,
            "eligible_examples": 0,
            "excluded_examples": excluded_count,
            "tp": 0,
            "fp": 0,
            "tn": 0,
            "fn": 0,
            "precision": None,
            "recall": None,
            "f1_score": None,
            "confusion_matrix": {
                "actual_positive": {"predicted_positive": 0, "predicted_negative": 0},
                "actual_negative": {"predicted_positive": 0, "predicted_negative": 0},
            },
        }
    else:
        metrics = _binary_metrics_for_subset(eligible)
        independent_section = {
            "status": "AVAILABLE",
            "message": "Independent evaluation metrics computed over verified external labels.",
            "eligible_examples": eligible_count,
            "excluded_examples": excluded_count,
            **metrics,
        }

    synthetic_binary = [
        r for r in synthetic_rows if r.reference_label in ELIGIBLE_REFERENCE_LABELS
    ]
    synthetic_section: dict[str, Any] = {
        "excluded_from_independent_metrics": True,
        "total_synthetic_examples": len(synthetic_rows),
        "eligible_synthetic_binary_examples": len(synthetic_binary),
        **(
            _binary_metrics_for_subset(synthetic_binary)
            if synthetic_binary
            else {
                "tp": 0,
                "fp": 0,
                "tn": 0,
                "fn": 0,
                "precision": None,
                "recall": None,
                "f1_score": None,
                "confusion_matrix": {
                    "actual_positive": {"predicted_positive": 0, "predicted_negative": 0},
                    "actual_negative": {"predicted_positive": 0, "predicted_negative": 0},
                },
            }
        ),
    }

    return {
        "total_examples": total_records,
        "eligible_examples": eligible_count,
        "excluded_examples": excluded_count,
        "exclusion_reasons": exclusion_counts,
        "excluded_records": excluded_items,
        "independent_metrics": independent_section,
        "synthetic_fixture_metrics": synthetic_section,
        "binary_mapping": {
            "predictions": {"HIGH": "positive", "MEDIUM": "positive", "LOW": "negative"},
            "reference_labels": {
                "confirmed_risky": "positive",
                "confirmed_non_risky": "negative",
            },
        },
    }


def build_pinned_snapshot_records(
    *,
    labels_csv: Path = DEFAULT_LABELS_CSV,
    predictions_json: Path = DEFAULT_PREDICTIONS_JSON,
    ai_review_csv: Path = AI_REVIEW_CSV,
    analyzer_commit: str | None = None,
    python_version: str | None = None,
) -> list[ResearchEvaluationRecord]:
    """Build schema records from frozen external predictions and blind review sheet.

    AI-assisted notes are surfaced strictly for context (or annotated with
    `AI_assisted_exploratory` provenance when a reviewer row is absent), never
    upgraded to `independent_verified`.
    """
    preds = load_predictions(predictions_json)
    ai_notes_by_pair: dict[str, dict[str, str]] = {}
    if ai_review_csv.is_file():
        with ai_review_csv.open("r", encoding="utf-8", newline="") as handle:
            for row in csv.DictReader(handle):
                pid = (row.get("pair_id") or "").strip()
                if pid:
                    ai_notes_by_pair[pid] = row

    resolved_analyzer = analyzer_commit or resolve_analyzer_commit()
    py_ver = python_version or platform.python_version()
    config = default_analysis_configuration(skip_syntax_errors=True)

    records: list[ResearchEvaluationRecord] = []
    with labels_csv.open("r", encoding="utf-8", newline="") as handle:
        for row in csv.DictReader(handle):
            pid = (row.get("pair_id") or "").strip()
            pred = preds[pid]
            repo_slug = str(pred["repository"]).strip()
            repo_meta = PINNED_EXTERNAL_REPOSITORIES.get(repo_slug, {})
            repo_url = repo_meta.get("repository_url", f"https://github.com/{repo_slug}")
            flags = list(pred.get("flags", []))
            flag_a = (row.get("flag_a") or (flags[0] if len(flags) >= 1 else "")).strip()
            flag_b = (row.get("flag_b") or (flags[1] if len(flags) >= 2 else "")).strip()

            human_label = (row.get("reviewer_label") or "").strip().upper()
            ai_row = ai_notes_by_pair.get(pid, {})
            if human_label in {"POSITIVE", "NEGATIVE", "AMBIGUOUS", "UNSUPPORTED"}:
                label_map = {
                    "POSITIVE": "confirmed_risky",
                    "NEGATIVE": "confirmed_non_risky",
                    "AMBIGUOUS": "uncertain",
                    "UNSUPPORTED": "insufficient_evidence",
                }
                ref_label = label_map[human_label]
                provenance = "independent_verified"
                verif_status = "verified"
                evidence = [
                    x.strip()
                    for x in (row.get("relevant_source_locations") or "").split(";")
                    if x.strip()
                ]
                uncertainty = (row.get("reviewer_explanation") or "").strip()
            elif ai_row:
                ai_label = (ai_row.get("ai_suggested_label") or "").strip().upper()
                ai_map = {
                    "POSITIVE": "confirmed_risky",
                    "NEGATIVE": "confirmed_non_risky",
                    "AMBIGUOUS": "uncertain",
                    "UNSUPPORTED": "insufficient_evidence",
                }
                ref_label = ai_map.get(ai_label, "insufficient_evidence")
                provenance = "AI_assisted_exploratory"
                verif_status = "pending"
                evidence = [
                    x.strip()
                    for x in (ai_row.get("source_references") or "").split(";")
                    if x.strip()
                ]
                missing = (ai_row.get("missing_evidence") or "").strip()
                uncertainty = (
                    f"AI-assisted exploratory assessment only (human ground truth unavailable). "
                    f"{missing}".strip()
                )
            else:
                ref_label = "insufficient_evidence"
                provenance = "unverified"
                verif_status = "pending"
                evidence = []
                uncertainty = "Human ground-truth review pending."

            records.append(
                validate_record(
                    ResearchEvaluationRecord(
                        repository_url=repo_url,
                        repository_commit=str(pred["commit_sha"]).strip(),
                        python_version=py_ver,
                        analyzer_commit=resolved_analyzer,
                        analysis_configuration=config,
                        pair_id=pid,
                        flag_a=flag_a,
                        flag_b=flag_b,
                        predicted_risk=str(pred["risk_level"]).strip(),
                        predicted_score=int(pred["risk_score"]),
                        prediction_evidence=[
                            {
                                "signal_type": "SNAPSHOT_SUMMARY",
                                "affected_modules": pred.get("affected_modules", []),
                                "affected_functions": pred.get("affected_functions", []),
                                "score_breakdown": pred.get("score_breakdown", {}),
                            }
                        ],
                        reference_label=ref_label,
                        label_provenance=provenance,
                        verification_status=verif_status,
                        label_evidence=evidence,
                        uncertainty_notes=uncertainty,
                    )
                )
            )
    return records


def evaluate_pinned_repository(
    repo_key: str,
    checkout_dir: Path,
    *,
    labels_csv: Path = DEFAULT_LABELS_CSV,
    ai_review_csv: Path = AI_REVIEW_CSV,
    analyzer_commit: str | None = None,
    python_version: str | None = None,
) -> tuple[RepositoryRunMetadata, list[ResearchEvaluationRecord]]:
    """Run read-only static FlagLens analysis on a pinned external checkout."""
    if repo_key not in PINNED_EXTERNAL_REPOSITORIES:
        raise ResearchEvaluationError(
            f"Unsupported repository '{repo_key}'. Supported pinned repositories: "
            f"{', '.join(sorted(PINNED_EXTERNAL_REPOSITORIES))}."
        )
    repo_spec = PINNED_EXTERNAL_REPOSITORIES[repo_key]
    repo_path = Path(checkout_dir)
    if not repo_path.is_dir():
        raise ResearchEvaluationError(
            f"Pinned checkout directory not found for {repo_key}: {repo_path}"
        )

    actual_commit = resolve_git_commit(repo_path)
    expected_commit = repo_spec["repository_commit"]
    if actual_commit != expected_commit:
        raise ResearchEvaluationError(
            f"{repo_key}: expected pinned commit {expected_commit}, found {actual_commit!r}."
        )

    config = default_analysis_configuration(skip_syntax_errors=True)
    py_ver = python_version or platform.python_version()
    resolved_analyzer = analyzer_commit or resolve_analyzer_commit()

    t0 = time.perf_counter()
    parsed_project = parse_project(repo_path)
    bundle = discover_flags_with_bundle(
        repo_path,
        parsed_project=parsed_project,
        skip_syntax_errors=True,
    )
    graph = build_graph(
        repo_path,
        parsed_project=parsed_project,
        discovery_bundle=bundle,
        skip_syntax_errors=True,
    )
    unsupported_constructs = collect_unsupported_constructs(
        repo_path,
        parsed_project=parsed_project,
    )
    risk_report = detect_risks(
        repo_path,
        skip_syntax_errors=True,
        parsed_project=parsed_project,
        discovery_bundle=bundle,
        precomputed_graph=graph,
    )
    elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)

    diagnostics = bundle.diagnostics
    warnings = list(diagnostics.warnings)
    if diagnostics.unsupported_patterns:
        warnings.append(
            f"Detected {len(diagnostics.unsupported_patterns)} unsupported/dynamic flag call pattern(s)."
        )
    if unsupported_constructs:
        warnings.append(
            f"Detected {len(unsupported_constructs)} unresolved structural construct(s) (e.g., MRO/dynamic dispatch)."
        )

    unique_flags = sorted({u.flag_name for u in bundle.usages})
    metadata = RepositoryRunMetadata(
        repository=repo_spec["repository"],
        repository_url=repo_spec["repository_url"],
        repository_commit=expected_commit,
        analyzer_commit=resolved_analyzer,
        python_version=py_ver,
        analysis_configuration=config,
        flag_count=len(unique_flags),
        candidate_pair_count=risk_report.total_pairs_analyzed,
        risk_distribution={
            "high": int(risk_report.summary.get("high", 0)),
            "medium": int(risk_report.summary.get("medium", 0)),
            "low": int(risk_report.summary.get("low", 0)),
        },
        analysis_execution_time_ms=elapsed_ms,
        warnings=warnings,
        limitations=list(STATIC_ANALYSIS_LIMITATIONS),
    )

    # Index blind candidate rows & AI notes for matching tracked pairs
    candidate_by_pair: dict[frozenset[str], dict[str, str]] = {}
    if labels_csv.is_file():
        with labels_csv.open("r", encoding="utf-8", newline="") as handle:
            for row in csv.DictReader(handle):
                if (row.get("repository") or "").strip() == repo_key:
                    fa = (row.get("flag_a") or "").strip()
                    fb = (row.get("flag_b") or "").strip()
                    if fa and fb:
                        candidate_by_pair[frozenset({fa, fb})] = row

    ai_by_id: dict[str, dict[str, str]] = {}
    if ai_review_csv.is_file():
        with ai_review_csv.open("r", encoding="utf-8", newline="") as handle:
            for row in csv.DictReader(handle):
                pid = (row.get("pair_id") or "").strip()
                if pid:
                    ai_by_id[pid] = row

    records: list[ResearchEvaluationRecord] = []
    for item in risk_report.risks:
        fa, fb = item.flags[0], item.flags[1]
        canonical_key = frozenset({fa, fb})
        cand = candidate_by_pair.get(canonical_key)
        stable_pair_id = cand["pair_id"].strip() if cand else f"{repo_key}::{item.pair_id}"
        ev_dicts = [ev.to_dict() for ev in item.evidence]

        if cand and (cand.get("reviewer_label") or "").strip():
            human = cand["reviewer_label"].strip().upper()
            label_map = {
                "POSITIVE": "confirmed_risky",
                "NEGATIVE": "confirmed_non_risky",
                "AMBIGUOUS": "uncertain",
                "UNSUPPORTED": "insufficient_evidence",
            }
            ref_label = label_map[human]
            provenance = "independent_verified"
            verif_status = "verified"
            label_ev: list[str] = [
                x.strip()
                for x in (cand.get("relevant_source_locations") or "").split(";")
                if x.strip()
            ]
            notes = (cand.get("reviewer_explanation") or "").strip()
        elif cand and cand["pair_id"].strip() in ai_by_id:
            ai_row = ai_by_id[cand["pair_id"].strip()]
            ai_map = {
                "POSITIVE": "confirmed_risky",
                "NEGATIVE": "confirmed_non_risky",
                "AMBIGUOUS": "uncertain",
                "UNSUPPORTED": "insufficient_evidence",
            }
            ref_label = ai_map.get(
                (ai_row.get("ai_suggested_label") or "").strip().upper(),
                "insufficient_evidence",
            )
            provenance = "AI_assisted_exploratory"
            verif_status = "pending"
            label_ev = [
                x.strip()
                for x in (ai_row.get("source_references") or "").split(";")
                if x.strip()
            ]
            notes = (
                "AI-assisted exploratory review (human ground truth unavailable). "
                + (ai_row.get("missing_evidence") or "").strip()
            ).strip()
        else:
            ref_label = "insufficient_evidence"
            provenance = "unverified"
            verif_status = "pending"
            label_ev = []
            notes = "No independent human ground-truth label recorded."

        records.append(
            validate_record(
                ResearchEvaluationRecord(
                    repository_url=repo_spec["repository_url"],
                    repository_commit=expected_commit,
                    python_version=py_ver,
                    analyzer_commit=resolved_analyzer,
                    analysis_configuration=config,
                    pair_id=stable_pair_id,
                    flag_a=cand["flag_a"].strip() if cand else fa,
                    flag_b=cand["flag_b"].strip() if cand else fb,
                    predicted_risk=item.risk_level,
                    predicted_score=int(item.risk_score),
                    prediction_evidence=ev_dicts,
                    reference_label=ref_label,
                    label_provenance=provenance,
                    verification_status=verif_status,
                    label_evidence=label_ev,
                    uncertainty_notes=notes,
                )
            )
        )

    return metadata, records


def generate_research_report(
    records: list[ResearchEvaluationRecord | dict[str, Any]],
    *,
    repository_metadata: list[RepositoryRunMetadata | dict[str, Any]] | None = None,
    deterministic: bool = True,
) -> dict[str, Any]:
    """Generate a complete machine-readable research evaluation report."""
    validated_records = validate_records(records)
    sorted_records = sorted(validated_records, key=lambda r: (r.repository_url, r.pair_id))
    metrics_payload = compute_research_metrics(sorted_records)

    meta_dicts: list[dict[str, Any]] = []
    for item in repository_metadata or []:
        meta_dicts.append(item.to_dict() if hasattr(item, "to_dict") else dict(item))
    meta_dicts.sort(key=lambda m: (str(m.get("repository_url", "")), str(m.get("repository_commit", ""))))

    report: dict[str, Any] = {
        "schema_version": SCHEMA_VERSION,
        "deterministic": bool(deterministic),
        "generated_at": (
            "deterministic"
            if deterministic
            else datetime.now(timezone.utc).astimezone().isoformat(timespec="seconds")
        ),
        "repositories": meta_dicts,
        "evaluation": metrics_payload,
        "records": [rec.to_dict() for rec in sorted_records],
    }
    return report


def serialize_report(report: dict[str, Any], *, deterministic: bool = True) -> str:
    """Serialize report to JSON, enforcing sorted keys when deterministic=True."""
    return json.dumps(report, indent=2, sort_keys=bool(deterministic)) + "\n"


def _discover_local_pinned_checkouts(external_root: Path | None) -> dict[str, Path]:
    if external_root is None or not external_root.is_dir():
        return {}
    found: dict[str, Path] = {}
    for repo_key, spec in PINNED_EXTERNAL_REPOSITORIES.items():
        cand = external_root / spec["dir_name"]
        if cand.is_dir():
            found[repo_key] = cand
    return found


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Run FlagLens reproducible research evaluation without fabricating external labels."
    )
    parser.add_argument(
        "--external-root",
        type=Path,
        default=None,
        help="Optional root containing pinned local checkouts (h, kitsune, readthedocs.org).",
    )
    parser.add_argument("--json-out", type=Path, default=None)
    parser.add_argument("--deterministic", action="store_true", default=True)
    args = parser.parse_args(argv)

    try:
        repo_paths = _discover_local_pinned_checkouts(args.external_root)
        metadata_list: list[RepositoryRunMetadata] = []
        records: list[ResearchEvaluationRecord] = []

        if repo_paths:
            for repo_key in sorted(repo_paths):
                meta, repo_recs = evaluate_pinned_repository(repo_key, repo_paths[repo_key])
                metadata_list.append(meta)
                records.extend(repo_recs)
        else:
            records = build_pinned_snapshot_records()

        report = generate_research_report(
            records,
            repository_metadata=metadata_list,
            deterministic=args.deterministic,
        )
    except ResearchEvaluationError as exc:
        print(f"Research evaluation error: {exc}", file=sys.stderr)
        return 1

    ind = report["evaluation"]["independent_metrics"]
    print(f"Research Evaluation Status: {ind['status']} - {ind['message']}")
    print(
        f"Total={report['evaluation']['total_examples']} | "
        f"Eligible={report['evaluation']['eligible_examples']} | "
        f"Excluded={report['evaluation']['excluded_examples']} | "
        f"Reasons={report['evaluation']['exclusion_reasons']}"
    )
    if metadata_list:
        for meta in metadata_list:
            print(
                f"  Repo={meta.repository}@{meta.repository_commit[:7]} "
                f"flags={meta.flag_count} pairs={meta.candidate_pair_count} "
                f"dist={meta.risk_distribution} time_ms={meta.analysis_execution_time_ms}"
            )

    if args.json_out is not None:
        args.json_out.parent.mkdir(parents=True, exist_ok=True)
        args.json_out.write_text(
            serialize_report(report, deterministic=args.deterministic),
            encoding="utf-8",
        )
        print(f"Wrote research report to {args.json_out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
