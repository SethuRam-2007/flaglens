"""Regression tests for the Priority 0 Reproducible Research Evaluation Framework.

Covers all 12 required schema, provenance, exclusion, zero-denominator,
synthetic isolation, and deterministic reporting checks, plus pinned snapshot
and local repository guards without fabricating external ground-truth labels.

From the flaglens folder:

    python backend/test_research_evaluation.py
"""

from __future__ import annotations

import json
from pathlib import Path
import subprocess
import sys
import tempfile

BACKEND_DIR = Path(__file__).resolve().parent
PROJECT_ROOT = BACKEND_DIR.parent
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from evaluate_research import (  # noqa: E402
    UNAVAILABLE_METRICS_MESSAGE,
    RepositoryRunMetadata,
    ResearchEvaluationError,
    ResearchEvaluationRecord,
    build_pinned_snapshot_records,
    compute_research_metrics,
    default_analysis_configuration,
    evaluate_pinned_repository,
    generate_research_report,
    record_from_prediction,
    serialize_report,
    validate_record,
)


def _rec(
    pair_id: str,
    *,
    predicted_risk: str = "LOW",
    predicted_score: int = 10,
    reference_label: str = "confirmed_non_risky",
    label_provenance: str = "independent_verified",
    verification_status: str = "verified",
    repository_url: str = "https://github.com/example/repo",
    repository_commit: str = "a" * 40,
) -> ResearchEvaluationRecord:
    return validate_record(
        ResearchEvaluationRecord(
            repository_url=repository_url,
            repository_commit=repository_commit,
            python_version="3.14.7",
            analyzer_commit="3b76b5d",
            analysis_configuration=default_analysis_configuration(),
            pair_id=pair_id,
            flag_a=f"FLAG_A_{pair_id}",
            flag_b=f"FLAG_B_{pair_id}",
            predicted_risk=predicted_risk,
            predicted_score=predicted_score,
            prediction_evidence=[{"signal_type": "SHARED_FUNCTION", "points": predicted_score}],
            reference_label=reference_label,
            label_provenance=label_provenance,
            verification_status=verification_status,
            label_evidence=["src/module.py:10-20"],
            uncertainty_notes="",
        )
    )


def check_tp_tn_fp_fn_and_precision_recall_f1() -> None:
    """Tests 1 & 2: binary mapping (HIGH/MEDIUM -> positive, LOW -> negative) and P/R/F1."""
    records = [
        _rec("p1", predicted_risk="HIGH", predicted_score=85, reference_label="confirmed_risky"),      # TP
        _rec("p2", predicted_risk="MEDIUM", predicted_score=40, reference_label="confirmed_risky"),    # TP
        _rec("p3", predicted_risk="MEDIUM", predicted_score=38, reference_label="confirmed_non_risky"),# FP
        _rec("p4", predicted_risk="LOW", predicted_score=20, reference_label="confirmed_non_risky"),   # TN
        _rec("p5", predicted_risk="LOW", predicted_score=15, reference_label="confirmed_risky"),       # FN
    ]
    res = compute_research_metrics(records)
    ind = res["independent_metrics"]
    assert ind["status"] == "AVAILABLE"
    assert ind["tp"] == 2 and ind["fp"] == 1 and ind["tn"] == 1 and ind["fn"] == 1, ind
    assert ind["precision"] == 0.6667, ind
    assert ind["recall"] == 0.6667, ind
    assert ind["f1_score"] == 0.6667, ind
    assert ind["confusion_matrix"] == {
        "actual_positive": {"predicted_positive": 2, "predicted_negative": 1},
        "actual_negative": {"predicted_positive": 1, "predicted_negative": 1},
    }
    assert res["eligible_examples"] == 5
    assert res["excluded_examples"] == 0


def check_zero_denominator_handling() -> None:
    """Test 3: zero denominators and zero eligible labels never raise ZeroDivisionError."""
    # Case A: only confirmed_non_risky, all predicted LOW -> TP=0, FP=0 -> P=None, R=None, F1=None
    res_zero_both = compute_research_metrics(
        [_rec("z1", predicted_risk="LOW", reference_label="confirmed_non_risky")]
    )
    ind_a = res_zero_both["independent_metrics"]
    assert ind_a["precision"] is None
    assert ind_a["recall"] is None
    assert ind_a["f1_score"] is None

    # Case B: all confirmed_non_risky with 1 FP -> recall None (0 positives), precision 0.0
    res_zero_pos = compute_research_metrics(
        [
            _rec("z2", predicted_risk="MEDIUM", predicted_score=40, reference_label="confirmed_non_risky"),
            _rec("z3", predicted_risk="LOW", reference_label="confirmed_non_risky"),
        ]
    )
    ind_b = res_zero_pos["independent_metrics"]
    assert ind_b["fp"] == 1 and ind_b["tn"] == 1
    assert ind_b["precision"] == 0.0
    assert ind_b["recall"] is None
    assert ind_b["f1_score"] is None

    # Case C: TP=0, FP=1, FN=1 -> precision=0.0, recall=0.0, f1_score=0.0 (not ZeroDivisionError)
    res_zero_f1 = compute_research_metrics(
        [
            _rec("z4", predicted_risk="HIGH", predicted_score=75, reference_label="confirmed_non_risky"),
            _rec("z5", predicted_risk="LOW", predicted_score=10, reference_label="confirmed_risky"),
        ]
    )
    ind_c = res_zero_f1["independent_metrics"]
    assert ind_c["precision"] == 0.0 and ind_c["recall"] == 0.0 and ind_c["f1_score"] == 0.0

    # Case D: zero eligible independent labels -> explicit UNAVAILABLE message
    res_none = compute_research_metrics(
        [
            _rec(
                "z6",
                reference_label="insufficient_evidence",
                label_provenance="unverified",
                verification_status="pending",
            )
        ]
    )
    ind_d = res_none["independent_metrics"]
    assert ind_d["status"] == "UNAVAILABLE"
    assert ind_d["message"] == UNAVAILABLE_METRICS_MESSAGE
    assert res_none["eligible_examples"] == 0


def check_exclusions_and_synthetic_separation() -> None:
    """Tests 4, 5, 6, 7: uncertain, insufficient_evidence, AI_assisted_exploratory, and synthetic exclusion."""
    records = [
        _rec("e1", predicted_risk="HIGH", predicted_score=90, reference_label="confirmed_risky"),
        _rec("e2", predicted_risk="HIGH", predicted_score=80, reference_label="uncertain"),
        _rec("e3", predicted_risk="MEDIUM", predicted_score=45, reference_label="insufficient_evidence"),
        _rec(
            "e4",
            predicted_risk="HIGH",
            predicted_score=85,
            reference_label="confirmed_risky",
            label_provenance="AI_assisted_exploratory",
            verification_status="pending",
        ),
        _rec(
            "e5",
            predicted_risk="LOW",
            predicted_score=10,
            reference_label="confirmed_non_risky",
            label_provenance="unverified",
            verification_status="pending",
        ),
        _rec(
            "syn1",
            predicted_risk="LOW",
            predicted_score=10,
            reference_label="confirmed_risky",  # synthetic FN must NOT lower independent recall!
            label_provenance="synthetic_test_fixture",
            verification_status="verified",
        ),
        _rec(
            "syn2",
            predicted_risk="HIGH",
            predicted_score=90,
            reference_label="confirmed_non_risky",  # synthetic FP must NOT affect independent precision!
            label_provenance="synthetic_test_fixture",
            verification_status="verified",
        ),
    ]

    res = compute_research_metrics(records)
    assert res["total_examples"] == 7
    assert res["eligible_examples"] == 1
    assert res["excluded_examples"] == 6
    assert res["exclusion_reasons"] == {
        "uncertain": 1,
        "insufficient_evidence": 1,
        "AI_assisted_exploratory": 1,
        "unverified": 1,
        "synthetic_test_fixture": 2,
    }, res["exclusion_reasons"]

    # Independent metrics reflect ONLY e1 (100% precision & recall), uncontaminated by e2..e5 or syn1..syn2
    ind = res["independent_metrics"]
    assert ind["tp"] == 1 and ind["fp"] == 0 and ind["tn"] == 0 and ind["fn"] == 0
    assert ind["precision"] == 1.0 and ind["recall"] == 1.0 and ind["f1_score"] == 1.0

    # Synthetic fixtures reported strictly separately
    syn = res["synthetic_fixture_metrics"]
    assert syn["excluded_from_independent_metrics"] is True
    assert syn["total_synthetic_examples"] == 2
    assert syn["fn"] == 1 and syn["fp"] == 1


def check_validation_failures() -> None:
    """Tests 8, 9, 10, 11: missing provenance, invalid risk, duplicate pair_id, missing commit."""
    valid_dict = _rec("v1").to_dict()

    # 8a. Missing label_provenance key
    no_prov = dict(valid_dict)
    del no_prov["label_provenance"]
    try:
        compute_research_metrics([no_prov])
        raise AssertionError("Expected ResearchEvaluationError for missing label_provenance")
    except ResearchEvaluationError:
        pass

    # 8b. Blank or None label_provenance
    for bad_prov in ("", "   ", None, "human_guess"):
        bad = dict(valid_dict, label_provenance=bad_prov)
        try:
            compute_research_metrics([bad])
            raise AssertionError(f"Expected error for label_provenance={bad_prov!r}")
        except ResearchEvaluationError:
            pass

    # 9. Invalid predicted_risk classification
    for bad_risk in ("CRITICAL", "INFO", "", None):
        bad = dict(valid_dict, predicted_risk=bad_risk)
        try:
            compute_research_metrics([bad])
            raise AssertionError(f"Expected error for predicted_risk={bad_risk!r}")
        except ResearchEvaluationError:
            pass

    # 10. Duplicate pair_id
    try:
        compute_research_metrics([_rec("dup1"), _rec("dup1")])
        raise AssertionError("Expected ResearchEvaluationError for duplicate pair_id")
    except ResearchEvaluationError:
        pass

    # 11. Missing or blank repository_commit
    no_commit = dict(valid_dict)
    del no_commit["repository_commit"]
    try:
        compute_research_metrics([no_commit])
        raise AssertionError("Expected ResearchEvaluationError for missing repository_commit key")
    except ResearchEvaluationError:
        pass
    for blank_sha in ("", "   ", None):
        bad = dict(valid_dict, repository_commit=blank_sha)
        try:
            compute_research_metrics([bad])
            raise AssertionError(f"Expected error for repository_commit={blank_sha!r}")
        except ResearchEvaluationError:
            pass

    # Predictions must never auto-populate confirmed ground truth
    auto_rec = record_from_prediction(
        repository_url="https://github.com/example/repo",
        repository_commit="b" * 40,
        pair_id="auto_01",
        flag_a="A",
        flag_b="B",
        predicted_risk="HIGH",
        predicted_score=90,
        prediction_evidence=[],
    )
    assert auto_rec.reference_label == "insufficient_evidence"
    assert auto_rec.label_provenance == "unverified"
    assert auto_rec.verification_status == "pending"


def check_deterministic_report_and_repo_snapshot() -> None:
    """Test 12: byte-identical deterministic JSON serialization and real snapshot availability."""
    r_b = _rec("z_pair", repository_url="https://github.com/org/repo_b")
    r_a = _rec("a_pair", repository_url="https://github.com/org/repo_a")
    meta_b = RepositoryRunMetadata(
        repository="org/repo_b",
        repository_url="https://github.com/org/repo_b",
        repository_commit="b" * 40,
        analyzer_commit="3b76b5d",
        python_version="3.14.7",
        analysis_configuration=default_analysis_configuration(),
        flag_count=2,
        candidate_pair_count=1,
        risk_distribution={"high": 0, "medium": 0, "low": 1},
        analysis_execution_time_ms=12.5,
    )
    meta_a = RepositoryRunMetadata(
        repository="org/repo_a",
        repository_url="https://github.com/org/repo_a",
        repository_commit="a" * 40,
        analyzer_commit="3b76b5d",
        python_version="3.14.7",
        analysis_configuration=default_analysis_configuration(),
        flag_count=2,
        candidate_pair_count=1,
        risk_distribution={"high": 0, "medium": 0, "low": 1},
        analysis_execution_time_ms=9.0,
    )

    rep1 = serialize_report(
        generate_research_report([r_b, r_a], repository_metadata=[meta_b, meta_a], deterministic=True),
        deterministic=True,
    )
    rep2 = serialize_report(
        generate_research_report([r_a, r_b], repository_metadata=[meta_a, meta_b], deterministic=True),
        deterministic=True,
    )
    assert rep1 == rep2, "Deterministic serialization must produce byte-identical JSON regardless of order."
    parsed = json.loads(rep1)
    assert parsed["generated_at"] == "deterministic"
    assert [r["pair_id"] for r in parsed["records"]] == ["a_pair", "z_pair"]

    # Current repo snapshot must report unavailable independent metrics (11 AI_assisted_exploratory excluded)
    snap = build_pinned_snapshot_records()
    assert len(snap) == 11
    assert all(r.label_provenance == "AI_assisted_exploratory" for r in snap)
    snap_metrics = compute_research_metrics(snap)
    assert snap_metrics["eligible_examples"] == 0
    assert snap_metrics["excluded_examples"] == 11
    assert snap_metrics["independent_metrics"]["status"] == "UNAVAILABLE"
    assert snap_metrics["independent_metrics"]["message"] == UNAVAILABLE_METRICS_MESSAGE

    # Reject arbitrary unsupported repositories cleanly without network fetch
    try:
        evaluate_pinned_repository("arbitrary/unpinned", PROJECT_ROOT)
        raise AssertionError("Expected ResearchEvaluationError for unconfigured repository")
    except ResearchEvaluationError:
        pass

    # Verify CLI deterministic execution writes valid JSON report
    with tempfile.TemporaryDirectory() as tmpdir:
        out_path = Path(tmpdir) / "report.json"
        proc1 = subprocess.run(
            [sys.executable, str(BACKEND_DIR / "evaluate_research.py"), "--json-out", str(out_path)],
            cwd=PROJECT_ROOT,
            capture_output=True,
            text=True,
            check=False,
        )
        assert proc1.returncode == 0, proc1.stderr
        assert UNAVAILABLE_METRICS_MESSAGE in proc1.stdout
        first_bytes = out_path.read_bytes()

        proc2 = subprocess.run(
            [sys.executable, str(BACKEND_DIR / "evaluate_research.py"), "--json-out", str(out_path)],
            cwd=PROJECT_ROOT,
            capture_output=True,
            text=True,
            check=False,
        )
        assert proc2.returncode == 0, proc2.stderr
        assert out_path.read_bytes() == first_bytes


def main() -> int:
    check_tp_tn_fp_fn_and_precision_recall_f1()
    check_zero_denominator_handling()
    check_exclusions_and_synthetic_separation()
    check_validation_failures()
    check_deterministic_report_and_repo_snapshot()
    print("Priority 0 research evaluation schema, provenance, exclusion, and determinism tests: PASSED.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
