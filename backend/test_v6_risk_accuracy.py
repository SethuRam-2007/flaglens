"""Comprehensive regression & accuracy tests for FlagLens v6.

Covers:
1. Nested conditional false-positive fixes (Task 1)
2. Defensive guard reasoning (Task 2)
3. if/elif precedence interaction detection & uncertainty/priority distinction (Task 3)
4. Explainability fields & heuristic disclaimers (Task 7)
5. v5 historical artifact immutability + blind v6 evaluation + ZIP static-only check (Tasks 4-6)

From the flaglens folder:

    python backend/test_v6_risk_accuracy.py
"""

from hashlib import sha256
from io import BytesIO
import json
from pathlib import Path
import shutil
import sys
import tempfile
import zipfile

from fastapi.testclient import TestClient

BACKEND_DIR = Path(__file__).resolve().parent
PROJECT_ROOT = BACKEND_DIR.parent
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from app.api.main import create_app  # noqa: E402
from auth_test_utils import TEST_AUTH_SECRET, authenticated_client  # noqa: E402
from app.explainability.explainer import generate_explanations  # noqa: E402
from app.risk.detector import detect_risks, report_to_dict  # noqa: E402
from evaluate_v6 import run_v6_evaluation  # noqa: E402

SAMPLE_APP = PROJECT_ROOT / "sample_app"

# Canonical LF SHA-256 hashes matching the exact historical Git blobs (platform-independent across CRLF/LF checkouts).
PROTECTED_V5_HASHES = {
    "benchmark/ground_truth.json": "25A12D155D11E41E0A04CF9497B6B610BA0E0194C5019C35E31F768DC31A5EAB",
    "benchmark/results/benchmark_results.json": "7EC4FDF0195839255339C027382096292235C47BB741D0822619DF35DCDF92AF",
    "benchmark/results/confusion_matrix.json": "91153CB9D188B6AF793070E2C56F0D37FDE333E2B06B960C784F43DC37FE1BAB",
    "benchmark/results/pair_predictions.csv": "8F17788727578C0A3821EC15C4B81F6A8D1427C1B7DEB7BA78D6463904279BFE",
    "benchmark/results/summary_metrics.csv": "19C494DD1A2230114E10545910425D96BDC530E9BCB61C539855490B50FB1737",
}


def canonical_sha256(path: Path) -> str:
    """Compute SHA-256 over canonical LF bytes so verification is identical on Windows and Linux."""
    return sha256(path.read_bytes().replace(b"\r\n", b"\n")).hexdigest().upper()


def _find_pair(report, flag_a: str, flag_b: str):
    pair_id = "+".join(sorted([flag_a, flag_b]))
    for item in report.risks:
        if item.pair_id == pair_id:
            return item
    return None


def _analyze_snippet(code: str):
    with tempfile.TemporaryDirectory() as folder:
        (Path(folder) / "app.py").write_text(code, encoding="utf-8")
        return detect_risks(folder)


def check_nested_conditional_attribution() -> None:
    # 1. Nested flags controlling one physical write -> NO fabricated WRITE_WRITE
    single_nested_write = '''
def is_enabled(flag): return False

def apply_config(state):
    if is_enabled("FLAG_A"):
        if is_enabled("FLAG_B"):
            state["value"] = 10
'''
    r1 = _analyze_snippet(single_nested_write)
    p1 = _find_pair(r1, "FLAG_A", "FLAG_B")
    assert p1 is not None and p1.risk_level == "LOW", p1
    assert p1.score_breakdown["shared_state"] == 0, p1.score_breakdown

    # 2. Separate independent writes on different lines (even identical values) -> WRITE_WRITE kept!
    separate_writes_same_value = '''
def is_enabled(flag): return False

def apply_config(state):
    if is_enabled("FLAG_A"):
        state["value"] = 10
    if is_enabled("FLAG_B"):
        state["value"] = 10
'''
    r2 = _analyze_snippet(separate_writes_same_value)
    p2 = _find_pair(r2, "FLAG_A", "FLAG_B")
    assert p2 is not None and p2.score_breakdown["shared_state"] == 25, p2
    assert any(ev.details.get("access_pattern") == "WRITE_WRITE" for ev in p2.evidence), p2

    # 3. Nested write AND read inside exact same innermost FLAG_B block -> NO self WRITE_READ
    nested_write_and_read = '''
def is_enabled(flag): return False

def handle(state):
    if is_enabled("OUTER_MODE"):
        if is_enabled("INNER_MODE"):
            state["metric"] = 42
            return state["metric"]
    return 0
'''
    r3 = _analyze_snippet(nested_write_and_read)
    p3 = _find_pair(r3, "OUTER_MODE", "INNER_MODE")
    assert p3 is not None and p3.risk_level == "LOW", p3
    assert p3.score_breakdown["shared_state"] == 0, p3

    # 4. Class attribute nested modification -> NO self-conflict
    class_nested_attr = '''
def is_enabled(flag): return False

class Worker:
    def __init__(self):
        self.tag = "none"

    def run(self):
        if is_enabled("CLS_OUTER"):
            if is_enabled("CLS_INNER"):
                self.tag = "v2"
        return self.tag
'''
    r4 = _analyze_snippet(class_nested_attr)
    p4 = _find_pair(r4, "CLS_OUTER", "CLS_INNER")
    assert p4 is not None and p4.risk_level == "LOW", p4
    assert p4.score_breakdown["shared_state"] == 0, p4

    # 5. Multiple assignments on different lines under outer + inner flags -> real conflict kept!
    outer_and_inner_competing = '''
def is_enabled(flag): return False

def apply_override(state):
    if is_enabled("OUTER_SET"):
        state["limit"] = 100
        if is_enabled("INNER_OVERRIDE"):
            state["limit"] = 10
'''
    r5 = _analyze_snippet(outer_and_inner_competing)
    p5 = _find_pair(r5, "OUTER_SET", "INNER_OVERRIDE")
    assert p5 is not None and p5.score_breakdown["shared_state"] == 25, p5


def check_defensive_guard_reasoning() -> None:
    # 1. Safe defensive guards: truthiness, is not None, in mapping, mapping.get(key)
    safe_guards = '''
def is_enabled(flag): return False

def producer(ctx):
    if is_enabled("SKIP_TOKEN"):
        ctx["note"] = "skipped"
    else:
        ctx["token"] = "tok_1"

def consumer_truthy(ctx):
    if is_enabled("SAFE_TRUTHY"):
        if ctx.get("token"):
            return f"ok:{ctx['token']}"
    return "skip"

def consumer_in_dict(ctx):
    if is_enabled("SAFE_IN_DICT"):
        if "token" in ctx:
            return f"ok:{ctx['token']}"
    return "skip"

def consumer_not_none(ctx):
    if is_enabled("SAFE_NOT_NONE"):
        val = ctx.get("token")
        if val is not None:
            return f"ok:{val}"
    return "skip"

def pipeline(ctx):
    producer(ctx)
    consumer_truthy(ctx)
    consumer_in_dict(ctx)
    consumer_not_none(ctx)
'''
    r_safe = _analyze_snippet(safe_guards)
    for cons in ("SAFE_TRUTHY", "SAFE_IN_DICT", "SAFE_NOT_NONE"):
        p = _find_pair(r_safe, "SKIP_TOKEN", cons)
        assert p is not None and p.risk_level == "LOW", f"Defensive guard FP for {cons}: {p}"

    # 2. Missing-value exception still flagged HIGH
    missing_raises = '''
def is_enabled(flag): return False

def producer(ctx):
    if is_enabled("OMIT_SECRET"):
        ctx["alt"] = "x"
    else:
        ctx["secret"] = "s1"

def consumer_explicit_raise(ctx):
    if is_enabled("REQUIRE_SECRET"):
        if ctx.get("secret"):
            return ctx["secret"]
        else:
            raise ValueError("secret is required")

def run(ctx):
    producer(ctx)
    consumer_explicit_raise(ctx)
'''
    r_exc = _analyze_snippet(missing_raises)
    p_exc = _find_pair(r_exc, "OMIT_SECRET", "REQUIRE_SECRET")
    assert p_exc is not None and p_exc.risk_level == "HIGH", p_exc

    # 3. Unsafe read outside valid guard + guard involving different variable
    unsafe_and_mismatched_guard = '''
def is_enabled(flag): return False

def producer(ctx):
    if is_enabled("SKIP_KEY"):
        ctx["other"] = "present"
    else:
        ctx["key"] = "val"

def consumer_mismatched(ctx):
    if is_enabled("CHECK_OTHER_VAR"):
        if "other" in ctx:
            return ctx["key"]
    return "none"

def consumer_leaked_read(ctx):
    if is_enabled("LEAKED_READ"):
        if "key" in ctx:
            _ = ctx["key"]
        return f"must:{ctx['key']}"
    return "none"

def run(ctx):
    producer(ctx)
    consumer_mismatched(ctx)
    consumer_leaked_read(ctx)
'''
    r_unsafe = _analyze_snippet(unsafe_and_mismatched_guard)
    p_mismatch = _find_pair(r_unsafe, "SKIP_KEY", "CHECK_OTHER_VAR")
    p_leaked = _find_pair(r_unsafe, "SKIP_KEY", "LEAKED_READ")
    assert p_mismatch is not None and p_mismatch.score_breakdown["shared_state"] == 30, p_mismatch
    assert p_leaked is not None and p_leaked.score_breakdown["shared_state"] == 30, p_leaked

    # 4. Nested positive + negative condition preserves failure on negative branch
    nested_pos_neg = '''
def is_enabled(flag): return False

def setup(ctx):
    if is_enabled("OMIT_AUTH"):
        ctx["guest"] = "yes"
    else:
        ctx["auth"] = "ok"

def enforce(ctx):
    if is_enabled("VERIFY_AUTH"):
        if "env" in ctx:
            if not ctx.get("auth"):
                raise RuntimeError("Missing auth inside env")

def run(ctx):
    setup(ctx)
    enforce(ctx)
'''
    r_pn = _analyze_snippet(nested_pos_neg)
    p_pn = _find_pair(r_pn, "OMIT_AUTH", "VERIFY_AUTH")
    assert p_pn is not None and p_pn.risk_level == "HIGH", p_pn


def check_if_elif_precedence_and_explainability() -> None:
    # 1. Harmful suppression -> MEDIUM (not HIGH!), CONDITIONAL_PRECEDENCE present, explainer surfaces uncertainty
    code_harmful = '''
def is_enabled(flag): return False

class PolicyRouter:
    def __init__(self):
        self.mode = "default"

    def select(self):
        if is_enabled("FAST_CACHE_MODE"):
            self.mode = "cached_no_check"
        elif is_enabled("ENFORCE_STRICT_REVIEW"):
            self.mode = "manual_review"
        return self.mode
'''
    with tempfile.TemporaryDirectory() as folder:
        fdir = Path(folder)
        (fdir / "router.py").write_text(code_harmful, encoding="utf-8")
        report = detect_risks(fdir)
        pair = _find_pair(report, "FAST_CACHE_MODE", "ENFORCE_STRICT_REVIEW")
        assert pair is not None
        assert pair.risk_level == "MEDIUM", f"Expected MEDIUM (not HIGH) for precedence suppression: {pair}"
        prec_evs = [ev for ev in pair.evidence if ev.signal_type == "CONDITIONAL_PRECEDENCE"]
        assert len(prec_evs) == 1, pair.evidence
        details = prec_evs[0].details
        assert details["suppression_kind"] == "potentially_harmful_suppression"
        assert details["earlier_flag"] == "FAST_CACHE_MODE"
        assert details["later_flag"] == "ENFORCE_STRICT_REVIEW"
        assert "confidence_limitation" in details

        risks_json = fdir / "risks.json"
        risks_json.write_text(json.dumps(report_to_dict(report), indent=2), encoding="utf-8")
        exp_report = generate_explanations(risks_path=risks_json, project_root=fdir)
        exp = exp_report.explanations[0]
        assert "CONDITIONAL_PRECEDENCE" in exp.explanation
        assert "router.py:PolicyRouter.select:11" in exp.explanation
        assert "FAST_CACHE_MODE=True" in exp.explanation
        assert "Static analysis cannot confirm" in exp.explanation

    # 2. Intentional priority / fallback cascade -> LOW risk
    code_fallback = '''
def is_enabled(flag): return False

def choose_codec():
    if is_enabled("PREFER_MODERN_CODEC"):
        return "zstd"
    elif is_enabled("FALLBACK_LEGACY_CODEC"):
        return "gzip"
    return "raw"
'''
    r_fb = _analyze_snippet(code_fallback)
    p_fb = _find_pair(r_fb, "PREFER_MODERN_CODEC", "FALLBACK_LEGACY_CODEC")
    assert p_fb is not None and p_fb.risk_level == "LOW", p_fb
    assert any(
        ev.signal_type == "CONDITIONAL_PRECEDENCE"
        and ev.details.get("suppression_kind") == "intentional_priority"
        for ev in p_fb.evidence
    ), p_fb.evidence

    # 3. Uncertain priority order -> LOW with explicit uncertainty reported
    code_uncertain = '''
def is_enabled(flag): return False

def apply_tier(cfg):
    if is_enabled("TIER_ALPHA"):
        cfg["quota"] = 100
    elif is_enabled("TIER_BETA"):
        cfg["quota"] = 200
'''
    r_unc = _analyze_snippet(code_uncertain)
    p_unc = _find_pair(r_unc, "TIER_ALPHA", "TIER_BETA")
    assert p_unc is not None and p_unc.risk_level == "LOW", p_unc
    assert any(
        ev.signal_type == "CONDITIONAL_PRECEDENCE"
        and ev.details.get("suppression_kind") == "uncertain_precedence"
        and "Uncertain" in ev.details.get("confidence_limitation", "")
        for ev in p_unc.evidence
    ), p_unc.evidence


def check_v5_immutability_and_blind_v6_evaluation() -> None:
    raw_before = {}
    for rel_path, expected_sha in PROTECTED_V5_HASHES.items():
        target = PROJECT_ROOT / rel_path
        assert canonical_sha256(target) == expected_sha, f"v5 artifact mutated: {rel_path}"
        raw_before[rel_path] = sha256(target.read_bytes()).hexdigest().upper()

    res = run_v6_evaluation(write_summary=False)
    # Re-verify both canonical LF hashes and raw on-disk byte immutability AFTER evaluation
    for rel_path, expected_sha in PROTECTED_V5_HASHES.items():
        target = PROJECT_ROOT / rel_path
        assert canonical_sha256(target) == expected_sha, f"v5 artifact overwritten during eval: {rel_path}"
        assert sha256(target.read_bytes()).hexdigest().upper() == raw_before[rel_path], (
            f"v5 raw file bytes changed during eval: {rel_path}"
        )

    assert res["v6_on_v5_diagnostic_dev"]["f1_score"] == 1.0
    blind_fl = res["v6_blind_independent"]["flaglens_medium_plus"]
    blind_base = res["v6_blind_independent"]["function_overlap_baseline"]
    assert blind_fl["total_pairs"] == 56
    assert blind_fl["f1_score"] > blind_base["f1_score"]


def check_upload_api_compatibility_and_no_execution() -> None:
    with tempfile.TemporaryDirectory() as folder:
        workspace = Path(folder)
        shutil.copytree(SAMPLE_APP, workspace / "sample_app")
        trap = workspace / "side_effect_trap.txt"

        buf = BytesIO()
        with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
            for p in sorted((PROJECT_ROOT / "benchmark" / "v6_independent" / "webhook_router").glob("*.py")):
                content = p.read_text(encoding="utf-8")
                if p.name == "flags.py":
                    content += f'\nopen(r"{trap}", "w").write("RAN")\n'
                zf.writestr(f"webhook_router/{p.name}", content.encode("utf-8"))

        client = authenticated_client(
            create_app(
                project_root=workspace,
                workspaces_root=workspace / "workspaces",
                auth_secret=TEST_AUTH_SECRET,
            )
        )
        up = client.post(
            "/projects/upload",
            files={"file": ("webhook_router.zip", buf.getvalue(), "application/zip")},
            data={"project_name": "webhook_router"},
        )
        assert up.status_code == 200, up.text
        pid = up.json()["project_id"]

        an = client.post(f"/analyze?project_id={pid}")
        assert an.status_code == 200, an.text
        assert not trap.exists(), "Uploaded Python code must never execute!"

        risks = {r["pair_id"]: r for r in client.get(f"/risks?project_id={pid}").json()["risks"]}
        assert risks["ENFORCE_AUDIT_SINK+ROUTE_FAST_BYPASS"]["risk_level"] == "MEDIUM"
        assert risks["AUTO_FLUSH_DLQ+USE_EPHEMERAL_DLQ"]["risk_level"] == "LOW"
        assert risks["ATTACH_RETRY_JITTER+ENABLE_WEBHOOK_RETRY"]["risk_level"] == "LOW"
        assert client.get(f"/results?project_id={pid}").json()["execution_allowed"] is False


def main() -> int:
    check_nested_conditional_attribution()
    check_defensive_guard_reasoning()
    check_if_elif_precedence_and_explainability()
    check_v5_immutability_and_blind_v6_evaluation()
    check_upload_api_compatibility_and_no_execution()
    print("v6 risk accuracy, precedence, guard, immutability, and API tests: PASSED.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
