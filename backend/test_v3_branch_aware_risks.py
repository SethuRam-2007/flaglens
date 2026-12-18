"""Branch-aware risk detection tests and v3 evaluation checks.

From the flaglens folder:

    python backend/test_v3_branch_aware_risks.py
"""

from pathlib import Path
import sys
import tempfile

from app.risk.detector import detect_risks

PROJECT_ROOT = Path(__file__).resolve().parents[1]
SAMPLE_APP = PROJECT_ROOT / "sample_app"
DOC_PROCESSOR = PROJECT_ROOT / "test_fixtures" / "doc_processor"
BOOKING_SERVICE = PROJECT_ROOT / "test_fixtures" / "booking_service"


def _find_pair(report, flag_a: str, flag_b: str):
    pair_id = "+".join(sorted([flag_a, flag_b]))
    for item in report.risks:
        if item.pair_id == pair_id:
            return item
    return None


def check_hoisted_read_not_attributed_to_sibling_flag() -> None:
    """Hoisted read used only inside FLAG_A must not create false conflict with FLAG_C via FLAG_B."""
    source = '''
FLAG_UPSTREAM = "FLAG_UPSTREAM"
FLAG_CONSUMER = "FLAG_CONSUMER"
FLAG_SIBLING = "FLAG_SIBLING"

def is_enabled(flag):
    return False

def produce(payload):
    if is_enabled(FLAG_UPSTREAM):
        return {"audit_id": None}
    return {"audit_id": "aud_1"}

def consume(payload):
    audit_id = payload.get("audit_id")
    if is_enabled(FLAG_CONSUMER):
        if not audit_id:
            raise RuntimeError("Audit ID missing")
        payload["audited"] = audit_id
    if is_enabled(FLAG_SIBLING):
        payload["archived"] = True

def run(payload):
    data = produce(payload)
    consume(data)
'''
    with tempfile.TemporaryDirectory() as folder:
        (Path(folder) / "app.py").write_text(source, encoding="utf-8")
        report = detect_risks(folder)

    true_pos = _find_pair(report, "FLAG_UPSTREAM", "FLAG_CONSUMER")
    false_pos_candidate = _find_pair(report, "FLAG_UPSTREAM", "FLAG_SIBLING")
    assert true_pos is not None and true_pos.risk_level == "HIGH", true_pos
    assert "audit_id" in true_pos.shared_symbols
    assert false_pos_candidate is not None and false_pos_candidate.risk_level == "LOW", false_pos_candidate
    assert false_pos_candidate.shared_symbols == [], false_pos_candidate.shared_symbols


def check_branch_gated_callee_isolation() -> None:
    """Helper called only inside FLAG_B branch must not be attributed to FLAG_A."""
    source = '''
FLAG_PREP = "FLAG_PREP"
FLAG_A = "FLAG_A"
FLAG_B = "FLAG_B"

def is_enabled(flag):
    return False

def prep_state(ctx):
    if is_enabled(FLAG_PREP):
        ctx["token"] = None
    else:
        ctx["token"] = "tok"

def helper_a(ctx):
    ctx["mode"] = "a"

def helper_b(ctx):
    if not ctx.get("token"):
        raise ValueError("Token missing")

def dispatcher(ctx):
    if is_enabled(FLAG_A):
        helper_a(ctx)
    if is_enabled(FLAG_B):
        helper_b(ctx)

def pipeline(ctx):
    prep_state(ctx)
    dispatcher(ctx)
'''
    with tempfile.TemporaryDirectory() as folder:
        (Path(folder) / "svc.py").write_text(source, encoding="utf-8")
        report = detect_risks(folder)

    prep_b = _find_pair(report, "FLAG_PREP", "FLAG_B")
    prep_a = _find_pair(report, "FLAG_PREP", "FLAG_A")
    assert prep_b is not None and prep_b.risk_level == "HIGH", prep_b
    assert prep_a is not None and prep_a.risk_level == "LOW", prep_a
    assert prep_a.shared_symbols == [], prep_a


def check_mutually_exclusive_elif_not_flagged_as_conflict() -> None:
    """Mutually exclusive if/elif branches cannot both run when both flags are enabled."""
    source = '''
FLAG_X = "FLAG_X"
FLAG_Y = "FLAG_Y"

def is_enabled(flag):
    return False

def process(ctx):
    if is_enabled(FLAG_X):
        ctx["key"] = None
    elif is_enabled(FLAG_Y):
        if not ctx.get("key"):
            raise RuntimeError("Missing key")
'''
    with tempfile.TemporaryDirectory() as folder:
        (Path(folder) / "excl.py").write_text(source, encoding="utf-8")
        report = detect_risks(folder)

    pair = _find_pair(report, "FLAG_X", "FLAG_Y")
    assert pair is not None and pair.risk_level == "LOW", pair
    assert pair.score_breakdown["shared_state"] == 0, pair.score_breakdown


def check_nested_and_compound_flag_conditions() -> None:
    """Nested and compound `and` conditions preserve all active flag constraints."""
    source = '''
FLAG_OUTER = "FLAG_OUTER"
FLAG_INNER = "FLAG_INNER"
FLAG_READER = "FLAG_READER"

def is_enabled(flag):
    return False

def writer(ctx):
    if is_enabled(FLAG_OUTER):
        if is_enabled(FLAG_INNER):
            ctx["quota"] = 0

def reader(ctx):
    if is_enabled(FLAG_READER) and ctx.get("quota") == 0:
        raise ValueError("Quota exhausted")

def entry(ctx):
    writer(ctx)
    reader(ctx)
'''
    with tempfile.TemporaryDirectory() as folder:
        (Path(folder) / "nested.py").write_text(source, encoding="utf-8")
        report = detect_risks(folder)

    outer_reader = _find_pair(report, "FLAG_OUTER", "FLAG_READER")
    inner_reader = _find_pair(report, "FLAG_INNER", "FLAG_READER")
    assert outer_reader is not None and outer_reader.score_breakdown["shared_state"] >= 20, outer_reader
    assert inner_reader is not None and inner_reader.score_breakdown["shared_state"] >= 20, inner_reader


def check_evaluation_projects() -> None:
    sample = detect_risks(SAMPLE_APP)
    assert _find_pair(sample, "NEW_PAYMENT", "NEW_ORDER_FLOW").risk_level == "HIGH"
    assert _find_pair(sample, "DISCOUNT_ENGINE", "INVENTORY_SYNC").risk_level == "LOW"
    assert sample.summary == {"high": 1, "medium": 0, "low": 5, "test_candidates": 1}

    doc = detect_risks(DOC_PROCESSOR)
    assert _find_pair(doc, "OCR_FAST_PATH", "STRICT_PII_REDACTION").risk_level == "HIGH"
    assert _find_pair(doc, "COMPRESS_ARCHIVE", "OCR_FAST_PATH").risk_level == "LOW"
    assert doc.summary == {"high": 1, "medium": 0, "low": 5, "test_candidates": 1}

    booking = detect_risks(BOOKING_SERVICE)
    assert _find_pair(booking, "INSTANT_HOLD_RELEASE", "REQUIRE_HOLD_TOKEN").risk_level == "HIGH"
    assert _find_pair(booking, "DYNAMIC_PRICING", "SEND_SMS_RECEIPT").risk_level == "LOW"
    assert booking.summary == {"high": 1, "medium": 0, "low": 5, "test_candidates": 1}


def main() -> int:
    check_hoisted_read_not_attributed_to_sibling_flag()
    check_branch_gated_callee_isolation()
    check_mutually_exclusive_elif_not_flagged_as_conflict()
    check_nested_and_compound_flag_conditions()
    check_evaluation_projects()
    print("branch-aware risk tests: all 5 generalized checks passed.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
