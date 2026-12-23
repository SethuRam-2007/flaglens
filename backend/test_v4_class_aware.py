"""Class-aware feature flag discovery, dependency analysis, and risk tests (v4).

From the flaglens folder:

    python backend/test_v4_class_aware.py
"""

from io import BytesIO
from pathlib import Path
import shutil
import sys
import tempfile
import zipfile

from fastapi.testclient import TestClient

from app.api.main import create_app
from auth_test_utils import TEST_AUTH_SECRET, authenticated_client
from app.dependencies.analyzer import (
    build_graph,
    collect_unsupported_constructs,
    graph_to_dict,
)
from app.discovery.scanner import discover_flags
from app.risk.detector import detect_risks

PROJECT_ROOT = Path(__file__).resolve().parents[1]
SAMPLE_APP = PROJECT_ROOT / "sample_app"
OOP_SERVICES = PROJECT_ROOT / "test_fixtures" / "oop_services"


def _find_pair(report, flag_a: str, flag_b: str):
    pair_id = "+".join(sorted([flag_a, flag_b]))
    for item in report.risks:
        if item.pair_id == pair_id:
            return item
    return None


def check_oop_fixture_discovery_and_graph() -> None:
    usages = discover_flags(OOP_SERVICES)
    by_flag = {u.flag_name: u for u in usages}
    assert set(by_flag.keys()) == {
        "DEFER_TOKEN_INIT",
        "STRICT_SESSION_CHECK",
        "COMPACT_RECEIPT",
        "PRIMARY_GATEWAY_V2",
        "BACKUP_GATEWAY_V2",
    }
    assert by_flag["DEFER_TOKEN_INIT"].function_name == "CheckoutService.setup_session"
    assert by_flag["STRICT_SESSION_CHECK"].function_name == "CheckoutService.confirm_payment"
    assert by_flag["COMPACT_RECEIPT"].function_name == "CheckoutService.build_receipt"
    assert by_flag["PRIMARY_GATEWAY_V2"].function_name == "PrimaryAdapter.execute"
    assert by_flag["BACKUP_GATEWAY_V2"].function_name == "BackupAdapter.execute"

    graph = build_graph(OOP_SERVICES)
    data = graph_to_dict(graph)
    call_edges = {
        (e["source"], e["target"])
        for e in data["edges"]
        if e["relation"] == "calls"
    }

    assert (
        "function:checkout_service.py:CheckoutService.process",
        "function:checkout_service.py:CheckoutService.setup_session",
    ) in call_edges
    assert (
        "function:checkout_service.py:CheckoutService.process",
        "function:checkout_service.py:CheckoutService.confirm_payment",
    ) in call_edges
    assert (
        "function:checkout_service.py:CheckoutService.process",
        "function:checkout_service.py:CheckoutService.build_receipt",
    ) in call_edges
    assert (
        "function:gateways.py:PrimaryAdapter.execute",
        "function:gateways.py:PrimaryAdapter.endpoint",
    ) in call_edges
    assert (
        "function:gateways.py:BackupAdapter.execute",
        "function:gateways.py:BackupAdapter.normalize",
    ) in call_edges
    assert (
        "function:app.py:run_checkout_flow",
        "function:checkout_service.py:CheckoutService.process",
    ) in call_edges
    assert (
        "function:app.py:run_checkout_flow",
        "function:gateways.py:PrimaryAdapter.execute",
    ) in call_edges
    assert (
        "function:app.py:run_checkout_flow",
        "function:gateways.py:BackupAdapter.execute",
    ) in call_edges

    # Do not fabricate edges for dynamic getattr dispatch or super()/MRO inheritance.
    assert (
        "function:dispatcher.py:DynamicRouter.route",
        "function:dispatcher.py:DynamicRouter.handle_default",
    ) not in call_edges
    assert (
        "function:dispatcher.py:AuditHook.on_event",
        "function:dispatcher.py:BaseHook.on_event",
    ) not in call_edges

    shared_by_name = {item["name"]: item for item in data["shared_variables"]}
    assert "CheckoutService.session_token" in shared_by_name
    assert "PrimaryAdapter.token" in shared_by_name
    assert "BackupAdapter.token" in shared_by_name
    assert "token" not in shared_by_name

    unsupported = collect_unsupported_constructs(OOP_SERVICES)
    joined = " | ".join(unsupported)
    assert "AuditHook" in joined, unsupported
    assert "super()" in joined, unsupported
    assert "getattr" in joined, unsupported


def check_oop_fixture_risks() -> None:
    report = detect_risks(OOP_SERVICES)
    assert report.total_flags == 5
    assert report.total_pairs_analyzed == 10

    genuine = _find_pair(report, "DEFER_TOKEN_INIT", "STRICT_SESSION_CHECK")
    assert genuine is not None
    assert genuine.risk_level == "HIGH", genuine
    assert genuine.risk_score >= 70, genuine
    assert "CheckoutService.session_token" in genuine.shared_symbols, genuine
    assert any("Session token missing" in exc for exc in genuine.reachable_exceptions), genuine

    for same_class_safe in (
        _find_pair(report, "COMPACT_RECEIPT", "DEFER_TOKEN_INIT"),
        _find_pair(report, "COMPACT_RECEIPT", "STRICT_SESSION_CHECK"),
    ):
        assert same_class_safe is not None
        assert same_class_safe.risk_level == "LOW", same_class_safe
        assert same_class_safe.shared_symbols == [], same_class_safe

    same_method_diff_cls = _find_pair(report, "PRIMARY_GATEWAY_V2", "BACKUP_GATEWAY_V2")
    assert same_method_diff_cls is not None
    assert same_method_diff_cls.risk_level == "LOW", same_method_diff_cls
    assert same_method_diff_cls.shared_symbols == [], same_method_diff_cls


def check_intra_method_independent_flags_in_class() -> None:
    source = '''
def is_enabled(flag):
    return False

class NotificationService:
    def __init__(self):
        self.alpha_channel = "email"
        self.beta_format = "text"

    def dispatch(self, payload):
        if is_enabled("ALPHA_ROUTE"):
            self.alpha_channel = "sms"
        if is_enabled("BETA_LAYOUT"):
            self.beta_format = "html"
        return {"channel": self.alpha_channel, "format": self.beta_format}
'''
    with tempfile.TemporaryDirectory() as folder:
        (Path(folder) / "service.py").write_text(source, encoding="utf-8")
        report = detect_risks(folder)

    pair = _find_pair(report, "ALPHA_ROUTE", "BETA_LAYOUT")
    assert pair is not None
    assert pair.risk_level == "LOW", f"Same-method disjoint attributes inflated: {pair}"


def check_classmethod_and_staticmethod_flag_interaction() -> None:
    source = '''
def is_enabled(flag):
    return False

class SigningPipeline:
    signing_secret = None

    @staticmethod
    def normalize(value):
        return value.strip()

    @classmethod
    def prepare(cls, raw):
        if is_enabled("SKIP_CLS_SECRET"):
            cls.fallback = cls.normalize(raw)
        else:
            cls.signing_secret = cls.normalize(raw)

    @classmethod
    def require_secret(cls):
        if not cls.signing_secret:
            raise ValueError("Signing secret missing")
        return cls.signing_secret

    @classmethod
    def verify(cls):
        if is_enabled("ENFORCE_CLS_SECRET"):
            return cls.require_secret()
        return "anonymous"

    @classmethod
    def run(cls, raw):
        cls.prepare(raw)
        return cls.verify()
'''
    with tempfile.TemporaryDirectory() as folder:
        (Path(folder) / "signing.py").write_text(source, encoding="utf-8")
        report = detect_risks(folder)

    pair = _find_pair(report, "SKIP_CLS_SECRET", "ENFORCE_CLS_SECRET")
    assert pair is not None
    assert pair.risk_level == "HIGH", f"Expected HIGH on cls.method chain, got {pair}"
    assert "SigningPipeline.signing_secret" in pair.shared_symbols, pair
    assert any("Signing secret missing" in e for e in pair.reachable_exceptions), pair


def check_cross_class_same_method_name_isolation() -> None:
    source = '''
def is_enabled(flag):
    return False

class AlphaWorker:
    def __init__(self):
        self.status = "idle"

    def run(self):
        if is_enabled("ALPHA_FAST"):
            self.status = "fast"
        return self.status

class BetaWorker:
    def __init__(self):
        self.status = "idle"

    def run(self):
        if is_enabled("BETA_SAFE"):
            if self.status == "idle":
                raise RuntimeError("Idle worker")
        return self.status
'''
    with tempfile.TemporaryDirectory() as folder:
        (Path(folder) / "workers.py").write_text(source, encoding="utf-8")
        report = detect_risks(folder)

    pair = _find_pair(report, "ALPHA_FAST", "BETA_SAFE")
    assert pair is not None
    assert pair.risk_level == "LOW", pair
    assert pair.shared_symbols == [], pair


def check_oop_zip_upload_workflow_and_no_code_execution() -> None:
    with tempfile.TemporaryDirectory() as folder:
        workspace = Path(folder)
        shutil.copytree(SAMPLE_APP, workspace / "sample_app")
        workspaces_root = workspace / "uploaded_workspaces"
        trap_file = workspace / "trap_executed.txt"

        buf = BytesIO()
        with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
            for path in sorted(OOP_SERVICES.glob("*.py")):
                content = path.read_text(encoding="utf-8")
                if path.name == "flags.py":
                    content += f'\nopen(r"{trap_file}", "w").write("EXECUTED")\n'
                zf.writestr(f"oop_services/{path.name}", content.encode("utf-8"))

        client = authenticated_client(
            create_app(
                project_root=workspace,
                workspaces_root=workspaces_root,
                auth_secret=TEST_AUTH_SECRET,
            )
        )
        up = client.post(
            "/projects/upload",
            files={"file": ("oop_services.zip", buf.getvalue(), "application/zip")},
            data={"project_name": "oop_services"},
        )
        assert up.status_code == 200, up.text
        pid = up.json()["project_id"]

        analyze = client.post(f"/analyze?project_id={pid}")
        assert analyze.status_code == 200, analyze.text
        a_body = analyze.json()
        assert a_body["evaluation"]["flags_detected"] == 5
        assert not trap_file.exists(), "Uploaded OOP Python code was executed!"

        results_resp = client.get(f"/results?project_id={pid}")
        assert results_resp.status_code == 200, results_resp.text
        results_body = results_resp.json()
        assert results_body["runtime_verification_status"] == "Not Executed"
        assert results_body["execution_allowed"] is False
        assert client.post(f"/generate-tests?project_id={pid}").status_code == 400
        assert client.post(f"/run-tests?project_id={pid}").status_code == 400

        risks_resp = client.get(f"/risks?project_id={pid}")
        assert risks_resp.status_code == 200, risks_resp.text
        risks = {r["pair_id"]: r for r in risks_resp.json()["risks"]}
        assert risks["DEFER_TOKEN_INIT+STRICT_SESSION_CHECK"]["risk_level"] == "HIGH"
        assert risks["BACKUP_GATEWAY_V2+PRIMARY_GATEWAY_V2"]["risk_level"] == "LOW"

        exps_resp = client.get(f"/explanations?project_id={pid}")
        assert exps_resp.status_code == 200, exps_resp.text
        exps = {e["pair_id"]: e for e in exps_resp.json()["explanations"]}
        target_exp = exps["DEFER_TOKEN_INIT+STRICT_SESSION_CHECK"]
        assert "CheckoutService.session_token" in target_exp.__repr__() or "CheckoutService.session_token" in str(target_exp)


def main() -> int:
    check_oop_fixture_discovery_and_graph()
    check_oop_fixture_risks()
    check_intra_method_independent_flags_in_class()
    check_classmethod_and_staticmethod_flag_interaction()
    check_cross_class_same_method_name_isolation()
    check_oop_zip_upload_workflow_and_no_code_execution()
    print("v4 class-aware feature flag analysis tests: all 6 checks passed.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
