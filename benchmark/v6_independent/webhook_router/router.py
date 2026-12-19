"""Routing priority with if/elif branch precedence."""

from flags import is_enabled
from handlers import configure_retry, prepare_envelope, verify_and_flush


class Router:
    def __init__(self) -> None:
        self.target: str = "default"

    def select_target(self) -> str:
        if is_enabled("ROUTE_FAST_BYPASS"):
            self.target = "fast_edge_no_audit"
        elif is_enabled("ENFORCE_AUDIT_SINK"):
            self.target = "compliance_audit_sink"
        else:
            self.target = "standard_edge"
        return self.target


def dispatch_webhook(payload: dict) -> dict:
    env = prepare_envelope(payload)
    status = verify_and_flush(env)
    retried = configure_retry(env)
    target = Router().select_target()
    return {"status": status, "target": target, "retry": retried.get("retry_enabled")}
