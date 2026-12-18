"""Decision router containing mutually-exclusive if/elif branch precedence."""

from flags import is_enabled


class DecisionRouter:
    def __init__(self) -> None:
        self.decision: str = "pending"

    def route(self, apr_cap: float) -> str:
        if is_enabled("USE_CACHE_DECISION"):
            self.decision = f"approved_cached:{apr_cap:.2f}"
        elif is_enabled("FORCE_MANUAL_REVIEW"):
            self.decision = "manual_review"
        else:
            self.decision = "standard_review"
        return self.decision
