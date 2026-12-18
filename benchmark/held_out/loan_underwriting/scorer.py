"""Object-oriented credit scoring and APR policy rules."""

from flags import is_enabled


class CreditScorer:
    def __init__(self) -> None:
        self.debt_ratio: float | None = None
        self.quick_tier: str | None = None
        self.last_trace: str = ""
        self.apr_cap: float = 0.12

    def evaluate_applicant(self, debt: float, income: float) -> None:
        if is_enabled("FAST_SCORE_MODE"):
            self.quick_tier = "auto"
        else:
            self.debt_ratio = debt / max(income, 1.0)

    def check_dti_limit(self) -> float:
        if is_enabled("STRICT_DTI_GATE"):
            if is_enabled("LOG_SCORE_TRACE"):
                self.last_trace = "dti_checked"
            if self.debt_ratio is None:
                raise RuntimeError("Debt-to-income ratio unavailable")
            return self.debt_ratio
        return 0.0

    def apply_promo_rate(self) -> None:
        if is_enabled("PROMO_APR_CAP"):
            self.apr_cap = 0.08

    def enforce_risk_floor(self) -> None:
        if is_enabled("RISK_APR_FLOOR"):
            self.apr_cap = 0.18
