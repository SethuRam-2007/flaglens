"""Loan underwriting workflow orchestrator."""

from decision import DecisionRouter
from scorer import CreditScorer


def underwrite(debt: float, income: float) -> dict:
    scorer = CreditScorer()
    scorer.evaluate_applicant(debt, income)
    dti = scorer.check_dti_limit()
    scorer.apply_promo_rate()
    scorer.enforce_risk_floor()

    router = DecisionRouter()
    decision = router.route(scorer.apr_cap)
    return {"dti": dti, "apr_cap": scorer.apr_cap, "decision": decision}
