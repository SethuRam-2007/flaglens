"""Top-level entry point orchestrating the OOP checkout and gateway adapters."""

from checkout_service import CheckoutService
from dispatcher import DynamicRouter
from gateways import BackupAdapter, PrimaryAdapter


def run_checkout_flow(order_id: str, payload: dict) -> dict[str, str]:
    checkout = CheckoutService()
    result = checkout.process(order_id)

    primary = PrimaryAdapter()
    backup = BackupAdapter()
    primary_res = primary.execute(payload)
    backup_res = backup.execute(payload)

    router = DynamicRouter()
    routed = router.route("default", payload)

    return {
        **result,
        "primary": primary_res,
        "backup": backup_res,
        "routed": routed,
    }
