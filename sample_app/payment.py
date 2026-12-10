"""Charge the customer for an order.

The legacy path bills the saved card and does not need a payment token.
The new path bills a token that checkout is expected to have already created.
"""

from flags import NEW_PAYMENT, is_enabled


def charge(order):
    """Take payment for an order. Returns a receipt dict."""
    amount = order["total"]
    payment_token = order.get("payment_token")

    if is_enabled(NEW_PAYMENT):
        if not payment_token:
            raise RuntimeError("Payment token missing")
        return {
            "status": "paid",
            "method": "card_token",
            "payment_token": payment_token,
            "amount": amount,
        }

    return {
        "status": "paid",
        "method": "saved_card",
        "payment_token": payment_token,
        "amount": amount,
    }
