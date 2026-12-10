"""Turn a shopping cart into an order.

The legacy flow creates a payment token before checkout charges the card.
The new order flow places the order first and leaves the token empty,
expecting a later step to attach it. That later step never runs.
"""

from flags import NEW_ORDER_FLOW, is_enabled

_next_order_id = 1


def place_order(cart, customer_email):
    """Build an order from cart lines. Returns the order dict."""
    global _next_order_id

    order_id = _next_order_id
    _next_order_id += 1
    total = round(sum(item["price"] * item["qty"] for item in cart), 2)

    order = {
        "id": order_id,
        "email": customer_email,
        "items": [dict(item) for item in cart],
        "total": total,
        "discount": 0.0,
        "status": "pending",
        "payment_token": None,
    }

    if is_enabled(NEW_ORDER_FLOW):
        order["flow"] = "new"
        return order

    order["flow"] = "legacy"
    order["payment_token"] = f"tok_{order_id}"
    return order
