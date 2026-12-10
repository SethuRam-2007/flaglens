"""Place an order, then discount it, reserve stock, and charge the customer."""

from discount import apply_discount
from inventory import sync_inventory
from orders import place_order
from payment import charge


def checkout(cart, customer_email):
    """Run one checkout. Returns the order and the payment receipt."""
    if not cart:
        raise ValueError("Cart is empty")

    order = place_order(cart, customer_email)
    order = apply_discount(order)
    sync_inventory(order)
    payment = charge(order)
    order["status"] = "paid"
    return {"order": order, "payment": payment}
