"""Apply a promotional discount to an order total.

When the flag is off, the order total is left unchanged.
"""

from flags import DISCOUNT_ENGINE, is_enabled

DISCOUNT_RATE = 0.10


def apply_discount(order):
    """Take 10% off the order when DISCOUNT_ENGINE is on."""
    if not is_enabled(DISCOUNT_ENGINE):
        return order

    discount = round(order["total"] * DISCOUNT_RATE, 2)
    order["discount"] = discount
    order["total"] = round(order["total"] - discount, 2)
    return order
