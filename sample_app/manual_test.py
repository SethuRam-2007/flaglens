"""Run the demo store by hand and print PASS or FAIL for each scenario.

From the flaglens folder:

    python sample_app/manual_test.py

The third scenario is supposed to FAIL. The script exits with an error
only when a scenario does something other than what we expect.
"""

import sys

from checkout import checkout
from flags import (
    DISCOUNT_ENGINE,
    INVENTORY_SYNC,
    NEW_ORDER_FLOW,
    NEW_PAYMENT,
    enable,
    reset,
)
from inventory import reset_inventory

CART = [
    {"sku": "mug", "name": "Coffee mug", "price": 12.00, "qty": 1},
    {"sku": "shirt", "name": "T-shirt", "price": 20.00, "qty": 1},
]
EMAIL = "ada@example.com"


def _prepare(flag_names):
    reset()
    reset_inventory()
    for name in flag_names:
        enable(name)


def expect_pass(label, flag_names):
    _prepare(flag_names)
    checkout(CART, EMAIL)
    print(f"{label} -> PASS")


def expect_payment_token_missing(label, flag_names):
    _prepare(flag_names)
    try:
        checkout(CART, EMAIL)
    except RuntimeError as exc:
        if str(exc) != "Payment token missing":
            print(f"{label} -> unexpected error: {exc}")
            return False
        print(f"{label} -> FAIL")
        return True

    print(f"{label} -> expected FAIL, but checkout passed")
    return False


def main():
    expect_pass("NEW_PAYMENT", [NEW_PAYMENT])
    expect_pass("NEW_ORDER_FLOW", [NEW_ORDER_FLOW])
    failed_as_expected = expect_payment_token_missing(
        "NEW_PAYMENT + NEW_ORDER_FLOW",
        [NEW_PAYMENT, NEW_ORDER_FLOW],
    )
    expect_pass("DISCOUNT_ENGINE", [DISCOUNT_ENGINE])
    expect_pass("INVENTORY_SYNC", [INVENTORY_SYNC])
    expect_pass(
        "DISCOUNT_ENGINE + INVENTORY_SYNC",
        [DISCOUNT_ENGINE, INVENTORY_SYNC],
    )

    if not failed_as_expected:
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
