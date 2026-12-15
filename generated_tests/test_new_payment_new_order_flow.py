"""Auto-generated targeted interaction test for NEW_PAYMENT + NEW_ORDER_FLOW."""

import re
import sys
from pathlib import Path

import pytest

SOURCE_DIR = Path(__file__).resolve().parents[1] / "sample_app"
if str(SOURCE_DIR) not in sys.path:
    sys.path.insert(0, str(SOURCE_DIR))

from checkout import checkout
from flags import enable, reset
from inventory import reset_inventory


def test_new_payment_new_order_flow():
    """Verify expected failure (RuntimeError: Payment token missing) when NEW_PAYMENT + NEW_ORDER_FLOW are enabled."""
    reset()
    reset_inventory()
    enable("NEW_PAYMENT")
    enable("NEW_ORDER_FLOW")

    cart = [
        {"sku": "mug", "name": "Coffee mug", "price": 12.0, "qty": 1},
        {"sku": "shirt", "name": "T-shirt", "price": 20.0, "qty": 1},
    ]
    customer_email = "ada@example.com"

    with pytest.raises(RuntimeError, match=re.escape("Payment token missing")):
        checkout(cart, customer_email)
