"""Auto-generated baseline test for NEW_ORDER_FLOW alone."""

import sys
from pathlib import Path

SOURCE_DIR = Path(__file__).resolve().parents[1] / "sample_app"
if str(SOURCE_DIR) not in sys.path:
    sys.path.insert(0, str(SOURCE_DIR))

from checkout import checkout
from flags import enable, reset
from inventory import reset_inventory


def test_baseline_new_order_flow():
    """Verify NEW_ORDER_FLOW passes when enabled alone."""
    reset()
    reset_inventory()
    enable("NEW_ORDER_FLOW")

    cart = [
        {"sku": "mug", "name": "Coffee mug", "price": 12.0, "qty": 1},
        {"sku": "shirt", "name": "T-shirt", "price": 20.0, "qty": 1},
    ]
    customer_email = "ada@example.com"

    result = checkout(cart, customer_email)
    assert result["order"]["status"] == "paid"
    assert result["payment"]["status"] == "paid"
