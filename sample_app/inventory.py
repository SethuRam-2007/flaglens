"""Reserve warehouse stock for the items in an order.

When the flag is off, checkout does not wait on the warehouse.
"""

from flags import INVENTORY_SYNC, is_enabled

_INITIAL_STOCK = {
    "mug": 20,
    "shirt": 15,
}

_stock = dict(_INITIAL_STOCK)


def reset_inventory():
    """Put stock back to the starting quantities."""
    _stock.clear()
    _stock.update(_INITIAL_STOCK)


def sync_inventory(order):
    """Reserve one unit per item quantity. Does nothing when the flag is off."""
    if not is_enabled(INVENTORY_SYNC):
        return

    for item in order["items"]:
        sku = item["sku"]
        available = _stock.get(sku, 0)
        if available < item["qty"]:
            raise RuntimeError(f"Out of stock: {sku}")
        _stock[sku] = available - item["qty"]
