"""Fulfillment pipeline orchestrating tracked classes and unsupported extensions."""

from allocator import Notifier, StockAllocator
from dynamic_rules import RuleDispatcher


def fulfill_order(sku: str) -> dict:
    allocator = StockAllocator()
    allocator.allocate(sku)
    lock_ref = allocator.commit(sku)

    notifier = Notifier()
    notice = notifier.dispatch(sku)

    dispatcher = RuleDispatcher()
    routing = dispatcher.evaluate({"sku": sku})
    return {"lock": lock_ref, "notice": notice, "routing": routing}
