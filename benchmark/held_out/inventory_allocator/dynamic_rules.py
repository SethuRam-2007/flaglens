"""Unsupported feature-flag SDK, env-var flags, inheritance, and dynamic dispatch."""

import os

from allocator import StockAllocator
from flags import FeatureClient


class PriorityAllocator(StockAllocator):
    def allocate(self, sku: str) -> None:
        if os.getenv("DYNAMIC_OVERBOOK_GUARD") == "1":
            self.hard_lock_id = None
        else:
            super().allocate(sku)


class RuleDispatcher:
    def apply_split(self, payload: dict) -> str:
        return f"split:{payload.get('sku')}"

    def evaluate(self, payload: dict) -> str:
        client = FeatureClient()
        if client.enabled("DYNAMIC_SPLIT_SHIP"):
            fn = getattr(self, "apply_split")
            return fn(payload)
        return "standard"
