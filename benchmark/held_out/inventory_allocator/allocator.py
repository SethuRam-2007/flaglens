"""Warehouse stock allocator and notification services."""

from flags import is_enabled


class StockAllocator:
    def __init__(self) -> None:
        self.hard_lock_id: str | None = None
        self.soft_lock: bool = False

    def allocate(self, sku: str) -> None:
        if is_enabled("RESERVE_SOFT_LOCK"):
            self.soft_lock = True
        else:
            self.hard_lock_id = f"lock_{sku}"

    def commit(self, sku: str) -> str:
        if is_enabled("REQUIRE_HARD_LOCK"):
            if not self.hard_lock_id:
                raise RuntimeError("Hard lock ID required for warehouse commit")
        return self.hard_lock_id or f"soft_{sku}"


class Notifier:
    def __init__(self) -> None:
        self.sms_batch: bool = False
        self.pick_list: str = "compact"

    def dispatch(self, sku: str) -> dict:
        if is_enabled("BATCH_SMS_ALERTS"):
            self.sms_batch = True
            if is_enabled("INCLUDE_PICK_LIST"):
                self.pick_list = f"pick:{sku}"
        return {"sms_batch": self.sms_batch, "pick_list": self.pick_list}
