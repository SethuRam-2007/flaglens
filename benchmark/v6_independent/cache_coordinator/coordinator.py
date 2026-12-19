"""OOP cache manager with defensive None guards, mismatched guards, write-write, and nested writes."""

from flags import is_enabled


class CacheManager:
    def __init__(self) -> None:
        self.eviction_policy: str = "fifo"
        self.warmup_cursor: str | None = None
        self.lock_token: str | None = None
        self.shard_tag: str = "default"
        self.prefetched: str = ""

    def configure_eviction(self) -> None:
        if is_enabled("FORCE_LRU_EVICTION"):
            self.eviction_policy = "lru"

    def apply_pinning(self) -> None:
        if is_enabled("PIN_CRITICAL_KEYS"):
            self.eviction_policy = "pinned"

    def prepare_warmup(self) -> None:
        if is_enabled("BYPASS_WARMUP"):
            self.warmup_cursor = None
        else:
            self.warmup_cursor = "cur_001"

    def run_prefetch(self) -> str:
        if is_enabled("SOFT_PREFETCH"):
            if self.warmup_cursor is not None:
                self.prefetched = self.warmup_cursor
        return self.prefetched

    def issue_lock(self, meta: dict) -> None:
        if is_enabled("DISABLE_LOCK_TOKEN"):
            self.stat_note = "unlocked"
        else:
            self.lock_token = "tok_cas_99"
            meta["cas_id"] = "cas_99"

    def cas_commit(self, meta: dict) -> str:
        if is_enabled("STRICT_CAS_WRITE"):
            if "cas_id" in meta:
                pass
            if not self.lock_token:
                raise RuntimeError("Lock token missing for CAS commit")
            return f"cas:{self.lock_token}"
        return "no_cas"

    def record_metrics(self) -> str:
        if is_enabled("ENABLE_METRICS"):
            self.metrics_active = True
            if is_enabled("TAG_SHARD_LATENCY"):
                self.shard_tag = "s0"
        return self.shard_tag


def run_cache_cycle(meta: dict) -> dict:
    mgr = CacheManager()
    mgr.configure_eviction()
    mgr.apply_pinning()
    mgr.prepare_warmup()
    prefetched = mgr.run_prefetch()
    mgr.issue_lock(meta)
    committed = mgr.cas_commit(meta)
    tag = mgr.record_metrics()
    return {"prefetched": prefetched, "committed": committed, "tag": tag}
