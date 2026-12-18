"""Feature-flag registry and custom client for inventory_allocator benchmark."""

import os

_ENABLED: set[str] = set()


def is_enabled(flag_name: str) -> bool:
    return flag_name in _ENABLED


class FeatureClient:
    def enabled(self, flag_name: str) -> bool:
        return os.getenv(flag_name, "0") == "1"
