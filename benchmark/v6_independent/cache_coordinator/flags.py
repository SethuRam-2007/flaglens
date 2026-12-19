"""Feature-flag registry for blind v6 cache_coordinator fixture."""

_ENABLED: set[str] = set()


def is_enabled(flag_name: str) -> bool:
    return flag_name in _ENABLED
