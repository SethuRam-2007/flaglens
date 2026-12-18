"""Feature-flag registry for held-out release_orchestrator benchmark."""

_ENABLED: set[str] = set()


def is_enabled(flag_name: str) -> bool:
    return flag_name in _ENABLED
