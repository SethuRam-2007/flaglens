"""Feature-flag registry for held-out loan_underwriting benchmark."""

_ENABLED: set[str] = set()


def is_enabled(flag_name: str) -> bool:
    return flag_name in _ENABLED
