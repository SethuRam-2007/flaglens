"""Lightweight feature-flag registry for OOP evaluation fixture."""

_ENABLED_FLAGS: set[str] = set()


def is_enabled(flag_name: str) -> bool:
    return flag_name in _ENABLED_FLAGS
