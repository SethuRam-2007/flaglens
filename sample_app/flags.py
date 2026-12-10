"""On/off switches for the demo store.

A feature flag lets the store change behavior without deleting the old path.
Every flag starts off. Tests turn on only the flags for one scenario.
"""

NEW_PAYMENT = "NEW_PAYMENT"
NEW_ORDER_FLOW = "NEW_ORDER_FLOW"
DISCOUNT_ENGINE = "DISCOUNT_ENGINE"
INVENTORY_SYNC = "INVENTORY_SYNC"

ALL_FLAGS = (
    NEW_PAYMENT,
    NEW_ORDER_FLOW,
    DISCOUNT_ENGINE,
    INVENTORY_SYNC,
)

_enabled = {name: False for name in ALL_FLAGS}


def is_enabled(flag):
    """Return True when this flag is on."""
    if flag not in _enabled:
        raise KeyError(f"Unknown feature flag: {flag}")
    return _enabled[flag]


def enable(flag):
    """Turn one flag on."""
    if flag not in _enabled:
        raise KeyError(f"Unknown feature flag: {flag}")
    _enabled[flag] = True


def reset():
    """Turn every flag off."""
    for name in _enabled:
        _enabled[name] = False
