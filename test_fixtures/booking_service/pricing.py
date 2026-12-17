"""Dynamic rate calculation."""

from .flags import DYNAMIC_PRICING, is_enabled


def calculate_rate(booking):
    """Adjust nightly rate when DYNAMIC_PRICING is enabled."""
    if is_enabled(DYNAMIC_PRICING):
        booking["rate"] = round(booking["rate"] * 1.15, 2)
    return booking
