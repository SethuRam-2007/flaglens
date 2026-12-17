"""Booking confirmation stage."""

from .flags import REQUIRE_HOLD_TOKEN, is_enabled


def confirm_booking(booking):
    """Confirm reservation; requires hold_id when REQUIRE_HOLD_TOKEN is on."""
    rate = booking["rate"]
    hold_id = booking.get("hold_id")
    if is_enabled(REQUIRE_HOLD_TOKEN):
        if not hold_id:
            raise RuntimeError("Hold token required for confirmation")
        return {"confirmed": True, "hold_id": hold_id, "rate": rate}
    return {"confirmed": True, "hold_id": hold_id, "rate": rate}
