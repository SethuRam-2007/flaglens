"""Room hold reservation logic."""

from .flags import INSTANT_HOLD_RELEASE, is_enabled


def reserve_slot(room_id, guest_phone):
    """Reserve a room and attach a hold_id unless instant release is enabled."""
    booking = {
        "room_id": room_id,
        "guest_phone": guest_phone,
        "hold_id": None,
        "rate": 120.0,
    }
    if is_enabled(INSTANT_HOLD_RELEASE):
        booking["hold_mode"] = "instant"
        return booking

    booking["hold_mode"] = "standard"
    booking["hold_id"] = f"hold_{room_id}"
    return booking
