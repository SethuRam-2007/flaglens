"""Booking workflow orchestrator."""

from .availability import check_room_availability
from .confirm import confirm_booking
from .hold import reserve_slot
from .notifications import notify_guest
from .pricing import calculate_rate


def create_booking(room_id, guest_phone):
    """Execute the full reservation pipeline."""
    check_room_availability(room_id)
    booking = reserve_slot(room_id, guest_phone)
    booking = calculate_rate(booking)
    receipt = confirm_booking(booking)
    notify_guest(booking)
    return {"booking": booking, "receipt": receipt}
