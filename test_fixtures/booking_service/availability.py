"""Availability lookup with an unsupported environment-flag pattern."""

import os


class CalendarAdapter:
    """Class helper to verify unsupported construct reporting."""

    def supports_instant_release(self):
        return os.getenv("LEGACY_CALENDAR_SYNC") == "1"


def check_room_availability(room_id):
    return {"room_id": room_id, "available": True}
