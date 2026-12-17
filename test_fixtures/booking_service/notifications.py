"""Guest receipt notification."""

from .flags import SEND_SMS_RECEIPT, is_enabled


def notify_guest(booking):
    """Prepare SMS confirmation metadata when SEND_SMS_RECEIPT is active."""
    if is_enabled(SEND_SMS_RECEIPT):
        phone = booking.get("guest_phone")
        booking["sms_sent_to"] = phone
    return booking
