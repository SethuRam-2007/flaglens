"""Feature flags for the reservation and booking application."""

INSTANT_HOLD_RELEASE = "INSTANT_HOLD_RELEASE"
REQUIRE_HOLD_TOKEN = "REQUIRE_HOLD_TOKEN"
DYNAMIC_PRICING = "DYNAMIC_PRICING"
SEND_SMS_RECEIPT = "SEND_SMS_RECEIPT"

_STATE = {
    INSTANT_HOLD_RELEASE: False,
    REQUIRE_HOLD_TOKEN: False,
    DYNAMIC_PRICING: False,
    SEND_SMS_RECEIPT: False,
}


def is_enabled(flag):
    return _STATE.get(flag, False)
