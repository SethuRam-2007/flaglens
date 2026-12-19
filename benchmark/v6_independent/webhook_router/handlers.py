"""Webhook signing, nested retry jitter configuration, and DLQ flushing."""

from flags import is_enabled


def prepare_envelope(payload: dict) -> dict:
    if is_enabled("SIGN_V2_ENVELOPE"):
        payload["sig_v2"] = "v2_ed25519"
    else:
        payload["hmac_v1"] = "v1_sha256"

    if is_enabled("USE_EPHEMERAL_DLQ"):
        payload["dlq_url"] = None
    else:
        payload["dlq_url"] = "https://dlq.internal/events"
    return payload


def verify_and_flush(payload: dict) -> str:
    if is_enabled("VERIFY_V1_HMAC"):
        sig = payload.get("hmac_v1")
        if not sig:
            raise ValueError("Missing hmac_v1 signature")

    if is_enabled("AUTO_FLUSH_DLQ"):
        if payload.get("dlq_url"):
            return f"flushed:{payload['dlq_url']}"
    return "ok"


def configure_retry(payload: dict) -> dict:
    if is_enabled("ENABLE_WEBHOOK_RETRY"):
        payload["retry_enabled"] = True
        if is_enabled("ATTACH_RETRY_JITTER"):
            payload["jitter_ms"] = 250
    return payload
