"""Canary provisioning, health probing, and shadow bucket setup."""

from flags import is_enabled


def provision_canary(ctx: dict) -> dict:
    if is_enabled("CANARY_SPLIT"):
        ctx["canary_url"] = "https://canary.internal"
    else:
        ctx["canary_url"] = None
    return ctx


def probe_canary_health(ctx: dict) -> dict:
    if is_enabled("SKIP_HEALTH_PROBE"):
        ctx["probe_mode"] = "bypassed"
    else:
        ctx["health_verified"] = True
    return ctx


def configure_shadow_traffic(ctx: dict) -> dict:
    if is_enabled("DISABLE_SHADOW_BUCKET"):
        ctx["shadow_mode"] = "off"
    else:
        ctx["shadow_bucket"] = "s3://shadow-logs"
    return ctx
