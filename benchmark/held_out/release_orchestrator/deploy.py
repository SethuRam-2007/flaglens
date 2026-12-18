"""Deployment promotion, shadow audit, and release orchestration."""

from canary import configure_shadow_traffic, probe_canary_health, provision_canary
from flags import is_enabled


def promote_canary(ctx: dict) -> str:
    if is_enabled("AUTO_PROMOTE"):
        if ctx.get("canary_url"):
            if not ctx.get("health_verified"):
                raise RuntimeError("Cannot auto-promote unverified canary")
            return f"promoted:{ctx['canary_url']}"
    return "manual_hold"


def verify_shadow_diff(ctx: dict) -> str:
    if is_enabled("REQUIRE_SHADOW_DIFF"):
        bucket = ctx.get("shadow_bucket")
        if not bucket:
            raise ValueError("Shadow bucket missing for diff audit")
        return f"diff_ok:{bucket}"
    return "diff_skipped"


def run_release(ctx: dict) -> dict:
    provision_canary(ctx)
    probe_canary_health(ctx)
    configure_shadow_traffic(ctx)
    promotion = promote_canary(ctx)
    shadow_audit = verify_shadow_diff(ctx)
    return {"promotion": promotion, "shadow_audit": shadow_audit}
