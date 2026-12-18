"""Metadata tagging (nested safe flags, shared function) and validation."""

from flags import is_enabled


def tag_metadata(event: dict) -> dict:
    if is_enabled("ANNOTATE_HOST"):
        event["host"] = "edge-node-01"
        if is_enabled("ATTACH_REGION"):
            event["region"] = "ap-south-1"

    if is_enabled("MASK_USER_AGENT"):
        event["ua_masked"] = True
    else:
        event["ua_masked"] = False
    return event


def audit_and_hash(event: dict) -> str:
    if is_enabled("STRICT_SCHEMA_AUDIT"):
        trace_id = event.get("trace_id")
        if not trace_id:
            raise ValueError("Missing trace_id for strict schema audit")

    if is_enabled("CHECKSUM_RAW_BYTES"):
        raw = event.get("raw_bytes")
        if not raw:
            raise RuntimeError("Raw bytes missing for checksum computation")
        return f"sha256:{len(raw)}"
    return "no_checksum"
