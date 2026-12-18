"""Envelope ingestion and nested batch compression rules."""

from flags import is_enabled


def parse_envelope(event: dict) -> dict:
    event["schema_version"] = "2.0" if is_enabled("SCHEMA_V2_PARSER") else "1.0"
    if is_enabled("SCHEMA_V2_PARSER"):
        event["envelope_id"] = f"env_{event.get('id', '0')}"
    else:
        event["trace_id"] = f"tr_{event.get('id', '0')}"
    return event


def prepare_payload(event: dict) -> dict:
    if event.get("kind") == "metric":
        if is_enabled("COMPRESS_BATCH"):
            event["compressed"] = "zstd_blob"
            del event["raw_bytes"]
        else:
            event["raw_bytes"] = "raw_metric_payload"
    else:
        event["raw_bytes"] = "raw_log_payload"
    return event
