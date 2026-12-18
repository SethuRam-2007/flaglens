"""Telemetry ingestion pipeline orchestrator."""

from enricher import audit_and_hash, tag_metadata
from ingest import parse_envelope, prepare_payload


def process_event(raw_event: dict) -> dict:
    parsed = parse_envelope(raw_event)
    prepared = prepare_payload(parsed)
    tagged = tag_metadata(prepared)
    digest = audit_and_hash(tagged)
    return {"event": tagged, "digest": digest}
