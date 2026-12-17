"""Watermark stage for document processing."""

from flags import ENABLE_WATERMARK, is_enabled


def apply_watermark(doc):
    """Optionally stamp watermark metadata onto the document."""
    if is_enabled(ENABLE_WATERMARK):
        doc["watermark"] = "CONFIDENTIAL"
    return doc
