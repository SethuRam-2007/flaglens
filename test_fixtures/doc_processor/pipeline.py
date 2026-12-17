"""Document-processing orchestrator."""

from exporter import export_document
from ocr import extract_text
from watermark import apply_watermark


def process_document(raw_doc):
    """Run extraction, watermarking, and export in sequence."""
    doc = extract_text(raw_doc)
    doc = apply_watermark(doc)
    return export_document(doc)
