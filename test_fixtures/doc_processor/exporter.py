"""Export and redaction stage for document processing."""

from flags import COMPRESS_ARCHIVE, STRICT_PII_REDACTION, is_enabled


def export_document(doc):
    """Redact PII if strict mode is active, then prepare output payload."""
    extracted_text = doc.get("extracted_text")
    if is_enabled(STRICT_PII_REDACTION):
        if not extracted_text:
            raise ValueError("Extracted text missing for PII redaction")
        doc["redacted_text"] = extracted_text.replace("SSN", "[REDACTED]")

    if is_enabled(COMPRESS_ARCHIVE):
        doc["compressed"] = True

    return doc
