"""Text extraction stage for document processing."""

from flags import OCR_FAST_PATH, is_enabled


def extract_text(doc):
    """Populate extracted_text unless deferred by OCR_FAST_PATH."""
    payload = {
        "doc_id": doc["doc_id"],
        "extracted_text": None,
        "watermark": None,
        "compressed": False,
    }
    if is_enabled(OCR_FAST_PATH):
        payload["ocr_mode"] = "deferred"
        return payload

    payload["ocr_mode"] = "full"
    payload["extracted_text"] = doc.get("raw_body", "sample document text")
    return payload
