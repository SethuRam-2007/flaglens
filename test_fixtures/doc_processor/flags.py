"""Feature flag registry for the document-processing application."""

OCR_FAST_PATH = "OCR_FAST_PATH"
STRICT_PII_REDACTION = "STRICT_PII_REDACTION"
ENABLE_WATERMARK = "ENABLE_WATERMARK"
COMPRESS_ARCHIVE = "COMPRESS_ARCHIVE"

_FLAGS = {
    OCR_FAST_PATH: False,
    STRICT_PII_REDACTION: False,
    ENABLE_WATERMARK: False,
    COMPRESS_ARCHIVE: False,
}


def is_enabled(flag_name):
    return _FLAGS.get(flag_name, False)
