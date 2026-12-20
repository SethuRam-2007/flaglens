"""Secure ZIP archive validation and Python-only extraction for untrusted uploads."""

from dataclasses import dataclass
from io import BytesIO
from pathlib import Path, PurePosixPath
import re
import stat
import zipfile

MAX_UPLOAD_BYTES = 5 * 1024 * 1024  # 5 MiB compressed archive cap
MAX_EXTRACTED_BYTES = 10 * 1024 * 1024  # 10 MiB decompressed total cap
MAX_FILE_COUNT = 200  # Max archive entries
MAX_DIR_DEPTH = 10  # Max path depth segments

ALLOWED_EXTENSIONS = {".py"}
BLOCKED_ARCHIVE_EXTENSIONS = {
    ".zip",
    ".tar",
    ".gz",
    ".tgz",
    ".bz2",
    ".xz",
    ".7z",
    ".rar",
    ".whl",
    ".egg",
}
BLOCKED_EXECUTABLE_EXTENSIONS = {
    ".exe",
    ".dll",
    ".so",
    ".dylib",
    ".bat",
    ".cmd",
    ".ps1",
    ".sh",
    ".vbs",
    ".msi",
    ".pyc",
    ".pyo",
    ".pyd",
    ".jar",
    ".class",
    ".bin",
}

_NOISE_DIRS = {"__pycache__", ".git", ".venv", "venv", ".mypy_cache", ".pytest_cache", "__MACOSX"}
_DRIVE_RE = re.compile(r"^[A-Za-z]:")
_WINDOWS_RESERVED_NAMES = {
    "CON",
    "PRN",
    "AUX",
    "NUL",
    *(f"COM{i}" for i in range(1, 10)),
    *(f"LPT{i}" for i in range(1, 10)),
}


class ArchiveValidationError(ValueError):
    """Raised when an uploaded archive violates security or file-type policies."""

    def __init__(self, message: str, errors: list[str] | None = None) -> None:
        super().__init__(message)
        self.errors = errors or [message]


@dataclass(frozen=True)
class ExtractedArchive:
    """Summary of validated and extracted Python source files."""

    accepted_files: list[str]
    skipped_files: list[str]
    warnings: list[str]
    total_extracted_bytes: int
    total_lines: int


def extract_python_archive(
    archive_bytes: bytes,
    filename: str | None,
    dest_source_dir: Path,
) -> ExtractedArchive:
    """Validate an untrusted ZIP byte payload and extract Python (.py) files safely."""
    if not archive_bytes:
        raise ArchiveValidationError("Uploaded file is empty.")

    if len(archive_bytes) > MAX_UPLOAD_BYTES:
        raise ArchiveValidationError(
            f"Archive exceeds maximum upload size of {MAX_UPLOAD_BYTES // (1024 * 1024)} MB."
        )

    if filename and not filename.lower().endswith(".zip"):
        raise ArchiveValidationError("Only .zip archives are supported.")

    buffer = BytesIO(archive_bytes)
    if not zipfile.is_zipfile(buffer):
        raise ArchiveValidationError("Uploaded file is not a valid ZIP archive.")

    buffer.seek(0)
    try:
        with zipfile.ZipFile(buffer, "r") as zf:
            infos = zf.infolist()
            if len(infos) > MAX_FILE_COUNT:
                raise ArchiveValidationError(
                    f"Archive contains {len(infos)} entries, exceeding the limit of {MAX_FILE_COUNT}."
                )

            staged_python: list[tuple[zipfile.ZipInfo, PurePosixPath]] = []
            skipped_files: list[str] = []
            warnings: list[str] = []
            declared_total = 0

            for info in infos:
                raw_name = info.filename
                if "\x00" in raw_name:
                    raise ArchiveValidationError("Archive entry contains null bytes.")

                if info.flag_bits & 0x1:
                    raise ArchiveValidationError(
                        f"Encrypted archives are not supported (entry: {raw_name})."
                    )

                unix_mode = (info.external_attr >> 16) & 0o170000
                if stat.S_ISLNK(unix_mode):
                    raise ArchiveValidationError(
                        f"Symbolic links are not allowed in uploaded archives (entry: {raw_name})."
                    )

                normalized = _validate_and_normalize_entry_path(raw_name)
                if info.is_dir():
                    continue

                if any(part in _NOISE_DIRS for part in normalized.parts):
                    continue

                suffix = normalized.suffix.lower()
                if suffix in BLOCKED_ARCHIVE_EXTENSIONS:
                    raise ArchiveValidationError(
                        f"Nested archives are not allowed (entry: {normalized.as_posix()})."
                    )
                if suffix in BLOCKED_EXECUTABLE_EXTENSIONS:
                    raise ArchiveValidationError(
                        f"Unsupported executable or binary file type '{suffix}' in entry: {normalized.as_posix()}."
                    )

                if suffix not in ALLOWED_EXTENSIONS:
                    skipped_files.append(normalized.as_posix())
                    continue

                declared_total += max(0, info.file_size)
                if declared_total > MAX_EXTRACTED_BYTES:
                    raise ArchiveValidationError(
                        f"Extracted size exceeds maximum limit of {MAX_EXTRACTED_BYTES // (1024 * 1024)} MB."
                    )

                staged_python.append((info, normalized))

            if not staged_python:
                detail = "No Python (.py) source files found in archive."
                if skipped_files:
                    detail += f" Skipped unsupported file(s): {', '.join(skipped_files[:5])}."
                raise ArchiveValidationError(detail)

            strip_prefix = _common_wrapper_prefix(staged_python)
            resolved_dest = dest_source_dir.resolve()
            resolved_dest.mkdir(parents=True, exist_ok=True)

            accepted_files: list[str] = []
            actual_total = 0
            total_lines = 0

            for info, rel_path in staged_python:
                final_rel = (
                    PurePosixPath(*rel_path.parts[1:]) if strip_prefix else rel_path
                )
                if not final_rel.parts:
                    raise ArchiveValidationError("Invalid empty target path after normalization.")

                target_path = (resolved_dest / Path(*final_rel.parts)).resolve()
                if not target_path.is_relative_to(resolved_dest) or target_path.is_symlink():
                    raise ArchiveValidationError(
                        f"Path traversal detected for archive entry: {rel_path.as_posix()}"
                    )

                content_bytes, actual_total = _read_bounded_entry(
                    zf, info, actual_total, MAX_EXTRACTED_BYTES
                )
                if b"\x00" in content_bytes:
                    raise ArchiveValidationError(
                        f"Binary content or null bytes detected in Python file: {final_rel.as_posix()}"
                    )
                try:
                    text = content_bytes.decode("utf-8")
                except UnicodeDecodeError as exc:
                    raise ArchiveValidationError(
                        f"Python file '{final_rel.as_posix()}' is not valid UTF-8 text."
                    ) from exc

                target_path.parent.mkdir(parents=True, exist_ok=True)
                target_path.write_text(text, encoding="utf-8")
                accepted_files.append(final_rel.as_posix())
                total_lines += len(text.splitlines())

            if skipped_files:
                preview = ", ".join(skipped_files[:5])
                extra = f" (+{len(skipped_files) - 5} more)" if len(skipped_files) > 5 else ""
                warnings.append(
                    f"Skipped {len(skipped_files)} unsupported non-Python file(s): {preview}{extra}. Only .py files are analyzed."
                )

            return ExtractedArchive(
                accepted_files=sorted(accepted_files),
                skipped_files=sorted(skipped_files),
                warnings=warnings,
                total_extracted_bytes=actual_total,
                total_lines=total_lines,
            )
    except zipfile.BadZipFile as exc:
        raise ArchiveValidationError("Uploaded file is corrupted or not a valid ZIP archive.") from exc


def _validate_and_normalize_entry_path(raw_name: str) -> PurePosixPath:
    if raw_name.startswith(("/", "\\")) or _DRIVE_RE.match(raw_name):
        raise ArchiveValidationError(
            f"Absolute paths are not allowed in archives (entry: {raw_name})."
        )
    posix_raw = raw_name.replace("\\", "/")
    parts = [part for part in posix_raw.split("/") if part not in ("", ".")]
    if not parts:
        raise ArchiveValidationError(f"Invalid empty path in archive (entry: {raw_name}).")
    if any(part == ".." for part in parts):
        raise ArchiveValidationError(
            f"Path traversal ('..') is not allowed in archives (entry: {raw_name})."
        )
    if PurePosixPath(parts[-1]).stem.upper() in _WINDOWS_RESERVED_NAMES:
        raise ArchiveValidationError(
            f"Reserved Windows device filename is not allowed in archives (entry: {raw_name})."
        )
    if len(parts) > MAX_DIR_DEPTH:
        raise ArchiveValidationError(
            f"Directory depth ({len(parts)}) exceeds maximum allowed depth of {MAX_DIR_DEPTH} (entry: {raw_name})."
        )
    return PurePosixPath(*parts)


def _common_wrapper_prefix(staged: list[tuple[zipfile.ZipInfo, PurePosixPath]]) -> bool:
    """Strip a single outer wrapper directory unless it is itself a Python package."""
    first_parts = {path.parts[0] for _info, path in staged}
    if len(first_parts) != 1:
        return False
    if any(len(path.parts) < 2 for _info, path in staged):
        return False
    wrapper = next(iter(first_parts))
    has_root_init = any(
        path.parts == (wrapper, "__init__.py") for _info, path in staged
    )
    return not has_root_init


def _read_bounded_entry(
    zf: zipfile.ZipFile,
    info: zipfile.ZipInfo,
    running_total: int,
    max_total: int,
) -> tuple[bytes, int]:
    chunks: list[bytes] = []
    with zf.open(info, "r") as handle:
        while True:
            chunk = handle.read(65536)
            if not chunk:
                break
            running_total += len(chunk)
            if running_total > max_total:
                raise ArchiveValidationError(
                    f"Extracted size exceeds maximum limit of {max_total // (1024 * 1024)} MB."
                )
            chunks.append(chunk)
    return b"".join(chunks), running_total
