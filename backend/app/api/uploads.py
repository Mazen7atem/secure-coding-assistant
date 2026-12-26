"""Safe upload handling. Owner: Member 2.

Uploaded code is untrusted data. It is read as text and never executed or imported.
"""

import stat
import tempfile
import zipfile
import zlib
from pathlib import Path, PurePosixPath
from typing import BinaryIO

from app.contracts.models import LANGUAGES, InputFile, Language

MAX_SNIPPET_BYTES = 1 * 1024 * 1024  # 1 MB
MAX_FILE_BYTES = 1 * 1024 * 1024  # 1 MB per source file
MAX_ZIP_BYTES = 10 * 1024 * 1024  # 10 MB compressed archive
MAX_PROJECT_UNCOMPRESSED_BYTES = 20 * 1024 * 1024  # 20 MB total uncompressed
MAX_PROJECT_FILES = 200  # max supported source files in a project
MAX_ZIP_ENTRIES = 1000  # max total entries in a zip archive
MAX_COMPRESSION_RATIO = 100  # zip-bomb ratio guard
MIN_RATIO_CHECK_BYTES = 64 * 1024  # only apply ratio guard above 64 KB
CHUNK_SIZE = 64 * 1024
ENCRYPTED_FLAG = 0x1

EXTENSIONS_BY_LANGUAGE: dict[Language, frozenset[str]] = {
    info.id: frozenset(info.extensions) for info in LANGUAGES
}
LANGUAGE_BY_EXTENSION: dict[str, Language] = {
    ext: info.id for info in LANGUAGES for ext in info.extensions
}


class UploadError(ValueError):
    """The upload was refused. The message is safe to show to the user."""

    def __init__(self, message: str, *, status_code: int = 400) -> None:
        super().__init__(message)
        self.status_code = status_code


def _read_limited(stream: BinaryIO, max_bytes: int, error_message: str) -> bytes:
    """Read up to `max_bytes` from a binary stream without loading unbounded data."""
    chunks: list[bytes] = []
    total = 0
    while True:
        chunk = stream.read(CHUNK_SIZE)
        if not chunk:
            break
        total += len(chunk)
        if total > max_bytes:
            raise UploadError(error_message, status_code=413)
        chunks.append(chunk)
    return b"".join(chunks)


def _decode_text(data: bytes, label: str) -> str:
    """Decode uploaded bytes as UTF-8 text and reject binary NUL bytes."""
    if b"\x00" in data:
        raise UploadError(f"{label} appears to be binary, not source code.", status_code=400)
    try:
        # "utf-8-sig" also removes the invisible mark that some Windows editors write first.
        return data.decode("utf-8-sig")
    except UnicodeDecodeError as exc:
        raise UploadError(f"{label} must be valid UTF-8 text.", status_code=400) from exc


def _sanitize_single_filename(filename: str) -> str:
    """Extract a safe basename for a single uploaded file."""
    if not filename or "\x00" in filename:
        raise UploadError("Filename is missing or invalid.", status_code=400)
    normalized = filename.replace("\\", "/")
    name = PurePosixPath(normalized).name
    if not name or name in {".", ".."} or not _is_valid_unicode(name):
        raise UploadError("Filename is missing or invalid.", status_code=400)
    return name


def _is_valid_unicode(text: str) -> bool:
    """JSON can hold half of a character pair. Such text cannot be stored or sent back."""
    try:
        text.encode("utf-8")
    except UnicodeEncodeError:
        return False
    return True


def _is_macos_metadata(path: PurePosixPath) -> bool:
    """macOS adds a hidden binary file such as `__MACOSX/src/._app.py` for each real file."""
    return path.parts[0] == "__MACOSX" and path.name.startswith("._")


def _validate_zip_member(info: zipfile.ZipInfo, staging_root: Path) -> PurePosixPath:
    """Reject symlinks, absolute paths, drive letters, and path traversal (zip-slip)."""
    raw_name = info.filename
    if not raw_name or "\x00" in raw_name:
        raise UploadError("Zip archive contains an invalid entry path.", status_code=400)

    mode = info.external_attr >> 16
    if stat.S_ISLNK(mode):
        raise UploadError(
            f"Zip archive contains a symbolic link ({raw_name}), which is not allowed.",
            status_code=400,
        )

    normalized = raw_name.replace("\\", "/")
    if normalized.startswith("/") or (len(normalized) >= 2 and normalized[1] == ":"):
        raise UploadError(
            f"Zip archive contains an unsafe absolute path: {raw_name}",
            status_code=400,
        )

    rel_path = PurePosixPath(normalized)
    if any(part == ".." for part in rel_path.parts):
        raise UploadError(
            f"Zip archive contains a path traversal entry: {raw_name}",
            status_code=400,
        )

    resolved_root = staging_root.resolve()
    candidate = (resolved_root / Path(*rel_path.parts)).resolve()
    if not candidate.is_relative_to(resolved_root):
        raise UploadError(
            f"Zip archive entry escapes the target folder: {raw_name}",
            status_code=400,
        )

    return rel_path


def _check_compression_ratio(uncompressed_size: int, compressed_size: int, name: str) -> None:
    """Flag suspiciously high compression ratios that indicate a zip bomb."""
    if uncompressed_size < MIN_RATIO_CHECK_BYTES:
        return
    if compressed_size == 0 or (uncompressed_size / compressed_size) > MAX_COMPRESSION_RATIO:
        raise UploadError(
            f"Zip archive entry '{name}' exceeds the allowed compression ratio "
            "(possible zip bomb).",
            status_code=413,
        )


def read_snippet(code: str, language: Language, filename: str) -> InputFile:
    """Validate a code snippet from the live editor, or raise UploadError."""
    if not _is_valid_unicode(code):
        raise UploadError("Code snippet must be valid UTF-8 text.", status_code=400)
    if len(code.encode("utf-8")) > MAX_SNIPPET_BYTES:
        raise UploadError(
            f"Code snippet exceeds the maximum size of {MAX_SNIPPET_BYTES} bytes.",
            status_code=413,
        )
    safe_name = _sanitize_single_filename(filename)
    return InputFile(path=safe_name, language=language, text=code)


def read_file(filename: str, stream: BinaryIO, language: Language) -> InputFile:
    """Read one uploaded file, or raise UploadError."""
    safe_name = _sanitize_single_filename(filename)
    ext = PurePosixPath(safe_name).suffix.lower()
    allowed = EXTENSIONS_BY_LANGUAGE[language]
    if ext not in allowed:
        expected = ", ".join(sorted(allowed))
        raise UploadError(
            f"Unsupported file extension '{ext or '(none)'}' for {language.value}. "
            f"Allowed: {expected}.",
            status_code=400,
        )

    raw = _read_limited(
        stream,
        MAX_FILE_BYTES,
        f"Uploaded file '{safe_name}' exceeds the maximum size of {MAX_FILE_BYTES} bytes.",
    )
    text = _decode_text(raw, f"Uploaded file '{safe_name}'")
    return InputFile(path=safe_name, language=language, text=text)


def read_project(stream: BinaryIO, *, temp_dir: Path | None = None) -> list[InputFile]:
    """Read a .zip project, or raise UploadError. Languages come from file extensions.

    Any temporary files created while reading the upload are always deleted before
    returning or raising.
    """
    with tempfile.TemporaryDirectory(prefix="sca-upload-", dir=temp_dir) as tmp:
        staging_root = Path(tmp)
        zip_path = staging_root / "upload.zip"

        total_zip_bytes = 0
        with zip_path.open("wb") as out:
            while True:
                chunk = stream.read(CHUNK_SIZE)
                if not chunk:
                    break
                total_zip_bytes += len(chunk)
                if total_zip_bytes > MAX_ZIP_BYTES:
                    raise UploadError(
                        f"Zip archive exceeds the maximum size of {MAX_ZIP_BYTES} bytes.",
                        status_code=413,
                    )
                out.write(chunk)

        try:
            zf = zipfile.ZipFile(zip_path, "r")
        except zipfile.BadZipFile as exc:
            raise UploadError(
                "Uploaded file is not a valid .zip archive.", status_code=400
            ) from exc

        with zf:
            infos = zf.infolist()
            if len(infos) > MAX_ZIP_ENTRIES:
                raise UploadError(
                    f"Zip archive has too many entries (limit is {MAX_ZIP_ENTRIES}).",
                    status_code=413,
                )

            files: list[InputFile] = []
            declared_uncompressed = 0
            actual_uncompressed = 0

            for info in infos:
                rel_path = _validate_zip_member(info, staging_root)
                if info.is_dir():
                    continue

                declared_uncompressed += info.file_size
                if declared_uncompressed > MAX_PROJECT_UNCOMPRESSED_BYTES:
                    raise UploadError(
                        "Zip archive uncompressed size exceeds the maximum limit "
                        f"({MAX_PROJECT_UNCOMPRESSED_BYTES} bytes).",
                        status_code=413,
                    )
                _check_compression_ratio(info.file_size, info.compress_size, info.filename)

                if _is_macos_metadata(rel_path):
                    continue

                ext = rel_path.suffix.lower()
                language = LANGUAGE_BY_EXTENSION.get(ext)
                if language is None:
                    continue

                if len(files) >= MAX_PROJECT_FILES:
                    raise UploadError(
                        "Zip archive contains too many source files "
                        f"(limit is {MAX_PROJECT_FILES}).",
                        status_code=413,
                    )

                remaining_budget = min(
                    MAX_FILE_BYTES, MAX_PROJECT_UNCOMPRESSED_BYTES - actual_uncompressed
                )
                if info.flag_bits & ENCRYPTED_FLAG:
                    raise UploadError("Zip archive is protected with a password.", status_code=400)
                try:
                    with zf.open(info, "r") as member_stream:
                        raw = _read_limited(
                            member_stream,
                            remaining_budget,
                            f"Zip archive entry '{rel_path.as_posix()}' exceeds the "
                            "allowed size limit.",
                        )
                except (zipfile.BadZipFile, zlib.error, EOFError, NotImplementedError) as exc:
                    raise UploadError(
                        f"Zip archive entry '{rel_path.as_posix()}' is damaged or uses an "
                        "unsupported compression method.",
                        status_code=400,
                    ) from exc

                actual_uncompressed += len(raw)
                _check_compression_ratio(len(raw), info.compress_size, rel_path.as_posix())
                text = _decode_text(raw, f"Zip entry '{rel_path.as_posix()}'")
                files.append(InputFile(path=rel_path.as_posix(), language=language, text=text))

        if not files:
            supported = ", ".join(sorted(LANGUAGE_BY_EXTENSION))
            raise UploadError(
                f"Zip archive contains no supported source files ({supported}).",
                status_code=400,
            )

        return files
