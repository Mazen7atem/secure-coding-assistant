"""Safe upload handling. Owner: Member 2.

Uploaded code is untrusted data. It is read as text and never executed or imported.
"""

from typing import BinaryIO

from app.contracts.models import InputFile, Language


class UploadError(ValueError):
    """The upload was refused. The message is safe to show to the user."""


def read_file(filename: str, stream: BinaryIO, language: Language) -> InputFile:
    """Read one uploaded file, or raise UploadError."""
    # TODO(M2-2): size limit and allowed extensions.
    raise NotImplementedError("TODO(M2-2): safe file upload")


def read_project(stream: BinaryIO) -> list[InputFile]:
    """Read a .zip project, or raise UploadError. Languages come from file extensions."""
    # TODO(M2-2): size and file-count limits, zip-slip and zip-bomb protection,
    # allowed extensions, temporary files always deleted.
    raise NotImplementedError("TODO(M2-2): safe project upload")
