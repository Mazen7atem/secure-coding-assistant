"""Turns text into a SourceFile. Owner: Member 1."""

from app.contracts.detector import SourceFile
from app.contracts.models import InputFile


def parse(file: InputFile) -> SourceFile:
    """Parse one file with the grammar of its language.

    A syntax error in the scanned code must not raise.
    """
    # TODO(M1-1): implement. tests/engine/test_grammars.py shows the tree-sitter API.
    raise NotImplementedError("TODO(M1-1): parser wrapper")
