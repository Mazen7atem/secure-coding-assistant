"""Shared test helpers."""

from collections.abc import Callable

import pytest
import tree_sitter_c
import tree_sitter_javascript
import tree_sitter_python
from fastapi.testclient import TestClient
from tree_sitter import Language as Grammar
from tree_sitter import Parser

from app.contracts.detector import SourceFile
from app.contracts.models import Language
from app.main import app

GRAMMARS = {
    Language.PYTHON: Grammar(tree_sitter_python.language()),
    Language.JAVASCRIPT: Grammar(tree_sitter_javascript.language()),
    Language.C: Grammar(tree_sitter_c.language()),
}


@pytest.fixture
def client() -> TestClient:
    return TestClient(app)


@pytest.fixture
def make_source() -> Callable[..., SourceFile]:
    """Build a SourceFile for a detector test, so detectors do not have to wait for M1-1."""

    def make(text: str, language: Language, path: str = "test-input") -> SourceFile:
        tree = Parser(GRAMMARS[language]).parse(text.encode())
        return SourceFile(path=path, language=language, text=text, tree=tree)

    return make
