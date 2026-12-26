"""Proves that the pinned tree-sitter packages work together."""

import pytest

from app.contracts.models import Language

VALID = {
    Language.PYTHON: ("def f(x):\n    return x\n", "module", "function_definition"),
    Language.JAVASCRIPT: ("function f(x) { return x; }\n", "program", "function_declaration"),
    Language.C: ("int f(int x) { return x; }\n", "translation_unit", "function_definition"),
}


@pytest.mark.parametrize("language", list(Language))
def test_grammar_parses_valid_code(make_source, language):
    text, root_type, function_type = VALID[language]
    root = make_source(text, language).tree.root_node

    assert root.type == root_type
    assert not root.has_error
    assert root.children[0].type == function_type


@pytest.mark.parametrize("language", list(Language))
def test_grammar_reports_a_syntax_error_without_raising(make_source, language):
    root = make_source("f(((", language).tree.root_node

    assert root.has_error
