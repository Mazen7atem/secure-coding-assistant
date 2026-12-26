"""Tests for the parser wrapper and the node helpers (M1-1)."""

import pytest

from app.contracts.models import Confidence, InputFile, Language
from app.engine.nodes import MAX_SNIPPET_LENGTH, make_finding, node_text, walk
from app.engine.parser import first_syntax_error, parse

VALID = {
    Language.PYTHON: "def f(x):\n    return x\n",
    Language.JAVASCRIPT: "function f(x) { return x; }\n",
    Language.C: "int f(int x) { return x; }\n",
}


def parse_text(text, language=Language.PYTHON):
    return parse(InputFile(path="test-input", language=language, text=text))


def finding_for(text, node_type, language=Language.PYTHON):
    source_file = parse_text(text, language)
    node = next(node for node in walk(source_file.tree.root_node) if node.type == node_type)
    return make_finding(
        rule_id="sql-injection", source_file=source_file, node=node, confidence=Confidence.HIGH
    )


@pytest.mark.parametrize("language", list(Language))
def test_all_languages_parse(language):
    source_file = parse_text(VALID[language], language)

    assert source_file.path == "test-input"
    assert source_file.language is language
    assert source_file.text == VALID[language]
    assert first_syntax_error(source_file) is None


@pytest.mark.parametrize("language", list(Language))
def test_a_syntax_error_is_located_and_does_not_raise(language):
    source_file = parse_text(VALID[language] + "\nf(((\n", language)

    # Some grammars mark the opening bracket, others the end where one is missing.
    assert first_syntax_error(source_file) >= 3
    assert any("function" in node.type for node in walk(source_file.tree.root_node))


@pytest.mark.parametrize("text", ["", "\n", "\ud800 = 1", "x = 1\x00"])
def test_strange_text_does_not_raise(text):
    assert parse_text(text).text == text


def test_walk_visits_nodes_in_source_order():
    names = [node_text(n) for n in walk(parse_text("a(b, c(d))\n").tree.root_node)]
    assert [name for name in names if name in {"a", "b", "c", "d"}] == ["a", "b", "c", "d"]


def test_walk_survives_deep_nesting():
    source_file = parse_text("x = " + "(" * 3000 + "1" + ")" * 3000)
    assert sum(1 for _ in walk(source_file.tree.root_node)) > 3000


def test_columns_count_characters_and_start_at_one():
    # "é" is two bytes and the emoji is four, but each is one character.
    finding = finding_for('"é😀"; f(x)\n', "call")
    assert (finding.line, finding.column) == (1, 7)


def test_a_form_feed_does_not_shift_the_snippet():
    finding = finding_for("a = 1\n\x0c\nb = 2\u2028\nf(x)\n", "call")
    assert (finding.line, finding.snippet) == (4, "f(x)")


def test_windows_line_endings_are_not_part_of_the_snippet():
    finding = finding_for("a = 1\r\nf(\r\n  x)\r\n", "call")
    assert (finding.line, finding.end_line, finding.snippet) == (2, 3, "f(\n  x)")


def test_a_very_long_line_gives_a_short_snippet():
    finding = finding_for("a = 1; " * 1000 + "f(x)", "call")
    assert finding.column == 7001
    assert finding.snippet == "f(x)"

    finding = finding_for(f"f('{'a' * 5000}')", "call")
    assert len(finding.snippet) == MAX_SNIPPET_LENGTH
