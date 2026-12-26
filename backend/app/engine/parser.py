"""Turns text into a SourceFile. Owner: Member 1."""

import tree_sitter_c
import tree_sitter_javascript
import tree_sitter_python
from tree_sitter import Language as Grammar
from tree_sitter import Parser

from app.contracts.detector import SourceFile
from app.contracts.models import InputFile, Language
from app.engine.nodes import encode

GRAMMARS = {
    Language.PYTHON: Grammar(tree_sitter_python.language()),
    Language.JAVASCRIPT: Grammar(tree_sitter_javascript.language()),
    Language.C: Grammar(tree_sitter_c.language()),
}


def parse(file: InputFile) -> SourceFile:
    """Parse one file with the grammar of its language.

    A syntax error in the scanned code does not raise: tree-sitter marks the broken part
    and still returns a tree for the rest. Use `first_syntax_error` to find it.
    """
    # A new Parser for each file, because the API scans in several threads.
    tree = Parser(GRAMMARS[file.language]).parse(encode(file.text))
    return SourceFile(path=file.path, language=file.language, text=file.text, tree=tree)


def first_syntax_error(source_file: SourceFile) -> int | None:
    """Return the line of the first syntax error, or None if the file is correct."""
    stack = [source_file.tree.root_node]
    while stack:
        node = stack.pop()
        if node.is_error or node.is_missing:
            return node.start_point.row + 1
        # Only look inside the parts that contain an error.
        stack.extend(child for child in reversed(node.children) if child.has_error)
    return None
