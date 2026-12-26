"""Small helpers for tree-sitter nodes. Owner: Member 1. Every detector may use them."""

from collections.abc import Iterator
from functools import lru_cache

from tree_sitter import Node

from app.contracts.detector import SourceFile
from app.contracts.models import Confidence, RawFinding, TraceStep

MAX_SNIPPET_LENGTH = 1000


def encode(text: str) -> bytes:
    """Turn text into the bytes that tree-sitter reads. Never raises."""
    return text.encode("utf-8", errors="replace")


def walk(node: Node) -> Iterator[Node]:
    """Yield `node` and everything below it, in the order of the source code.

    It keeps its own stack. A recursive version stops with a RecursionError on deeply
    nested code, such as 3000 parentheses.
    """
    stack = [node]
    while stack:
        current = stack.pop()
        yield current
        stack.extend(reversed(current.children))


def node_text(node: Node | None) -> str:
    """Return the source code of a node, or an empty string for None."""
    if node is None or node.text is None:
        return ""
    return node.text.decode("utf-8", errors="replace")


@lru_cache(maxsize=8)
def _split_lines(text: str) -> list[str]:
    """Split like tree-sitter, which starts a new line only at a line feed.

    `splitlines()` also splits at other characters, such as a form feed, and would then
    return the wrong line. The cache helps a file with many findings.
    """
    return text.split("\n")


def make_finding(
    *,
    rule_id: str,
    source_file: SourceFile,
    node: Node,
    confidence: Confidence,
    trace: list[TraceStep] | None = None,
) -> RawFinding:
    """Build a RawFinding at the position of `node`.

    tree-sitter counts from 0 and counts columns in bytes. Our models count from 1 and
    count columns in characters.
    """
    lines = _split_lines(source_file.text)
    first_row, byte_column = node.start_point
    last_row = node.end_point.row
    text_before = encode(lines[first_row])[:byte_column].decode("utf-8", errors="replace")

    snippet = "\n".join(line.rstrip("\r") for line in lines[first_row : last_row + 1])
    if len(snippet) > MAX_SNIPPET_LENGTH:
        # For example a minified file, where one line holds the whole program.
        snippet = node_text(node)[:MAX_SNIPPET_LENGTH]

    return RawFinding(
        rule_id=rule_id,
        file=source_file.path,
        line=first_row + 1,
        column=len(text_before) + 1,
        end_line=last_row + 1,
        snippet=snippet,
        confidence=confidence,
        trace=trace or [],
    )
