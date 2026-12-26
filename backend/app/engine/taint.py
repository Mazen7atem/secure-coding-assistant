"""Taint tracking inside one function. Owner: Member 1.

This is a proposed interface for all members' detectors. Member 1 may change it until
M1-4 is merged. After that, tell Members 2 and 3 before changing it.
"""

from dataclasses import dataclass

from tree_sitter import Node

from app.contracts.detector import SourceFile
from app.contracts.models import TraceStep


@dataclass(frozen=True)
class TaintSpec:
    """What counts as a source, a sanitizer and a sink for one vulnerability.

    Names are written as in the code, such as "request.args.get" or "cursor.execute".
    """

    sources: frozenset[str]
    sinks: frozenset[str]
    sanitizers: frozenset[str] = frozenset()


@dataclass(frozen=True)
class TaintFlow:
    """Untrusted data that reached a sink."""

    sink: Node
    trace: list[TraceStep]


def find_flows(source_file: SourceFile, spec: TaintSpec) -> list[TaintFlow]:
    """Return every path from a source to a sink that no sanitizer interrupts."""
    # TODO(M1-4): implement for Python first, then JavaScript and C.
    raise NotImplementedError("TODO(M1-4): taint tracking")
