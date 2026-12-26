"""Shared AST utilities for JavaScript detectors. Owner: Member 2."""

from collections.abc import Callable

from tree_sitter import Node

from app.contracts.models import Confidence, TraceStep
from app.detectors.javascript._assignments import Assignments
from app.engine.nodes import make_finding, node_text, walk

__all__ = ["make_finding", "node_text", "walk"]  # used by the detectors through this module

MAX_FOLLOWED_VALUES = 200

UNTRUSTED_SOURCE_PREFIXES: tuple[str, ...] = (
    "req.query",
    "req.body",
    "req.params",
    "req.headers",
    "req.cookies",
    "request.query",
    "request.body",
    "request.params",
    "window.location",
    "document.location",
    "location.search",
    "location.hash",
    "location.href",
    "document.URL",
    "document.referrer",
    "window.name",
    "prompt(",
)


def unwrap_parens(node: Node) -> Node:
    """Strip surrounding parenthesized_expression wrappers."""
    while node.type == "parenthesized_expression" and node.named_children:
        node = node.named_children[0]
    return node


def string_literal_value(node: Node) -> str | None:
    """Return the string value if `node` is a static string literal, else None."""
    node = unwrap_parens(node)
    if node.type == "string":
        raw = node_text(node)
        if len(raw) >= 2 and raw[0] == raw[-1] and raw[0] in {"'", '"'}:
            return raw[1:-1]
        return raw
    if node.type == "template_string":
        if any(child.type == "template_substitution" for child in node.named_children):
            return None
        raw = node_text(node)
        return raw[1:-1] if len(raw) >= 2 and raw[0] == "`" and raw[-1] == "`" else raw
    return None


def is_static_string(node: Node) -> bool:
    """Return True if `node` evaluates to a hardcoded string with no dynamic data."""
    parts = [node]
    while parts:
        part = unwrap_parens(parts.pop())
        if string_literal_value(part) is not None:
            continue
        if part.type != "binary_expression" or _operator(part) != "+":
            return False
        parts += _both_sides(part)
    return True


def _operator(node: Node) -> str:
    return node_text(node.child_by_field_name("operator"))


def _both_sides(node: Node) -> list[Node]:
    sides = (node.child_by_field_name("left"), node.child_by_field_name("right"))
    return [side for side in sides if side is not None]


def every_part_is_safe(
    expr: Node,
    assignments: Assignments,
    is_safe: Callable[[Node], bool],
    *,
    split_text: bool,
) -> bool:
    """Return True if each value that `expr` can have is static text or passes `is_safe`.

    With `split_text`, the parts of `"<b>" + name` and of a template string are checked one
    by one. That is right for HTML. It is wrong for a URL, where the parts together matter.
    """
    parts: list[Node | None] = [expr]
    seen: set[int] = set()
    while parts:
        part = parts.pop()
        if part is None:  # a value that we do not know
            return False
        part = unwrap_parens(part)
        is_static = string_literal_value(part) is not None if split_text else is_static_string(part)
        if is_static or is_safe(part):
            continue
        if part.type == "binary_expression":
            operator = _operator(part)
            if operator not in {"||", "??"} and not (split_text and operator == "+"):
                return False
            parts += _both_sides(part)
        elif part.type == "ternary_expression":
            parts.append(part.child_by_field_name("consequence"))
            parts.append(part.child_by_field_name("alternative"))
        elif part.type == "template_string" and split_text:
            for child in part.named_children:
                if child.type == "template_substitution":
                    parts += child.named_children
        elif part.type == "identifier":
            values = assignments.values_of(part)
            if not values:
                return False
            for value in values:
                if value is None or value.id not in seen:
                    parts.append(value)
                    if value is not None:
                        seen.add(value.id)
        else:
            return False
    return True


def call_name(call: Node) -> str:
    """Return the callee text for a call_expression (e.g. 'crypto.createHash')."""
    func = call.child_by_field_name("function")
    return node_text(func)


def call_arguments(call: Node) -> list[Node]:
    """Return the named argument nodes of a call_expression or new_expression."""
    args = call.child_by_field_name("arguments")
    if args is None:
        return []
    return list(args.named_children)


def identifiers_in(node: Node) -> list[Node]:
    """Return the identifiers referenced inside `node` (excluding property names)."""
    return [child for child in walk(node) if child.type == "identifier"]


def _is_untrusted(node: Node) -> bool:
    text = node_text(node)
    return any(prefix in text for prefix in UNTRUSTED_SOURCE_PREFIXES)


def collect_assignments(root: Node) -> Assignments:
    """Collect all assignments, to look up the values of a variable at one place."""
    return Assignments(root, _is_untrusted)


def trace_to_sink(
    expr: Node,
    sink_node: Node,
    sink_label: str,
    assignments: Assignments,
) -> tuple[Confidence, list[TraceStep]]:
    """Build a lightweight source-to-sink trace when `expr` traces to untrusted input."""
    steps: list[TraceStep] = []
    visited: set[int] = set()

    def new_values(variable: Node) -> list[Node]:
        values = [
            value
            for value in assignments.values_of(variable)
            if value is not None and value.id not in visited
        ]
        visited.update(value.id for value in values)
        return values if len(visited) <= MAX_FOLLOWED_VALUES else []

    def follow(current: Node) -> bool:
        text = node_text(current)
        if _is_untrusted(current):
            steps.append(
                TraceStep(
                    line=current.start_point.row + 1,
                    description=f"Untrusted input: {text}",
                )
            )
            return True

        if current.type == "call_expression":
            func = current.child_by_field_name("function")
            if func is not None and func.type == "member_expression":
                obj = func.child_by_field_name("object")
                if obj is not None and obj.type == "identifier":
                    for value in new_values(obj):
                        if follow(value):
                            steps.append(
                                TraceStep(
                                    line=current.start_point.row + 1,
                                    description=f"Read from untrusted input via {text}",
                                )
                            )
                            return True

        for variable in identifiers_in(current):
            for rhs in new_values(variable):
                if follow(rhs):
                    if rhs.start_point.row + 1 != steps[-1].line:
                        steps.append(
                            TraceStep(
                                line=rhs.start_point.row + 1,
                                description=f"Assigned to `{node_text(variable)}`",
                            )
                        )
                    return True
        return False

    if follow(expr):
        steps.append(
            TraceStep(
                line=sink_node.start_point.row + 1,
                description=f"Reaches {sink_label}",
            )
        )
        return Confidence.HIGH, steps

    return Confidence.MEDIUM, []
