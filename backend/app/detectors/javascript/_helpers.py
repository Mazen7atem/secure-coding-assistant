"""Shared AST utilities for JavaScript detectors. Owner: Member 2."""

from collections.abc import Iterator

from tree_sitter import Node

from app.contracts.detector import SourceFile
from app.contracts.models import Confidence, RawFinding, TraceStep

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


def walk(node: Node) -> Iterator[Node]:
    """Yield `node` and every descendant in pre-order."""
    yield node
    for child in node.children:
        yield from walk(child)


def node_text(node: Node | None) -> str:
    """Decode a tree-sitter node's bytes as UTF-8 text."""
    if node is None or node.text is None:
        return ""
    return node.text.decode("utf-8", errors="replace")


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
    node = unwrap_parens(node)
    if string_literal_value(node) is not None:
        return True
    if node.type == "binary_expression":
        left = node.child_by_field_name("left")
        right = node.child_by_field_name("right")
        op = node.child_by_field_name("operator")
        if left and right and node_text(op) == "+":
            return is_static_string(left) and is_static_string(right)
    return False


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


def identifiers_in(node: Node) -> list[str]:
    """Return identifier names referenced inside `node` (excluding property names)."""
    names: list[str] = []
    for child in walk(node):
        if child.type == "identifier":
            parent = child.parent
            if (
                parent is not None
                and parent.type == "pair"
                and parent.child_by_field_name("key") == child
            ):
                continue
            names.append(node_text(child))
    return names


def collect_assignments(root: Node) -> dict[str, Node]:
    """Map variable names to their assigned RHS expression nodes in source order."""
    assignments: dict[str, Node] = {}
    for node in walk(root):
        if node.type == "variable_declarator":
            name_node = node.child_by_field_name("name")
            value_node = node.child_by_field_name("value")
            if name_node is not None and name_node.type == "identifier" and value_node is not None:
                assignments[node_text(name_node)] = value_node
        elif node.type == "assignment_expression":
            left = node.child_by_field_name("left")
            right = node.child_by_field_name("right")
            if left is not None and left.type == "identifier" and right is not None:
                assignments[node_text(left)] = right
    return assignments


def _looks_untrusted(expr: Node, assignments: dict[str, Node], seen: set[str]) -> Node | None:
    """Return the originating untrusted source node if `expr` flows from one."""
    text = node_text(expr)
    if any(prefix in text for prefix in UNTRUSTED_SOURCE_PREFIXES):
        return expr
    if expr.type == "call_expression":
        func = expr.child_by_field_name("function")
        if func is not None and func.type == "member_expression":
            obj = func.child_by_field_name("object")
            if obj is not None and obj.type == "identifier":
                obj_name = node_text(obj)
                if obj_name in assignments and obj_name not in seen:
                    seen.add(obj_name)
                    if _looks_untrusted(assignments[obj_name], assignments, seen) is not None:
                        return expr
    for name in identifiers_in(expr):
        if name in assignments and name not in seen:
            seen.add(name)
            origin = _looks_untrusted(assignments[name], assignments, seen)
            if origin is not None:
                return origin
    return None


def trace_to_sink(
    expr: Node,
    sink_node: Node,
    sink_label: str,
    assignments: dict[str, Node],
) -> tuple[Confidence, list[TraceStep]]:
    """Build a lightweight source-to-sink trace when `expr` traces to untrusted input."""
    steps: list[TraceStep] = []
    visited: set[str] = set()

    def follow(current: Node) -> bool:
        text = node_text(current)
        if any(prefix in text for prefix in UNTRUSTED_SOURCE_PREFIXES):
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
                    obj_name = node_text(obj)
                    if obj_name in assignments and obj_name not in visited:
                        visited.add(obj_name)
                        if follow(assignments[obj_name]):
                            steps.append(
                                TraceStep(
                                    line=current.start_point.row + 1,
                                    description=f"Read from untrusted input via {text}",
                                )
                            )
                            return True

        for name in identifiers_in(current):
            if name in assignments and name not in visited:
                visited.add(name)
                rhs = assignments[name]
                if follow(rhs):
                    if rhs.start_point.row + 1 != steps[-1].line:
                        steps.append(
                            TraceStep(
                                line=rhs.start_point.row + 1,
                                description=f"Assigned to `{name}`",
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

    if _looks_untrusted(expr, assignments, set()) is not None:
        return Confidence.HIGH, [
            TraceStep(
                line=sink_node.start_point.row + 1,
                description=f"Untrusted data reaches {sink_label}",
            )
        ]

    return Confidence.MEDIUM, []


def make_finding(
    *,
    rule_id: str,
    source_file: SourceFile,
    node: Node,
    confidence: Confidence,
    trace: list[TraceStep] | None = None,
) -> RawFinding:
    """Convert a tree-sitter node (0-indexed, byte column) into a 1-indexed RawFinding."""
    lines = source_file.text.splitlines()
    start_row, start_byte_col = node.start_point
    end_row = node.end_point.row

    line_text = lines[start_row] if start_row < len(lines) else ""
    char_col = len(line_text.encode("utf-8")[:start_byte_col].decode("utf-8", errors="replace"))
    snippet = "\n".join(lines[start_row : end_row + 1])

    return RawFinding(
        rule_id=rule_id,
        file=source_file.path,
        line=start_row + 1,
        column=char_col + 1,
        end_line=end_row + 1,
        snippet=snippet,
        confidence=confidence,
        trace=trace or [],
    )
