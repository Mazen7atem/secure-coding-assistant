"""Open redirect (CWE-601). Owner: Member 2."""

from tree_sitter import Node

from app.contracts.detector import Detector, SourceFile
from app.contracts.models import Language, RawFinding
from app.detectors.javascript._assignments import Assignments
from app.detectors.javascript._helpers import (
    call_arguments,
    call_name,
    collect_assignments,
    every_part_is_safe,
    is_static_string,
    make_finding,
    node_text,
    trace_to_sink,
    unwrap_parens,
    walk,
)

LOCATION_ASSIGN_TARGETS = frozenset(
    {
        "location",
        "window.location",
        "document.location",
        "location.href",
        "window.location.href",
        "document.location.href",
    }
)
LOCATION_CALLS = frozenset(
    {
        "location.assign",
        "location.replace",
        "window.location.assign",
        "window.location.replace",
        "document.location.assign",
        "document.location.replace",
    }
)


def _is_static_allowlist_object(node: Node) -> bool:
    """Return True if `node` is an object literal whose values are all static strings."""
    node = unwrap_parens(node)
    if node.type != "object":
        return False
    pairs = [child for child in node.named_children if child.type == "pair"]
    if not pairs:
        return False
    for pair in pairs:
        val = pair.child_by_field_name("value")
        if val is None or not is_static_string(val):
            return False
    return True


def _is_safe_redirect_expr(expr: Node, assignments: Assignments) -> bool:
    """Return True if `expr` is a static URL or a lookup into a static allowlist object."""

    def is_allowlist_lookup(part: Node) -> bool:  # ALLOWED[key]
        obj = part.child_by_field_name("object") if part.type == "subscript_expression" else None
        if obj is None or obj.type != "identifier":
            return False
        values = assignments.values_of(obj)
        return bool(values) and all(
            value is not None and _is_static_allowlist_object(value) for value in values
        )

    return every_part_is_safe(expr, assignments, is_allowlist_lookup, split_text=False)


class OpenRedirectDetector(Detector):
    rule_id = "open-redirect"
    languages = frozenset({Language.JAVASCRIPT})

    def detect(self, source_file: SourceFile) -> list[RawFinding]:
        root = source_file.tree.root_node
        assignments = collect_assignments(root)
        findings: list[RawFinding] = []

        for node in walk(root):
            if node.type == "call_expression":
                callee = call_name(node)
                args = call_arguments(node)

                target_arg: Node | None = None
                if callee.endswith(".redirect") and args:
                    # Express supports res.redirect(url) and res.redirect(status, url).
                    target_arg = args[1] if len(args) >= 2 else args[0]
                elif callee in LOCATION_CALLS and args:
                    target_arg = args[0]

                if target_arg is not None and not _is_safe_redirect_expr(target_arg, assignments):
                    confidence, trace = trace_to_sink(target_arg, node, f"{callee}()", assignments)
                    findings.append(
                        make_finding(
                            rule_id=self.rule_id,
                            source_file=source_file,
                            node=node,
                            confidence=confidence,
                            trace=trace,
                        )
                    )

            elif node.type == "assignment_expression":
                left = node.child_by_field_name("left")
                right = node.child_by_field_name("right")
                if (
                    left is not None
                    and right is not None
                    and node_text(left) in LOCATION_ASSIGN_TARGETS
                    and not _is_safe_redirect_expr(right, assignments)
                ):
                    confidence, trace = trace_to_sink(right, node, node_text(left), assignments)
                    findings.append(
                        make_finding(
                            rule_id=self.rule_id,
                            source_file=source_file,
                            node=node,
                            confidence=confidence,
                            trace=trace,
                        )
                    )

        return findings
