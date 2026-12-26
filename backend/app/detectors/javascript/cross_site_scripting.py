"""Cross-site scripting (XSS) (CWE-79). Owner: Member 2."""

from tree_sitter import Node

from app.contracts.detector import Detector, SourceFile
from app.contracts.models import Language, RawFinding
from app.detectors.javascript._assignments import Assignments
from app.detectors.javascript._helpers import (
    call_arguments,
    call_name,
    collect_assignments,
    every_part_is_safe,
    make_finding,
    node_text,
    trace_to_sink,
    walk,
)

HTML_PROPERTIES = frozenset({"innerHTML", "outerHTML"})
HTML_SANITIZERS = frozenset(
    {
        "DOMPurify.sanitize",
        "sanitizeHtml",
        "sanitizeHTML",
        "escapeHtml",
        "escapeHTML",
        "encodeHTML",
    }
)


def _is_sanitizer_call(expr: Node) -> bool:
    callee = call_name(expr) if expr.type == "call_expression" else ""
    return callee in HTML_SANITIZERS or callee.endswith(".sanitize")


def _is_safe_html(expr: Node, assignments: Assignments) -> bool:
    """Return True if every part of `expr` is static or produced by an HTML sanitizer."""
    return every_part_is_safe(expr, assignments, _is_sanitizer_call, split_text=True)


class CrossSiteScriptingDetector(Detector):
    rule_id = "cross-site-scripting"
    languages = frozenset({Language.JAVASCRIPT})

    def detect(self, source_file: SourceFile) -> list[RawFinding]:
        root = source_file.tree.root_node
        assignments = collect_assignments(root)
        findings: list[RawFinding] = []

        for node in walk(root):
            if node.type in {"assignment_expression", "augmented_assignment_expression"}:
                left = node.child_by_field_name("left")
                right = node.child_by_field_name("right")
                if (
                    left is not None
                    and right is not None
                    and left.type == "member_expression"
                    and node_text(left.child_by_field_name("property")) in HTML_PROPERTIES
                    and not _is_safe_html(right, assignments)
                ):
                    prop = node_text(left.child_by_field_name("property"))
                    confidence, trace = trace_to_sink(right, node, prop, assignments)
                    findings.append(
                        make_finding(
                            rule_id=self.rule_id,
                            source_file=source_file,
                            node=node,
                            confidence=confidence,
                            trace=trace,
                        )
                    )

            elif node.type == "call_expression":
                callee = call_name(node)
                args = call_arguments(node)

                html_arg: Node | None = None
                if callee in {"document.write", "document.writeln"} and args:
                    html_arg = args[0]
                elif callee.endswith(".insertAdjacentHTML") and len(args) >= 2:
                    html_arg = args[1]

                if html_arg is not None and not _is_safe_html(html_arg, assignments):
                    confidence, trace = trace_to_sink(html_arg, node, f"{callee}()", assignments)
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
