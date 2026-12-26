"""Code injection (eval) (CWE-95). Owner: Member 2."""

from tree_sitter import Node

from app.contracts.detector import Detector, SourceFile
from app.contracts.models import Confidence, Language, RawFinding
from app.detectors.javascript._assignments import Assignments
from app.detectors.javascript._helpers import (
    call_arguments,
    call_name,
    collect_assignments,
    is_static_string,
    make_finding,
    node_text,
    trace_to_sink,
    unwrap_parens,
    walk,
)

EVAL_CALLS = frozenset({"eval", "window.eval", "globalThis.eval"})
FUNCTION_CTORS = frozenset({"Function", "window.Function", "globalThis.Function"})
TIMER_CALLS = frozenset({"setTimeout", "setInterval", "window.setTimeout", "window.setInterval"})


def _is_timer_string_arg(arg: Node, assignments: Assignments) -> bool:
    """Return True if the first argument to setTimeout/setInterval is evaluated as code."""
    arg = unwrap_parens(arg)
    if arg.type in {"arrow_function", "function_expression"}:
        return False
    if arg.type in {"string", "template_string", "binary_expression"}:
        return True
    if arg.type == "identifier":
        return any(
            value is not None
            and unwrap_parens(value).type not in {"arrow_function", "function_expression"}
            for value in assignments.values_of(arg)
        )
    return False


class CodeInjectionDetector(Detector):
    rule_id = "code-injection"
    languages = frozenset({Language.JAVASCRIPT})

    def detect(self, source_file: SourceFile) -> list[RawFinding]:
        root = source_file.tree.root_node
        assignments = collect_assignments(root)
        findings: list[RawFinding] = []

        for node in walk(root):
            if node.type == "call_expression":
                callee = call_name(node)
                args = call_arguments(node)
                if not args:
                    continue

                if callee in EVAL_CALLS or callee in FUNCTION_CTORS:
                    target_arg = args[-1]
                    confidence, trace = trace_to_sink(target_arg, node, f"{callee}()", assignments)
                    if is_static_string(target_arg):
                        confidence = Confidence.MEDIUM
                    findings.append(
                        make_finding(
                            rule_id=self.rule_id,
                            source_file=source_file,
                            node=node,
                            confidence=confidence,
                            trace=trace,
                        )
                    )
                elif callee in TIMER_CALLS and _is_timer_string_arg(args[0], assignments):
                    confidence, trace = trace_to_sink(args[0], node, f"{callee}()", assignments)
                    findings.append(
                        make_finding(
                            rule_id=self.rule_id,
                            source_file=source_file,
                            node=node,
                            confidence=confidence,
                            trace=trace,
                        )
                    )

            elif node.type == "new_expression":
                ctor = node_text(node.child_by_field_name("constructor"))
                args = call_arguments(node)
                if ctor in FUNCTION_CTORS and args:
                    target_arg = args[-1]
                    confidence, trace = trace_to_sink(
                        target_arg, node, f"new {ctor}()", assignments
                    )
                    if is_static_string(target_arg):
                        confidence = Confidence.MEDIUM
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
