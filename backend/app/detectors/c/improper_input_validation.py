"""Recognize unchecked converted external numbers used as indices or sizes (CWE-20).

This is deliberately a local heuristic, not a proof of memory safety.
"""

import re

from tree_sitter import Node

from app.contracts.detector import Detector, SourceFile
from app.contracts.models import Confidence, Language, RawFinding, TraceStep
from app.engine.nodes import make_finding, node_text, walk

CONVERSIONS = {"atoi", "atol", "atoll", "strtol", "strtoul", "strtoll", "strtoull"}
SIZE_ARGUMENTS = {
    "malloc": (0,),
    "calloc": (0, 1),
    "realloc": (1,),
    "memcpy": (2,),
    "memmove": (2,),
    "memset": (2,),
    "read": (2,),
}


def external_number(node: Node | None, tracked: dict[str, Node]) -> Node | None:
    if node is None:
        return None
    if node.type == "identifier":
        return tracked.get(node_text(node))
    if node.type == "call_expression":
        if node_text(node.child_by_field_name("function")) in CONVERSIONS:
            args = node.child_by_field_name("arguments")
            if args and args.named_children:
                first = args.named_children[0]
                if first.type not in {"string_literal", "concatenated_string"}:
                    return node
    return None


def guarded_names(condition: str, tracked: dict[str, Node], *, rejection: bool) -> set[str]:
    """Only recognize paired simple lower and upper bounds for one variable."""
    safe = set()
    for name in tracked:
        n = re.escape(name)
        if rejection:
            low, high, join = rf"\b{n}\s*<\s*0\b", rf"\b{n}\s*>=\s*\d+\b", "||"
        else:
            low, high, join = rf"\b{n}\s*>=\s*0\b", rf"\b{n}\s*<\s*\d+\b", "&&"
        if join in condition and re.search(low, condition) and re.search(high, condition):
            safe.add(name)
    return safe


def returns(node: Node | None) -> bool:
    return node is not None and (
        node.type == "return_statement"
        or (
            node.type == "compound_statement"
            and bool(node.named_children)
            and node.named_children[-1].type == "return_statement"
        )
    )


class ImproperInputValidationDetector(Detector):
    rule_id = "improper-input-validation"
    languages = frozenset({Language.C})

    def detect(self, source_file: SourceFile) -> list[RawFinding]:
        findings = []

        def inspect(node: Node, tracked: dict[str, Node], safe: set[str], depth: int = 0):
            if depth > 80:
                return
            if node.type == "if_statement":
                condition = node_text(node.child_by_field_name("condition"))
                yes = node.child_by_field_name("consequence")
                no = node.child_by_field_name("alternative")
                if yes:
                    inspect(
                        yes,
                        tracked.copy(),
                        safe | guarded_names(condition, tracked, rejection=False),
                        depth + 1,
                    )
                if no:
                    inspect(no, tracked.copy(), safe.copy(), depth + 1)
                if returns(yes) and no is None:
                    safe.update(guarded_names(condition, tracked, rejection=True))
                return
            if node.type in {"init_declarator", "assignment_expression"}:
                target = node.child_by_field_name(
                    "declarator" if node.type == "init_declarator" else "left"
                )
                value = node.child_by_field_name(
                    "value" if node.type == "init_declarator" else "right"
                )
                if target is not None and target.type == "identifier":
                    name = node_text(target)
                    source = external_number(value, tracked)
                    if source is not None:
                        tracked[name] = source
                    else:
                        tracked.pop(name, None)
                    safe.discard(name)

            candidates = []
            if node.type == "subscript_expression":
                candidates.append(node.child_by_field_name("index"))
            elif node.type == "call_expression":
                positions = SIZE_ARGUMENTS.get(node_text(node.child_by_field_name("function")), ())
                args = node.child_by_field_name("arguments")
                if args:
                    values = [c for c in args.named_children if c.type != "comment"]
                    candidates.extend(values[i] for i in positions if i < len(values))
            for arg in candidates:
                source = external_number(arg, tracked)
                if source is not None and node_text(arg) not in safe:
                    findings.append(
                        make_finding(
                            rule_id=self.rule_id,
                            source_file=source_file,
                            node=node,
                            confidence=Confidence.MEDIUM,
                            trace=[
                                TraceStep(
                                    line=source.start_point.row + 1,
                                    description="Number converted from a nonliteral input",
                                ),
                                TraceStep(
                                    line=node.start_point.row + 1,
                                    description="Number used as an index or size without a check",
                                ),
                            ],
                        )
                    )
                    break
            for child in node.named_children:
                inspect(child, tracked, safe, depth + 1)

        for node in walk(source_file.tree.root_node):
            if node.type == "function_definition":
                body = node.child_by_field_name("body")
                if body:
                    inspect(body, {}, set())
        return findings
