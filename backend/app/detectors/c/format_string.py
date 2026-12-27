"""Flag nonliteral format arguments to printf-family functions (CWE-134)."""

from app.contracts.detector import Detector, SourceFile
from app.contracts.models import Confidence, Language, RawFinding
from app.engine.nodes import make_finding, node_text, walk

FORMAT_INDEX = {
    "printf": 0,
    "vprintf": 0,
    "fprintf": 1,
    "dprintf": 1,
    "vdprintf": 1,
    "vfprintf": 1,
    "sprintf": 1,
    "vsprintf": 1,
    "snprintf": 2,
    "vsnprintf": 2,
    "syslog": 1,
}


class FormatStringDetector(Detector):
    rule_id = "format-string"
    languages = frozenset({Language.C})

    def detect(self, source_file: SourceFile) -> list[RawFinding]:
        findings = []
        for node in walk(source_file.tree.root_node):
            if node.type != "call_expression":
                continue
            index = FORMAT_INDEX.get(node_text(node.child_by_field_name("function")))
            args = node.child_by_field_name("arguments")
            if index is None or args is None:
                continue
            values = [child for child in args.named_children if child.type != "comment"]
            if len(values) <= index or values[index].type in {
                "string_literal",
                "concatenated_string",
            }:
                continue
            findings.append(
                make_finding(
                    rule_id=self.rule_id,
                    source_file=source_file,
                    node=node,
                    confidence=Confidence.MEDIUM,
                )
            )
        return findings
