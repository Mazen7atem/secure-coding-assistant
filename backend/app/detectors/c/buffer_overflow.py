"""Flag inherently unbounded C string and input operations (CWE-120)."""

from app.contracts.detector import Detector, SourceFile
from app.contracts.models import Confidence, Language, RawFinding
from app.engine.nodes import make_finding, node_text, walk

UNBOUNDED = {"gets", "strcpy", "strcat", "sprintf", "vsprintf"}


class BufferOverflowDetector(Detector):
    rule_id = "buffer-overflow"
    languages = frozenset({Language.C})

    def detect(self, source_file: SourceFile) -> list[RawFinding]:
        return [
            make_finding(
                rule_id=self.rule_id,
                source_file=source_file,
                node=node,
                confidence=Confidence.MEDIUM,
            )
            for node in walk(source_file.tree.root_node)
            if node.type == "call_expression"
            and node_text(node.child_by_field_name("function")) in UNBOUNDED
        ]
