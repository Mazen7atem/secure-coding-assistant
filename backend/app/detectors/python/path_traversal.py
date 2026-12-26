"""Path traversal (CWE-22). Owner: Member 1."""

from app.contracts.detector import Detector, SourceFile
from app.contracts.models import Language, RawFinding


class PathTraversalDetector(Detector):
    rule_id = "path-traversal"
    languages = frozenset({Language.PYTHON})

    def detect(self, source_file: SourceFile) -> list[RawFinding]:
        # TODO(M1-5): implement. Samples and tests are M1-6.
        raise NotImplementedError("TODO(M1-5): path-traversal detector")
