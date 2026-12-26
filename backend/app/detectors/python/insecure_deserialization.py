"""Insecure deserialization (CWE-502). Owner: Member 1."""

from app.contracts.detector import Detector, SourceFile
from app.contracts.models import Language, RawFinding


class InsecureDeserializationDetector(Detector):
    rule_id = "insecure-deserialization"
    languages = frozenset({Language.PYTHON})

    def detect(self, source_file: SourceFile) -> list[RawFinding]:
        # TODO(M1-5): implement. Samples and tests are M1-6.
        raise NotImplementedError("TODO(M1-5): insecure-deserialization detector")
