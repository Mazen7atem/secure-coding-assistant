"""Weak cryptography (CWE-327). Owner: Member 2."""

from app.contracts.detector import Detector, SourceFile
from app.contracts.models import Language, RawFinding


class WeakCryptographyDetector(Detector):
    rule_id = "weak-cryptography"
    languages = frozenset({Language.JAVASCRIPT})

    def detect(self, source_file: SourceFile) -> list[RawFinding]:
        # TODO(M2-6): implement. Samples and tests are M2-7.
        raise NotImplementedError("TODO(M2-6): weak-cryptography detector")
