"""Hardcoded credentials (CWE-798). Owner: Member 3."""

from app.contracts.detector import Detector, SourceFile
from app.contracts.models import Language, RawFinding


class HardcodedCredentialsDetector(Detector):
    rule_id = "hardcoded-credentials"
    languages = frozenset({Language.PYTHON, Language.JAVASCRIPT, Language.C})

    def detect(self, source_file: SourceFile) -> list[RawFinding]:
        # TODO(M3-7): implement. Samples and tests are M3-8.
        raise NotImplementedError("TODO(M3-7): hardcoded-credentials detector")
