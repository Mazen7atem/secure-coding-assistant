"""Improper input validation (CWE-20). Owner: Member 3."""

from app.contracts.detector import Detector, SourceFile
from app.contracts.models import Language, RawFinding


class ImproperInputValidationDetector(Detector):
    rule_id = "improper-input-validation"
    languages = frozenset({Language.C})

    def detect(self, source_file: SourceFile) -> list[RawFinding]:
        # TODO(M3-7): implement. Samples and tests are M3-8.
        raise NotImplementedError("TODO(M3-7): improper-input-validation detector")
