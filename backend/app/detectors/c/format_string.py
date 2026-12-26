"""Format string (CWE-134). Owner: Member 3."""

from app.contracts.detector import Detector, SourceFile
from app.contracts.models import Language, RawFinding


class FormatStringDetector(Detector):
    rule_id = "format-string"
    languages = frozenset({Language.C})

    def detect(self, source_file: SourceFile) -> list[RawFinding]:
        # TODO(M3-7): implement. Samples and tests are M3-8.
        raise NotImplementedError("TODO(M3-7): format-string detector")
