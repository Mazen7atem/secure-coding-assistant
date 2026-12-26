"""Buffer overflow (unsafe memory functions) (CWE-120). Owner: Member 3."""

from app.contracts.detector import Detector, SourceFile
from app.contracts.models import Language, RawFinding


class BufferOverflowDetector(Detector):
    rule_id = "buffer-overflow"
    languages = frozenset({Language.C})

    def detect(self, source_file: SourceFile) -> list[RawFinding]:
        # TODO(M3-7): implement. Samples and tests are M3-8.
        raise NotImplementedError("TODO(M3-7): buffer-overflow detector")
