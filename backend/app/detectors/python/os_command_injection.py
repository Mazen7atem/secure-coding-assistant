"""OS command injection (CWE-78). Owner: Member 1."""

from app.contracts.detector import Detector, SourceFile
from app.contracts.models import Language, RawFinding


class OsCommandInjectionDetector(Detector):
    rule_id = "os-command-injection"
    languages = frozenset({Language.PYTHON})

    def detect(self, source_file: SourceFile) -> list[RawFinding]:
        # TODO(M1-5): implement. Samples and tests are M1-6.
        raise NotImplementedError("TODO(M1-5): os-command-injection detector")
