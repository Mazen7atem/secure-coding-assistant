"""Code injection (eval) (CWE-95). Owner: Member 2."""

from app.contracts.detector import Detector, SourceFile
from app.contracts.models import Language, RawFinding


class CodeInjectionDetector(Detector):
    rule_id = "code-injection"
    languages = frozenset({Language.JAVASCRIPT})

    def detect(self, source_file: SourceFile) -> list[RawFinding]:
        # TODO(M2-6): implement. Samples and tests are M2-7.
        raise NotImplementedError("TODO(M2-6): code-injection detector")
