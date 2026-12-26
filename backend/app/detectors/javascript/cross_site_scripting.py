"""Cross-site scripting (XSS) (CWE-79). Owner: Member 2."""

from app.contracts.detector import Detector, SourceFile
from app.contracts.models import Language, RawFinding


class CrossSiteScriptingDetector(Detector):
    rule_id = "cross-site-scripting"
    languages = frozenset({Language.JAVASCRIPT})

    def detect(self, source_file: SourceFile) -> list[RawFinding]:
        # TODO(M2-6): implement. Samples and tests are M2-7.
        raise NotImplementedError("TODO(M2-6): cross-site-scripting detector")
