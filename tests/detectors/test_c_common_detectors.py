"""Member 3 detector regression checks. Samples are parsed as text, never run."""

import pytest

from app.contracts.models import Language
from app.detectors.c.buffer_overflow import BufferOverflowDetector
from app.detectors.c.format_string import FormatStringDetector
from app.detectors.c.improper_input_validation import ImproperInputValidationDetector
from app.detectors.common.hardcoded_credentials import HardcodedCredentialsDetector
from app.paths import REPO_ROOT


@pytest.mark.parametrize(
    ("detector", "language", "file", "line"),
    [
        (BufferOverflowDetector, Language.C, "buffer_overflow.c", 3),
        (FormatStringDetector, Language.C, "format_string.c", 3),
        (ImproperInputValidationDetector, Language.C, "improper_input_validation.c", 4),
        (HardcodedCredentialsDetector, Language.C, "hardcoded_credentials.c", 2),
        (HardcodedCredentialsDetector, Language.PYTHON, "hardcoded_credentials.py", 1),
        (HardcodedCredentialsDetector, Language.JAVASCRIPT, "hardcoded_credentials.js", 1),
    ],
)
def test_vulnerable_and_fixed_samples(make_source, detector, language, file, line):
    def read(kind):
        path = REPO_ROOT / "samples" / kind / language.value / file
        return make_source(path.read_text(encoding="utf-8"), language, file)

    assert [f.line for f in detector().detect(read("vulnerable"))] == [line]
    assert detector().detect(read("fixed")) == []


@pytest.mark.parametrize(
    ("detector", "code"),
    [
        (BufferOverflowDetector, 'void f(){ /* strcpy(a,b); */ puts("gets"); }'),
        (FormatStringDetector, 'void f(){ printf("%s", text); fprintf(stderr, "%s", text); }'),
        (ImproperInputValidationDetector, 'void f(){ int n=atoi("2"); a[n]=1; }'),
    ],
)
def test_non_findings(make_source, detector, code):
    assert not detector().detect(make_source(code, Language.C))


@pytest.mark.parametrize(
    ("language", "code"),
    [
        (Language.PYTHON, 'password = ""\nmessage = "not a credential"\n'),
        (Language.JAVASCRIPT, "const password = process.env.PASSWORD;"),
        (Language.C, 'char *password = getenv("PASSWORD");'),
    ],
)
def test_credential_non_findings(make_source, language, code):
    assert not HardcodedCredentialsDetector().detect(make_source(code, language))
