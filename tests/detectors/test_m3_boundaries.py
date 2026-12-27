"""Boundary examples for the four Member 3 rules. Parse fixture text only."""

import pytest

from app.contracts.models import Language
from app.detectors.c.buffer_overflow import BufferOverflowDetector
from app.detectors.c.format_string import FormatStringDetector
from app.detectors.c.improper_input_validation import ImproperInputValidationDetector
from app.detectors.common.hardcoded_credentials import HardcodedCredentialsDetector


@pytest.mark.parametrize("name", ["dprintf", "vdprintf"])
@pytest.mark.parametrize(
    ("args", "expected"),
    [
        ("fd, message, args", [2]),
        ('fd, /* format */ "%s", args', []),
        ('fd, "first " "%s", args', []),
        ("fd", []),
    ],
)
def test_descriptor_format_position(make_source, name, args, expected):
    source = make_source(f"void demo(void) {{\n  {name}({args});\n}}", Language.C)
    assert [f.line for f in FormatStringDetector().detect(source)] == expected


@pytest.mark.parametrize(
    ("detector", "code"),
    [
        pytest.param(
            BufferOverflowDetector, 'void f(){char b[8]; strcpy(b,"ok");}', id="short-copy"
        ),
        pytest.param(
            FormatStringDetector,
            'void f(){const char *fmt="ok"; printf(fmt);}',
            id="trusted-format",
        ),
        pytest.param(
            ImproperInputValidationDetector,
            "void f(char *s){int i=atoi(s); if(i<0 || i>=LIMIT)return; a[i]=1;}",
            id="symbolic-limit",
        ),
        pytest.param(
            ImproperInputValidationDetector,
            "void f(char *s){int i=atoi(s); if(0<=i && i<8)a[i]=1;}",
            id="equivalent-guard",
        ),
        pytest.param(
            HardcodedCredentialsDetector,
            'char *password="DEMO_ONLY_NOT_REAL";',
            id="dummy-password",
        ),
    ],
)
def test_known_false_positives(make_source, detector, code):
    source = make_source(code, Language.C)
    assert not source.tree.root_node.has_error
    assert [f.rule_id for f in detector().detect(source)] == [detector.rule_id]


@pytest.mark.parametrize(
    ("detector", "language", "code"),
    [
        pytest.param(
            BufferOverflowDetector,
            Language.C,
            "void f(){char b[4]; memcpy(b,s,8);}",
            id="capacity-not-inferred",
        ),
        pytest.param(
            BufferOverflowDetector,
            Language.C,
            'void f(){char b[4]; snprintf(b,32,"%s",s);}',
            id="wrong-size-argument",
        ),
        pytest.param(
            FormatStringDetector,
            Language.C,
            "void f(){int (*out)(const char *,...)=printf;out(msg);}",
            id="function-pointer",
        ),
        pytest.param(
            FormatStringDetector,
            Language.C,
            "#define EMIT printf\nvoid f(){EMIT(msg);}",
            id="macro-alias",
        ),
        pytest.param(
            FormatStringDetector, Language.C, "void f(){custom_print(msg);}", id="wrapper"
        ),
        pytest.param(
            ImproperInputValidationDetector,
            Language.C,
            'void f(){int i;scanf("%d",&i); a[i]=1;}',
            id="other-source",
        ),
        pytest.param(
            ImproperInputValidationDetector,
            Language.C,
            "void f(){int a[4];int i=atoi(s);if(i<0||i>=9)return;a[i]=1;}",
            id="wrong-bound",
        ),
        pytest.param(
            ImproperInputValidationDetector,
            Language.C,
            "void f(){int i=atoi(s);a[i+1]=1;}",
            id="arithmetic",
        ),
        pytest.param(
            ImproperInputValidationDetector,
            Language.C,
            "void f(){int n=atoi(s);malloc(n*2);}",
            id="size-expression",
        ),
        pytest.param(
            ImproperInputValidationDetector,
            Language.C,
            "void f(){int i=0;while(i<10){a[i]=1;i=atoi(s);}}",
            id="loop-carried",
        ),
        pytest.param(
            ImproperInputValidationDetector,
            Language.C,
            "void f(){int i=atoi(s);int *p=&i;a[*p]=1;}",
            id="pointer-alias",
        ),
        pytest.param(
            ImproperInputValidationDetector,
            Language.C,
            "void f(){int i=atoi(s);a[transform(i)]=1;}",
            id="through-call",
        ),
        pytest.param(
            HardcodedCredentialsDetector,
            Language.PYTHON,
            'password = decode("DEMO_ONLY")',
            id="obfuscated",
        ),
        pytest.param(
            HardcodedCredentialsDetector,
            Language.JAVASCRIPT,
            'const password = "DEMO_" + "ONLY";',
            id="concatenated",
        ),
        pytest.param(
            HardcodedCredentialsDetector,
            Language.C,
            'char *unusual_name="DEMO_ONLY";',
            id="unrecognized-name",
        ),
    ],
)
def test_known_false_negatives(make_source, detector, language, code):
    source = make_source(code, language)
    assert not source.tree.root_node.has_error
    assert not detector().detect(source)
