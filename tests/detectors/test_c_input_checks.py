"""Which checks and code paths the C input validation detector understands (M3-7)."""

import time

import pytest

from app.contracts.models import InputFile, Language
from app.detectors.c.improper_input_validation import ImproperInputValidationDetector
from app.engine import scanner


@pytest.fixture
def lines(make_source):
    """Return the lines of the findings for the body of a C function that starts in line 2."""

    def detect(body):
        code = "void f(int argc, char **argv) {\n" + body + "\n}"
        findings = ImproperInputValidationDetector().detect(make_source(code, Language.C))
        return [finding.line for finding in findings]

    return detect


READ = "int i = atoi(argv[1]); "


@pytest.mark.parametrize(
    "body",
    [
        pytest.param("if (i < 0 || i >= SIZE) return;\na[i] = 1;", id="named-limit"),
        pytest.param("if (i < 0 || i >= (int)sizeof(a)) return;\na[i] = 1;", id="sizeof"),
        pytest.param("if (i < 0 || i > 9) return;\na[i] = 1;", id="greater-than"),
        pytest.param("if (i >= 10 || i < 0) return;\na[i] = 1;", id="other-order"),
        pytest.param("if (0 > i || 10 <= i) return;\na[i] = 1;", id="limit-first"),
        pytest.param("if (0 <= i && i < 10) a[i] = 1;", id="allowed-range"),
        pytest.param("if (!(i >= 0 && i < 10)) return;\na[i] = 1;", id="negated"),
        pytest.param("if (i < 0) return;\nif (i >= 10) return;\na[i] = 1;", id="two-checks"),
        pytest.param("if (argc && i >= 0 && i < 10 && a[i]) return;", id="same-condition"),
        pytest.param("a[0] = i >= 0 && i < 10 ? a[i] : 0;", id="conditional-expression"),
        pytest.param("if (i < 0 || i >= 10) { exit(1); }\na[i] = 1;", id="exit"),
        pytest.param("if (i < 0 || i >= 10) abort();\na[i] = 1;", id="abort"),
        pytest.param("if (i < 0 || i >= 10) return; else a[i] = 1;", id="else"),
        pytest.param("if (i < 0 || i >= 10) goto out;\na[i] = 1;\nout: return;", id="goto"),
        pytest.param("if (i < 0) i = 0;\nif (i > 9) i = 9;\na[i] = 1;", id="replaced"),
        pytest.param("while (i < 0 || i > 9) i = atoi(argv[2]);\na[i] = 1;", id="ask-again"),
        pytest.param("while (1) { if (i < 0 || i > 9) break; a[i] = 1; }", id="break"),
        pytest.param("int j = i;\nif (j < 0 || j > 9) return;\na[j] = 1;", id="copy"),
    ],
)
def test_a_correct_check_is_understood(lines, body):
    assert lines(READ + body) == []


@pytest.mark.parametrize(
    ("body", "expected"),
    [
        pytest.param("\nif (i >= SIZE) return;\na[i] = 1;", [4], id="no-lower-limit"),
        pytest.param("\nif (i < 0) return;\na[i] = 1;", [4], id="no-upper-limit"),
        pytest.param("\nif (i < -5 || i > 9) return;\na[i] = 1;", [4], id="negative-limit"),
        pytest.param("\nif (i < 0 && i > 9) return;\na[i] = 1;", [4], id="wrong-operator"),
        pytest.param("\nif (i < 0 || i > 9) puts(argv[1]);\na[i] = 1;", [4], id="only-a-message"),
        pytest.param("\nif (i < 0 || i > 9) a[i] = 1;", [3], id="wrong-side"),
        pytest.param("\nif (i < 0 || a[i] || i > 9) return;", [3], id="used-before-the-check"),
        pytest.param(
            "int n = atoi(argv[2]);\nif (i < 0 || i >= n) return;\na[i] = 1;", [4], id="input-limit"
        ),
        pytest.param(
            "\nif (i < 0 || i > 9) return;\ni = atoi(argv[2]);\na[i] = 1;", [5], id="new-value"
        ),
        pytest.param("\nif (argc) { if (i < 0 || i > 9) return; }\na[i] = 1;", [4], id="one-path"),
        pytest.param("\n#ifdef X\nreturn;\n#endif\na[i] = 1;", [6], id="preprocessor"),
        pytest.param(
            "\nswitch (argc) {\ncase 1: return;\ncase 2: a[i] = 1; break;\n}\na[i] = 2;",
            [5, 7],
            id="switch",
        ),
    ],
)
def test_a_missing_or_wrong_check_is_reported(lines, body, expected):
    assert lines(READ + body) == expected


@pytest.mark.parametrize(
    ("body", "expected"),
    [
        pytest.param("int i = 0; if (argc) i = atoi(argv[1]);\na[i] = 1;", [3], id="set-in-if"),
        pytest.param("int i = atoi(argv[1]);\nif (a[i]) return;", [3], id="used-in-condition"),
        pytest.param("size_t n = (size_t)atoi(argv[1]);\nmalloc(n);", [3], id="cast"),
        pytest.param("int i;\nif ((i = atoi(argv[1])) > 9) return;\na[i] = 1;", [4], id="nested"),
    ],
)
def test_the_number_is_followed(lines, body, expected):
    assert lines(body) == expected


@pytest.mark.parametrize("type_name", ["size_t", "unsigned int", "uint32_t"])
def test_an_unsigned_number_needs_only_an_upper_limit(lines, type_name):
    start = f"{type_name} n; n = strtoul(argv[1], 0, 10);\n"
    assert lines(start + "if (n >= sizeof(a)) return;\na[n] = 1;") == []
    assert lines(start + "a[n] = 1;") == [3]


@pytest.mark.parametrize(
    "body",
    [
        pytest.param(
            "if (0) {}" + " else if (argc) {}" * 3000 + " else { a[i] = 1; }", id="else-if"
        ),
        pytest.param("{" * 3000 + "a[i] = 1;" + "}" * 3000, id="blocks"),
        pytest.param("a[" + "(" * 3000 + "i" + ")" * 3000 + "] = 1;", id="parentheses"),
        pytest.param("if (argc" + " || argc" * 3000 + ") return; a[i] = 1;", id="long-condition"),
    ],
)
def test_deeply_nested_code_is_checked_to_the_end(lines, body):
    start = time.perf_counter()
    assert lines(READ + body) == [2]
    assert time.perf_counter() - start < 5


def test_too_many_numbers_are_shown_as_an_error():
    numbers = "".join(f"int a{i} = atoi(s);" for i in range(1001))
    text = "void f(char *s) {" + numbers + " strcpy(b, s); }"
    result = scanner.scan([InputFile(path="big.c", language=Language.C, text=text)])
    assert [finding.rule_id for finding in result.findings] == ["buffer-overflow"]
    assert [error.file for error in result.errors] == ["big.c"]
    assert "improper-input-validation" in result.errors[0].message
