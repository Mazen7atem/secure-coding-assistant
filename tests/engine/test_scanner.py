"""Tests for the scanner (M1-3). They use small fake detectors."""

from uuid import UUID

import pytest

from app.contracts.detector import Detector
from app.contracts.models import Confidence, InputFile, Language, Severity, TraceStep
from app.engine import scanner
from app.engine.nodes import make_finding, node_text, walk
from app.engine.registry import load_rules
from app.reporting.compare import compare


def call_detector(rule_id, *, function="bad", confidence=Confidence.HIGH, trace=None):
    """Build a detector that reports every call of `function`."""

    class CallDetector(Detector):
        languages = frozenset(Language)

        def detect(self, source_file):
            return [
                make_finding(
                    rule_id=self.rule_id,
                    source_file=source_file,
                    node=node,
                    confidence=confidence,
                    trace=trace,
                )
                for node in walk(source_file.tree.root_node)
                if node.type in {"call", "call_expression"}
                and node_text(node.child_by_field_name("function")) == function
            ]

    CallDetector.rule_id = rule_id
    return CallDetector()


def failing_detector(rule_id, error):
    class FailingDetector(Detector):
        languages = frozenset(Language)

        def detect(self, source_file):
            raise error

    FailingDetector.rule_id = rule_id
    return FailingDetector()


@pytest.fixture
def use_detectors(monkeypatch):
    def use(*detectors):
        monkeypatch.setattr(scanner, "get_detectors", lambda language: list(detectors))

    return use


def python_file(text, path="app.py"):
    return InputFile(path=path, language=Language.PYTHON, text=text)


def test_a_finding_is_complete(use_detectors):
    use_detectors(call_detector("sql-injection", trace=[TraceStep(line=1, description="step")]))
    result = scanner.scan([python_file("x = 1\nbad()\n")])

    rule = load_rules()["sql-injection"]
    [finding] = result.findings
    assert (finding.file, finding.line, finding.column) == ("app.py", 2, 1)
    assert finding.snippet == "bad()"
    assert finding.trace[0].description == "step"
    assert finding.name == rule.name
    assert finding.cwe == rule.cwe
    assert finding.owasp == rule.owasp
    assert finding.severity is rule.severity
    assert finding.explanation == rule.explanation
    assert finding.danger == rule.danger
    assert finding.recommendation == rule.recommendation
    assert finding.vulnerable_example == rule.examples[Language.PYTHON].vulnerable
    assert finding.fixed_example == rule.examples[Language.PYTHON].fixed
    assert not result.mock
    assert result.files_scanned == 1
    assert result.created_at.tzinfo is not None


def test_a_syntax_error_is_reported_and_the_findings_stay(use_detectors):
    use_detectors(call_detector("sql-injection"))
    result = scanner.scan([python_file("bad()\nx = = 1\n"), python_file("bad()\n", "b.py")])

    assert [(error.file, "line 2" in error.message) for error in result.errors] == [
        ("app.py", True)
    ]
    assert [finding.file for finding in result.findings] == ["app.py", "b.py"]


@pytest.mark.parametrize("error", [ValueError("boom"), RecursionError()])
def test_a_failing_detector_does_not_stop_the_scan(use_detectors, error):
    use_detectors(failing_detector("path-traversal", error), call_detector("sql-injection"))
    result = scanner.scan([python_file("bad()\n")])

    assert [finding.rule_id for finding in result.findings] == ["sql-injection"]
    [scan_error] = result.errors
    assert scan_error.file == "app.py"
    assert "path-traversal" in scan_error.message
    assert type(error).__name__ in scan_error.message


def test_a_file_that_cannot_be_parsed_does_not_stop_the_scan(use_detectors, monkeypatch):
    use_detectors(call_detector("sql-injection"))
    real_parse = scanner.parse

    def parse(file):
        if file.path == "broken.py":
            raise RuntimeError
        return real_parse(file)

    monkeypatch.setattr(scanner, "parse", parse)
    result = scanner.scan([python_file("bad()", "broken.py"), python_file("bad()")])

    assert result.files_scanned == 1
    assert [error.file for error in result.errors] == ["broken.py"]
    assert [finding.file for finding in result.findings] == ["app.py"]


def test_an_unfinished_detector_is_reported_once_for_each_scan(use_detectors):
    use_detectors(
        failing_detector("path-traversal", NotImplementedError()), call_detector("sql-injection")
    )
    result = scanner.scan([python_file("bad()", f"{number}.py") for number in range(3)])

    assert len(result.findings) == 3
    [error] = result.errors
    assert error.file is None
    assert "path-traversal" in error.message


def test_an_unknown_rule_id_is_an_error_of_that_detector(use_detectors):
    use_detectors(call_detector("no-such-rule"), call_detector("sql-injection"))
    result = scanner.scan([python_file("bad()")])

    assert [finding.rule_id for finding in result.findings] == ["sql-injection"]
    assert "no-such-rule" in result.errors[0].message


def test_findings_are_sorted_by_severity_then_file_then_line(use_detectors):
    use_detectors(
        call_detector("weak-cryptography"),  # medium
        call_detector("path-traversal"),  # high
        call_detector("sql-injection"),  # critical
    )
    code = "x = 1\nbad()\nbad()\n"
    result = scanner.scan([python_file(code, "b.py"), python_file(code, "a.py")])

    places = [("a.py", 2), ("a.py", 3), ("b.py", 2), ("b.py", 3)]
    assert [(f.severity, f.file, f.line) for f in result.findings] == [
        (severity, *place)
        for severity in (Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM)
        for place in places
    ]


def test_counts_always_have_all_four_severities(use_detectors):
    use_detectors(call_detector("sql-injection"))
    empty = {severity: 0 for severity in Severity}

    assert scanner.scan([]).counts_by_severity == empty
    assert scanner.scan([python_file("x = 1")]).counts_by_severity == empty
    counts = scanner.scan([python_file("bad()\nbad()")]).counts_by_severity
    assert counts == {**empty, Severity.CRITICAL: 2}


def test_duplicates_are_removed_and_the_most_certain_one_stays(use_detectors):
    use_detectors(
        call_detector("sql-injection", confidence=Confidence.LOW),
        call_detector("sql-injection", confidence=Confidence.HIGH),
        call_detector("sql-injection", confidence=Confidence.MEDIUM),
    )
    [finding] = scanner.scan([python_file("bad()")]).findings
    assert finding.confidence is Confidence.HIGH


def test_two_problems_on_one_line_both_stay(use_detectors):
    use_detectors(call_detector("sql-injection"))
    result = scanner.scan([python_file("bad(); bad()")])
    assert [finding.column for finding in result.findings] == [1, 8]


def test_ids_are_unique(use_detectors):
    use_detectors(call_detector("sql-injection"), call_detector("path-traversal"))
    files = [python_file("bad()\nbad()\n", "a.py"), python_file("bad()\n", "b.py")]
    first, second = scanner.scan(files), scanner.scan(files)

    ids = [finding.id for finding in first.findings]
    assert len(set(ids)) == len(ids) == 6
    assert first.id != second.id
    assert UUID(first.id)


def test_compare_works_with_real_scans(use_detectors):
    use_detectors(call_detector("sql-injection"))
    before = scanner.scan([python_file("bad(1)\nbad(2)\nbad(2)\n")])
    after = scanner.scan([python_file("# a new line\nbad(2)\nbad(3)\n")])
    result = compare(before, after)

    assert [finding.line for finding in result.fixed] == [1, 3]
    assert [finding.line for finding in result.remaining] == [2]
    assert [finding.line for finding in result.new] == [3]


def test_one_scan_can_hold_all_languages():
    result = scanner.scan(
        [
            InputFile(path="a.js", language=Language.JAVASCRIPT, text="eval(location.hash);"),
            InputFile(path="a.c", language=Language.C, text="int x;"),
            python_file("x = 1"),
        ]
    )
    assert result.files_scanned == 3
    assert [(f.rule_id, f.file) for f in result.findings] == [("code-injection", "a.js")]
