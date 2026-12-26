"""Tests for comparing two scans (M2-4)."""

from datetime import UTC, datetime

from app.contracts.models import Confidence, Finding, ScanResult, Severity
from app.reporting.compare import compare


def make_finding(
    finding_id: str,
    *,
    rule_id: str = "sql-injection",
    file: str = "app.py",
    line: int = 10,
    snippet: str = "    cursor.execute(query)",
) -> Finding:
    return Finding(
        id=finding_id,
        rule_id=rule_id,
        name=rule_id,
        cwe="CWE-89",
        owasp="A05:2025 Injection",
        severity=Severity.CRITICAL,
        file=file,
        line=line,
        column=1,
        end_line=line,
        snippet=snippet,
        confidence=Confidence.HIGH,
        explanation="Explanation",
        danger="Danger",
        recommendation="Recommendation",
        vulnerable_example="bad()",
        fixed_example="good()",
    )


def make_scan(scan_id: str, findings: list[Finding], *, mock: bool = False) -> ScanResult:
    counts = {severity: 0 for severity in Severity}
    for finding in findings:
        counts[finding.severity] += 1
    return ScanResult(
        id=scan_id,
        created_at=datetime(2026, 2, 1, tzinfo=UTC),
        files_scanned=1,
        findings=findings,
        counts_by_severity=counts,
        errors=[],
        mock=mock,
    )


def test_adding_lines_above_a_finding_still_reports_it_as_remaining():
    before_finding = make_finding("b-1", line=10, snippet="    cursor.execute(query)")
    # Adding 12 lines above and changing indentation moves the line number.
    after_finding = make_finding("a-1", line=22, snippet="        cursor.execute(query)")

    result = compare(make_scan("s1", [before_finding]), make_scan("s2", [after_finding]))

    assert result.fixed == []
    assert result.new == []
    assert result.remaining == [after_finding]
    assert not result.mock


def test_classifies_fixed_remaining_and_new():
    f_fixed = make_finding("b-1", rule_id="sql-injection", line=5, snippet="cursor.execute(q)")
    f_before_rem = make_finding("b-2", rule_id="path-traversal", line=12, snippet="open(p)")
    f_after_rem = make_finding("a-1", rule_id="path-traversal", line=18, snippet="open(p)")
    f_new = make_finding("a-2", rule_id="code-injection", line=30, snippet="eval(x)")

    result = compare(
        make_scan("s1", [f_fixed, f_before_rem]),
        make_scan("s2", [f_after_rem, f_new]),
    )

    assert result.fixed == [f_fixed]
    assert result.remaining == [f_after_rem]
    assert result.new == [f_new]


def test_duplicate_identical_findings_match_one_to_one():
    b1 = make_finding("b-1", line=5, snippet="strcpy(dst, src);")
    b2 = make_finding("b-2", line=15, snippet="strcpy(dst, src);")
    a1 = make_finding("a-1", line=20, snippet="strcpy(dst, src);")

    # Two before, one after -> 1 remaining, 1 fixed
    res_fix_one = compare(make_scan("s1", [b1, b2]), make_scan("s2", [a1]))
    assert len(res_fix_one.remaining) == 1
    assert res_fix_one.remaining[0] == a1
    assert len(res_fix_one.fixed) == 1
    assert res_fix_one.new == []

    # One before, two after -> 1 remaining, 1 new
    a2 = make_finding("a-2", line=35, snippet="strcpy(dst, src);")
    res_add_one = compare(make_scan("s1", [b1]), make_scan("s2", [a1, a2]))
    assert res_add_one.fixed == []
    assert res_add_one.remaining == [a1]
    assert res_add_one.new == [a2]


def test_different_files_or_rules_do_not_match():
    before_f = make_finding("b-1", rule_id="sql-injection", file="a.py", snippet="run(x)")
    after_other_file = make_finding("a-1", rule_id="sql-injection", file="b.py", snippet="run(x)")
    after_other_rule = make_finding("a-2", rule_id="code-injection", file="a.py", snippet="run(x)")

    result = compare(
        make_scan("s1", [before_f]),
        make_scan("s2", [after_other_file, after_other_rule]),
    )

    assert result.fixed == [before_f]
    assert result.remaining == []
    assert result.new == [after_other_file, after_other_rule]


def test_empty_scans_compare_cleanly():
    result = compare(make_scan("s1", []), make_scan("s2", []))
    assert result.fixed == []
    assert result.remaining == []
    assert result.new == []
    assert not result.mock
