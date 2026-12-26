"""Tests for HTML and JSON report export (M2-3)."""

from datetime import UTC, datetime

from app.api.mock import mock_scan
from app.contracts.models import (
    Confidence,
    Finding,
    ScanError,
    ScanResult,
    Severity,
    TraceStep,
)
from app.reporting import export


def make_xss_scan() -> ScanResult:
    payload = '<script>alert("xss")</script>'
    img_payload = '<img src=x onerror="alert(2)">'
    finding = Finding(
        id="f-1",
        rule_id="cross-site-scripting",
        name="Cross-site scripting (XSS)",
        cwe="CWE-79",
        owasp="A05:2025 Injection",
        severity=Severity.HIGH,
        file=f"src/{payload}.js",
        line=10,
        column=3,
        end_line=11,
        snippet=f"el.innerHTML = '{payload}{img_payload}';",
        confidence=Confidence.HIGH,
        trace=[TraceStep(line=5, description=f"Untrusted input {payload}")],
        explanation="Untrusted input is rendered as raw HTML.",
        danger="Attackers can run scripts in the browser.",
        recommendation="Use textContent instead of innerHTML.",
        vulnerable_example=f"el.innerHTML = '{payload}';",
        fixed_example="el.textContent = userInput;",
    )
    return ScanResult(
        id="scan-xss-1",
        created_at=datetime(2026, 2, 1, 10, 30, tzinfo=UTC),
        files_scanned=1,
        findings=[finding],
        counts_by_severity={
            Severity.CRITICAL: 0,
            Severity.HIGH: 1,
            Severity.MEDIUM: 0,
            Severity.LOW: 0,
        },
        errors=[ScanError(file=f"bad/{payload}.js", message=f"Syntax error near {img_payload}")],
        mock=False,
    )


def test_to_json_roundtrips_scan_result():
    scan = mock_scan()
    raw_json = export.to_json(scan)
    parsed = ScanResult.model_validate_json(raw_json)
    assert parsed == scan


def test_to_html_contains_summary_counts_findings_traces_and_errors():
    scan = mock_scan()
    html = export.to_html(scan)

    assert scan.id in html
    assert "Files scanned: 5" in html
    assert "SQL injection" in html
    assert "CWE-89" in html
    assert "A05:2025 Injection" in html
    assert "Data Flow Trace" in html
    assert "mock/broken.py" in html


def test_to_html_escapes_script_tag_in_sample_scan():
    # fixtures/sample_scan.json includes a snippet with <script>alert(1)</script>
    html = export.to_html(mock_scan())

    assert "<script>" not in html
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in html


def test_to_html_escapes_html_and_script_across_all_fields():
    html = export.to_html(make_xss_scan())

    assert "<script>" not in html
    assert "<img " not in html
    assert "&lt;script&gt;alert(&#34;xss&#34;)&lt;/script&gt;" in html
    assert "&lt;img src=x onerror=&#34;alert(2)&#34;&gt;" in html


def test_to_html_renders_clean_scan_with_no_findings():
    clean = ScanResult(
        id="scan-clean",
        created_at=datetime(2026, 2, 1, tzinfo=UTC),
        files_scanned=3,
        findings=[],
        counts_by_severity={severity: 0 for severity in Severity},
        errors=[],
        mock=False,
    )
    html = export.to_html(clean)

    assert "scan-clean" in html
    assert "No vulnerabilities found." in html
    assert "Scan Errors" not in html
