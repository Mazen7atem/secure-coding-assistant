"""Checks the API routes: real M2-1 store/wiring paths, M2-2 upload checks, and mock fallbacks."""

import io
import zipfile
from datetime import UTC, datetime

import pytest

from app.api import routes, uploads
from app.api.store import ScanStore
from app.contracts.models import (
    CodeExample,
    CompareResult,
    Confidence,
    Finding,
    InputFile,
    Language,
    Rule,
    RuleSummary,
    ScanResult,
    Severity,
)
from app.engine import registry, scanner


@pytest.fixture(autouse=True)
def isolated_scan_store(monkeypatch):
    monkeypatch.setattr(routes, "scan_store", ScanStore())


def make_real_scan(scan_id: str, files_scanned: int = 1) -> ScanResult:
    return ScanResult(
        id=scan_id,
        created_at=datetime(2026, 1, 1, tzinfo=UTC),
        files_scanned=files_scanned,
        findings=[],
        counts_by_severity={severity: 0 for severity in Severity},
        errors=[],
        mock=False,
    )


def assert_mock_scan(response):
    assert response.status_code == 200
    assert response.headers["X-Mock-Data"] == "true"
    scan = ScanResult.model_validate(response.json())
    assert scan.mock
    assert scan.findings


def test_page_opens(client):
    response = client.get("/")
    assert response.status_code == 200
    assert "Secure Coding Assistant" in response.text


@pytest.mark.parametrize("path", ["/js/main.js", "/vendor/monaco/vs/loader.js"])
def test_scripts_are_served_as_javascript(client, path):
    response = client.get(path)
    assert response.status_code == 200
    assert "javascript" in response.headers["content-type"]


def test_languages(client):
    response = client.get("/api/languages")
    assert response.status_code == 200
    assert [item["id"] for item in response.json()] == ["python", "javascript", "c"]


def test_rules_fallback_when_registry_not_ready(client):
    response = client.get("/api/rules")
    assert response.status_code == 200
    assert len(response.json()) >= 10


def test_rules_uses_engine_registry(client, monkeypatch):
    rule = Rule(
        id="sql-injection",
        name="SQL injection",
        cwe="CWE-89",
        owasp="A05:2025 Injection",
        severity=Severity.CRITICAL,
        explanation="Untrusted input is placed directly into SQL.",
        danger="An attacker can alter the query.",
        recommendation="Use parameterized queries.",
        examples={
            Language.PYTHON: CodeExample(
                vulnerable='cursor.execute("SELECT * FROM t WHERE id=" + uid)',
                fixed='cursor.execute("SELECT * FROM t WHERE id=?", (uid,))',
            )
        },
    )
    monkeypatch.setattr(registry, "load_rules", lambda: {rule.id: rule})

    response = client.get("/api/rules")
    assert response.status_code == 200
    assert "X-Mock-Data" not in response.headers
    summaries = [RuleSummary.model_validate(item) for item in response.json()]
    assert summaries == [
        RuleSummary(
            id="sql-injection",
            name="SQL injection",
            cwe="CWE-89",
            owasp="A05:2025 Injection",
            severity=Severity.CRITICAL,
            languages=[Language.PYTHON],
        )
    ]


def test_scan_snippet_stores_and_reads_real_scan(client, monkeypatch):
    received: list[list[InputFile]] = []

    def fake_scan(files: list[InputFile]) -> ScanResult:
        received.append(files)
        return make_real_scan("real-snippet-1", files_scanned=len(files))

    monkeypatch.setattr(scanner, "scan", fake_scan)

    body = {"code": "x = 1", "language": "python", "filename": "a.py"}
    post_response = client.post("/api/scan/snippet", json=body)
    assert post_response.status_code == 200
    assert "X-Mock-Data" not in post_response.headers
    posted = ScanResult.model_validate(post_response.json())
    assert posted.id == "real-snippet-1"
    assert not posted.mock
    assert received == [[InputFile(path="a.py", language=Language.PYTHON, text="x = 1")]]

    get_response = client.get("/api/scans/real-snippet-1")
    assert get_response.status_code == 200
    assert "X-Mock-Data" not in get_response.headers
    assert ScanResult.model_validate(get_response.json()) == posted


def test_scan_snippet_refuses_an_unknown_language(client):
    body = {"code": "x = 1", "language": "cobol", "filename": "a.cob"}
    assert client.post("/api/scan/snippet", json=body).status_code == 422


def test_scan_file_stores_and_reads_real_scan(client, monkeypatch):
    def fake_read_file(filename, stream, language):
        return InputFile(path=filename, language=language, text=stream.read().decode("utf-8"))

    monkeypatch.setattr(uploads, "read_file", fake_read_file)
    monkeypatch.setattr(scanner, "scan", lambda files: make_real_scan("real-file-1", len(files)))

    post_response = client.post(
        "/api/scan/file", files={"file": ("a.py", b"x = 1")}, data={"language": "python"}
    )
    assert post_response.status_code == 200
    assert "X-Mock-Data" not in post_response.headers
    posted = ScanResult.model_validate(post_response.json())
    assert posted.id == "real-file-1"

    get_response = client.get("/api/scans/real-file-1")
    assert get_response.status_code == 200
    assert ScanResult.model_validate(get_response.json()) == posted


def test_scan_project_stores_and_reads_real_scan(client, monkeypatch):
    monkeypatch.setattr(
        uploads,
        "read_project",
        lambda stream: [
            InputFile(path="app.py", language=Language.PYTHON, text="x = 1"),
            InputFile(path="main.js", language=Language.JAVASCRIPT, text="const x = 1;"),
        ],
    )
    monkeypatch.setattr(scanner, "scan", lambda files: make_real_scan("real-proj-1", len(files)))

    post_response = client.post("/api/scan/project", files={"file": ("project.zip", b"zipbytes")})
    assert post_response.status_code == 200
    assert "X-Mock-Data" not in post_response.headers
    posted = ScanResult.model_validate(post_response.json())
    assert posted.id == "real-proj-1"
    assert posted.files_scanned == 2

    get_response = client.get("/api/scans/real-proj-1")
    assert get_response.status_code == 200
    assert ScanResult.model_validate(get_response.json()) == posted


def test_oldest_scan_is_dropped_at_store_limit(client, monkeypatch):
    monkeypatch.setattr(routes, "scan_store", ScanStore(max_scans=2))
    ids = iter(["scan-1", "scan-2", "scan-3"])
    monkeypatch.setattr(scanner, "scan", lambda files: make_real_scan(next(ids), len(files)))

    for name in ("a.py", "b.py", "c.py"):
        resp = client.post(
            "/api/scan/snippet", json={"code": "x = 1", "language": "python", "filename": name}
        )
        assert resp.status_code == 200

    assert client.get("/api/scans/scan-1").status_code == 404
    assert client.get("/api/scans/scan-2").status_code == 200
    assert client.get("/api/scans/scan-3").status_code == 200


def _zip_bytes(entries: dict[str, bytes]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        for name, data in entries.items():
            zf.writestr(name, data)
    return buf.getvalue()


def test_scan_endpoints_fall_back_to_mock_while_stubs_unimplemented(client):
    body = {"code": "x = 1", "language": "python", "filename": "a.py"}
    assert_mock_scan(client.post("/api/scan/snippet", json=body))
    assert_mock_scan(
        client.post(
            "/api/scan/file", files={"file": ("a.py", b"x = 1")}, data={"language": "python"}
        )
    )
    assert_mock_scan(
        client.post(
            "/api/scan/project",
            files={"file": ("project.zip", _zip_bytes({"a.py": b"x = 1"}))},
        )
    )
    assert_mock_scan(client.get("/api/scans/mock-scan"))


def test_bad_uploads_return_clear_http_errors(client, monkeypatch):
    bad_ext = client.post(
        "/api/scan/file", files={"file": ("notes.txt", b"hi")}, data={"language": "python"}
    )
    assert bad_ext.status_code == 400
    assert "Unsupported file extension" in bad_ext.json()["detail"]

    bad_zip = client.post("/api/scan/project", files={"file": ("project.zip", b"not-a-zip")})
    assert bad_zip.status_code == 400
    assert "not a valid .zip" in bad_zip.json()["detail"]

    zip_slip = client.post(
        "/api/scan/project",
        files={"file": ("evil.zip", _zip_bytes({"../escape.py": b"x = 1"}))},
    )
    assert zip_slip.status_code == 400
    assert "traversal" in zip_slip.json()["detail"]

    monkeypatch.setattr(uploads, "MAX_SNIPPET_BYTES", 8)
    big_snippet = client.post(
        "/api/scan/snippet",
        json={"code": "x = 123456789", "language": "python", "filename": "a.py"},
    )
    assert big_snippet.status_code == 413
    assert "maximum size" in big_snippet.json()["detail"]


@pytest.mark.parametrize(
    "path", ["/api/scans/nope", "/api/scans/nope/report", "/api/scans/mock-scan/compare/nope"]
)
def test_unknown_scan_is_not_found(client, path):
    assert client.get(path).status_code == 404


@pytest.mark.parametrize(
    ("format", "media_type"), [("html", "text/html"), ("json", "application/json")]
)
def test_report_is_a_download(client, format, media_type):
    response = client.get("/api/scans/mock-scan/report", params={"format": format})
    assert response.status_code == 200
    assert response.headers["content-type"].startswith(media_type)
    assert response.headers["content-disposition"].startswith("attachment")
    if format == "html":
        assert "<script>" not in response.text
        assert "&lt;script&gt;alert(1)&lt;/script&gt;" in response.text
    else:
        assert ScanResult.model_validate_json(response.text).id == "mock-scan"


def test_report_downloads_real_stored_scan_in_both_formats(client, monkeypatch):
    real_scan = make_real_scan("real-report-42", files_scanned=2)
    monkeypatch.setattr(scanner, "scan", lambda files: real_scan)

    post_resp = client.post(
        "/api/scan/snippet", json={"code": "x = 1", "language": "python", "filename": "a.py"}
    )
    assert post_resp.status_code == 200

    html_resp = client.get("/api/scans/real-report-42/report", params={"format": "html"})
    assert html_resp.status_code == 200
    assert "X-Mock-Data" not in html_resp.headers
    assert html_resp.headers["content-type"].startswith("text/html")
    assert 'filename="report-real-report-42.html"' in html_resp.headers["content-disposition"]
    assert "real-report-42" in html_resp.text

    json_resp = client.get("/api/scans/real-report-42/report", params={"format": "json"})
    assert json_resp.status_code == 200
    assert "X-Mock-Data" not in json_resp.headers
    assert json_resp.headers["content-type"].startswith("application/json")
    assert 'filename="report-real-report-42.json"' in json_resp.headers["content-disposition"]
    assert ScanResult.model_validate_json(json_resp.text) == real_scan


def test_compare(client):
    response = client.get("/api/scans/mock-scan/compare/mock-scan")
    assert response.status_code == 200
    assert response.headers["X-Mock-Data"] == "true"
    compared = CompareResult.model_validate(response.json())
    assert compared.mock
    assert compared.fixed == []
    assert compared.new == []
    assert len(compared.remaining) == 4


def test_compare_real_stored_scans_handles_shifted_lines(client, monkeypatch):
    def finding(fid: str, rule_id: str, line: int, snippet: str) -> Finding:
        return Finding(
            id=fid,
            rule_id=rule_id,
            name=rule_id,
            cwe="CWE-79",
            owasp="A05:2025 Injection",
            severity=Severity.HIGH,
            file="app.js",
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

    before_scan = make_real_scan("real-before").model_copy(
        update={
            "findings": [
                finding("b-1", "cross-site-scripting", 5, "el.innerHTML = input;"),
                finding("b-2", "code-injection", 12, "eval(cmd);"),
            ],
            "counts_by_severity": {
                Severity.CRITICAL: 0,
                Severity.HIGH: 2,
                Severity.MEDIUM: 0,
                Severity.LOW: 0,
            },
        }
    )
    after_scan = make_real_scan("real-after").model_copy(
        update={
            "findings": [
                finding("a-1", "code-injection", 25, "eval(cmd);"),
                finding("a-2", "open-redirect", 30, "location = nextUrl;"),
            ],
            "counts_by_severity": {
                Severity.CRITICAL: 0,
                Severity.HIGH: 2,
                Severity.MEDIUM: 0,
                Severity.LOW: 0,
            },
        }
    )
    scans = iter([before_scan, after_scan])
    monkeypatch.setattr(scanner, "scan", lambda files: next(scans))

    assert (
        client.post(
            "/api/scan/snippet", json={"code": "v1", "language": "javascript", "filename": "app.js"}
        ).status_code
        == 200
    )
    assert (
        client.post(
            "/api/scan/snippet", json={"code": "v2", "language": "javascript", "filename": "app.js"}
        ).status_code
        == 200
    )

    response = client.get("/api/scans/real-before/compare/real-after")
    assert response.status_code == 200
    assert "X-Mock-Data" not in response.headers
    compared = CompareResult.model_validate(response.json())
    assert not compared.mock
    assert [f.id for f in compared.fixed] == ["b-1"]
    assert [(f.id, f.line) for f in compared.remaining] == [("a-1", 25)]
    assert [f.id for f in compared.new] == ["a-2"]
