"""Checks the shape of the API. The mock assertions go away as the real work lands."""

import pytest

from app.contracts.models import CompareResult, ScanResult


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


def test_rules(client):
    response = client.get("/api/rules")
    assert response.status_code == 200
    assert len(response.json()) >= 10


def test_scan_snippet(client):
    body = {"code": "x = 1", "language": "python", "filename": "a.py"}
    assert_mock_scan(client.post("/api/scan/snippet", json=body))


def test_scan_snippet_refuses_an_unknown_language(client):
    body = {"code": "x = 1", "language": "cobol", "filename": "a.cob"}
    assert client.post("/api/scan/snippet", json=body).status_code == 422


def test_scan_file(client):
    response = client.post(
        "/api/scan/file", files={"file": ("a.py", b"x = 1")}, data={"language": "python"}
    )
    assert_mock_scan(response)


def test_scan_project(client):
    assert_mock_scan(client.post("/api/scan/project", files={"file": ("project.zip", b"")}))


def test_get_scan(client):
    assert_mock_scan(client.get("/api/scans/mock-scan"))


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


def test_compare(client):
    response = client.get("/api/scans/mock-scan/compare/mock-scan")
    assert response.status_code == 200
    assert CompareResult.model_validate(response.json()).mock
