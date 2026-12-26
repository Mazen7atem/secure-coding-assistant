"""All API routes. Owner: Member 2. The API is documented in docs/api.md.

Every route except /api/languages returns mock data for now. The mock routes ignore
their input: they do not read, store or scan it.
"""

from enum import StrEnum
from typing import Annotated

from fastapi import APIRouter, Form, HTTPException, Response, UploadFile
from pydantic import BaseModel

from app.api import mock
from app.contracts.models import (
    LANGUAGES,
    CompareResult,
    Language,
    LanguageInfo,
    RuleSummary,
    ScanResult,
)

router = APIRouter(prefix="/api")


class SnippetRequest(BaseModel):
    code: str
    language: Language
    filename: str


class ReportFormat(StrEnum):
    HTML = "html"
    JSON = "json"


def _find_mock_scan(scan_id: str) -> ScanResult:
    scan = mock.mock_scan()
    if scan_id != scan.id:
        raise HTTPException(status_code=404, detail="Scan not found")
    return scan


@router.get("/languages")
def list_languages() -> list[LanguageInfo]:
    return list(LANGUAGES)


@router.get("/rules")
def list_rules(response: Response) -> list[RuleSummary]:
    # TODO(M2-1): build the list from the rules that the engine loads (needs M1-2).
    response.headers.update(mock.MOCK_HEADERS)
    return mock.mock_rules()


@router.post("/scan/snippet")
def scan_snippet(request: SnippetRequest, response: Response) -> ScanResult:
    # TODO(M2-1): scan the code and store the result (needs M1-3).
    # TODO(M2-2): limit the size of the code.
    response.headers.update(mock.MOCK_HEADERS)
    return mock.mock_scan()


@router.post("/scan/file")
def scan_file(
    file: UploadFile, language: Annotated[Language, Form()], response: Response
) -> ScanResult:
    # TODO(M2-1): scan the file and store the result (needs M1-3).
    # TODO(M2-2): read the upload only through app.api.uploads.
    response.headers.update(mock.MOCK_HEADERS)
    return mock.mock_scan()


@router.post("/scan/project")
def scan_project(file: UploadFile, response: Response) -> ScanResult:
    # TODO(M2-1): scan the project and store the result (needs M1-3).
    # TODO(M2-2): read the upload only through app.api.uploads.
    response.headers.update(mock.MOCK_HEADERS)
    return mock.mock_scan()


@router.get("/scans/{scan_id}")
def get_scan(scan_id: str, response: Response) -> ScanResult:
    # TODO(M2-1): read the scan from the store.
    response.headers.update(mock.MOCK_HEADERS)
    return _find_mock_scan(scan_id)


@router.get("/scans/{scan_id}/report")
def get_report(scan_id: str, format: ReportFormat = ReportFormat.HTML) -> Response:
    # TODO(M2-3): use app.reporting.export.
    scan = _find_mock_scan(scan_id)
    if format is ReportFormat.JSON:
        content, media_type = scan.model_dump_json(indent=2), "application/json"
    else:
        content, media_type = mock.MOCK_REPORT_HTML, "text/html"
    disposition = f'attachment; filename="mock-report.{format.value}"'
    return Response(
        content=content,
        media_type=media_type,
        headers={**mock.MOCK_HEADERS, "Content-Disposition": disposition},
    )


@router.get("/scans/{before_id}/compare/{after_id}")
def compare_scans(before_id: str, after_id: str, response: Response) -> CompareResult:
    # TODO(M2-4): use app.reporting.compare.
    _find_mock_scan(before_id)
    _find_mock_scan(after_id)
    response.headers.update(mock.MOCK_HEADERS)
    return mock.mock_compare()
