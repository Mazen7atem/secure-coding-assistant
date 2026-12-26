"""All API routes. Owner: Member 2. The API is documented in docs/api.md."""

from enum import StrEnum
from typing import Annotated

from fastapi import APIRouter, Form, HTTPException, Response, UploadFile
from pydantic import BaseModel

from app.api import mock, uploads
from app.api.store import ScanStore
from app.contracts.models import (
    LANGUAGES,
    CompareResult,
    InputFile,
    Language,
    LanguageInfo,
    RuleSummary,
    ScanResult,
)
from app.engine import registry, scanner

router = APIRouter(prefix="/api")
scan_store = ScanStore()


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


def _run_and_store(files: list[InputFile], response: Response) -> ScanResult:
    try:
        result = scanner.scan(files)
    except NotImplementedError:
        response.headers.update(mock.MOCK_HEADERS)
        return mock.mock_scan()
    scan_store.add(result)
    return result


@router.get("/languages")
def list_languages() -> list[LanguageInfo]:
    return list(LANGUAGES)


@router.get("/rules")
def list_rules(response: Response) -> list[RuleSummary]:
    try:
        rules = registry.load_rules()
    except NotImplementedError:
        response.headers.update(mock.MOCK_HEADERS)
        return mock.mock_rules()
    return [
        RuleSummary(
            languages=list(rule.examples),
            **rule.model_dump(include={"id", "name", "cwe", "owasp", "severity"}),
        )
        for rule in rules.values()
    ]


@router.post("/scan/snippet")
def scan_snippet(request: SnippetRequest, response: Response) -> ScanResult:
    # TODO(M2-2): limit the size of the code.
    input_file = InputFile(
        path=request.filename,
        language=request.language,
        text=request.code,
    )
    return _run_and_store([input_file], response)


@router.post("/scan/file")
def scan_file(
    file: UploadFile, language: Annotated[Language, Form()], response: Response
) -> ScanResult:
    # TODO(M2-2): read the upload only through app.api.uploads and handle UploadError.
    try:
        input_file = uploads.read_file(file.filename or "", file.file, language)
    except NotImplementedError:
        response.headers.update(mock.MOCK_HEADERS)
        return mock.mock_scan()
    return _run_and_store([input_file], response)


@router.post("/scan/project")
def scan_project(file: UploadFile, response: Response) -> ScanResult:
    # TODO(M2-2): read the upload only through app.api.uploads and handle UploadError.
    try:
        input_files = uploads.read_project(file.file)
    except NotImplementedError:
        response.headers.update(mock.MOCK_HEADERS)
        return mock.mock_scan()
    return _run_and_store(input_files, response)


@router.get("/scans/{scan_id}")
def get_scan(scan_id: str, response: Response) -> ScanResult:
    scan = scan_store.get(scan_id)
    if scan is not None:
        return scan
    if scan_id == mock.mock_scan().id:
        response.headers.update(mock.MOCK_HEADERS)
        return mock.mock_scan()
    raise HTTPException(status_code=404, detail="Scan not found")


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
