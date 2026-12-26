"""All API routes. Owner: Member 2. The API is documented in docs/api.md."""

import re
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
from app.reporting import export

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
    try:
        input_file = uploads.read_snippet(request.code, request.language, request.filename)
    except uploads.UploadError as exc:
        raise HTTPException(status_code=exc.status_code, detail=str(exc)) from exc
    return _run_and_store([input_file], response)


@router.post("/scan/file")
def scan_file(
    file: UploadFile, language: Annotated[Language, Form()], response: Response
) -> ScanResult:
    try:
        input_file = uploads.read_file(file.filename or "", file.file, language)
    except uploads.UploadError as exc:
        raise HTTPException(status_code=exc.status_code, detail=str(exc)) from exc
    return _run_and_store([input_file], response)


@router.post("/scan/project")
def scan_project(file: UploadFile, response: Response) -> ScanResult:
    try:
        input_files = uploads.read_project(file.file)
    except uploads.UploadError as exc:
        raise HTTPException(status_code=exc.status_code, detail=str(exc)) from exc
    return _run_and_store(input_files, response)


def _find_scan(scan_id: str) -> tuple[ScanResult, bool]:
    """Look up a scan in memory, falling back to the mock scan until M1-3 lands."""
    scan = scan_store.get(scan_id)
    if scan is not None:
        return scan, False
    mock_result = mock.mock_scan()
    if scan_id == mock_result.id:
        return mock_result, True
    raise HTTPException(status_code=404, detail="Scan not found")


def _safe_report_filename(scan_id: str, extension: str) -> str:
    cleaned = re.sub(r"[^A-Za-z0-9_-]", "_", scan_id).strip("_") or "scan"
    return f"report-{cleaned}.{extension}"


@router.get("/scans/{scan_id}")
def get_scan(scan_id: str, response: Response) -> ScanResult:
    scan, is_mock = _find_scan(scan_id)
    if is_mock:
        response.headers.update(mock.MOCK_HEADERS)
    return scan


@router.get("/scans/{scan_id}/report")
def get_report(scan_id: str, format: ReportFormat = ReportFormat.HTML) -> Response:
    scan, is_mock = _find_scan(scan_id)
    if format is ReportFormat.JSON:
        content, media_type = export.to_json(scan), "application/json"
    else:
        content, media_type = export.to_html(scan), "text/html; charset=utf-8"
    filename = _safe_report_filename(scan.id, format.value)
    headers = {"Content-Disposition": f'attachment; filename="{filename}"'}
    if is_mock or scan.mock:
        headers.update(mock.MOCK_HEADERS)
    return Response(content=content, media_type=media_type, headers=headers)


@router.get("/scans/{before_id}/compare/{after_id}")
def compare_scans(before_id: str, after_id: str, response: Response) -> CompareResult:
    # TODO(M2-4): use app.reporting.compare.
    _find_mock_scan(before_id)
    _find_mock_scan(after_id)
    response.headers.update(mock.MOCK_HEADERS)
    return mock.mock_compare()
