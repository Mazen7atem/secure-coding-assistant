"""Mock data for the endpoints that have no real implementation yet.

Delete this file when no route uses it any more (M2-1, M2-3, M2-4).
"""

import json

from app.contracts.models import CompareResult, RuleSummary, ScanResult
from app.paths import FIXTURES_DIR

MOCK_HEADERS = {"X-Mock-Data": "true"}

MOCK_REPORT_HTML = """<!doctype html>
<html lang="en">
<head><meta charset="utf-8"><title>Mock report</title></head>
<body><h1>MOCK DATA</h1><p>The HTML report is not implemented yet: TODO(M2-3).</p></body>
</html>
"""


def mock_scan() -> ScanResult:
    return ScanResult.model_validate_json((FIXTURES_DIR / "sample_scan.json").read_bytes())


def mock_rules() -> list[RuleSummary]:
    data = json.loads((FIXTURES_DIR / "sample_rules.json").read_bytes())
    return [RuleSummary.model_validate(item) for item in data]


def mock_compare() -> CompareResult:
    """Pretend that the first finding was fixed and nothing new appeared."""
    findings = mock_scan().findings
    return CompareResult(fixed=findings[:1], remaining=findings[1:], new=[], mock=True)
