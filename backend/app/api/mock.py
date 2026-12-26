"""The example scan with the id `mock-scan`. No scan endpoint returns it.

Member 3 uses it to build the web page. Delete this file when the page no longer needs it.
"""

from app.contracts.models import ScanResult
from app.paths import FIXTURES_DIR

MOCK_HEADERS = {"X-Mock-Data": "true"}


def mock_scan() -> ScanResult:
    return ScanResult.model_validate_json((FIXTURES_DIR / "sample_scan.json").read_bytes())
