"""Checks that the shared mock data follows the shared contracts."""

from collections import Counter

from app.contracts.models import ScanResult, Severity
from app.paths import FIXTURES_DIR


def test_sample_scan_is_consistent():
    scan = ScanResult.model_validate_json((FIXTURES_DIR / "sample_scan.json").read_bytes())
    counts = Counter(finding.severity for finding in scan.findings)

    assert scan.mock
    assert scan.counts_by_severity == {severity: counts[severity] for severity in Severity}
    assert len({finding.id for finding in scan.findings}) == len(scan.findings)
