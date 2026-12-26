"""Unit tests for the in-memory ScanStore (M2-1)."""

from datetime import UTC, datetime

import pytest

from app.api.store import ScanStore
from app.contracts.models import ScanResult, Severity


def make_scan(scan_id: str) -> ScanResult:
    return ScanResult(
        id=scan_id,
        created_at=datetime(2026, 1, 1, tzinfo=UTC),
        files_scanned=1,
        findings=[],
        counts_by_severity={severity: 0 for severity in Severity},
        errors=[],
    )


def test_add_and_get_returns_stored_scan():
    store = ScanStore(max_scans=5)
    scan = make_scan("scan-1")

    store.add(scan)

    assert store.get("scan-1") == scan
    assert len(store) == 1


def test_get_unknown_scan_returns_none():
    store = ScanStore(max_scans=5)
    assert store.get("missing") is None


def test_oldest_scan_is_dropped_at_limit():
    store = ScanStore(max_scans=2)
    store.add(make_scan("scan-1"))
    store.add(make_scan("scan-2"))
    store.add(make_scan("scan-3"))

    assert store.get("scan-1") is None
    assert store.get("scan-2") is not None
    assert store.get("scan-3") is not None
    assert len(store) == 2


def test_reading_oldest_scan_does_not_prevent_fifo_eviction():
    store = ScanStore(max_scans=2)
    store.add(make_scan("scan-1"))
    store.add(make_scan("scan-2"))
    assert store.get("scan-1") is not None

    store.add(make_scan("scan-3"))

    assert store.get("scan-1") is None
    assert store.get("scan-2") is not None
    assert store.get("scan-3") is not None


def test_readding_same_id_replaces_existing_entry():
    store = ScanStore(max_scans=2)
    store.add(make_scan("scan-1"))
    store.add(make_scan("scan-2"))
    updated = make_scan("scan-1").model_copy(update={"files_scanned": 3})
    store.add(updated)

    assert len(store) == 2
    assert store.get("scan-1") == updated


@pytest.mark.parametrize("bad_limit", [0, -1])
def test_invalid_max_scans_raises(bad_limit):
    with pytest.raises(ValueError, match="at least 1"):
        ScanStore(max_scans=bad_limit)
