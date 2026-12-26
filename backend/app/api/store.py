"""Keeps recent scans in memory. Owner: Member 2."""

from app.contracts.models import ScanResult


class ScanStore:
    """Holds at most `max_scans` results and drops the oldest first."""

    def __init__(self, max_scans: int = 100) -> None:
        self.max_scans = max_scans

    def add(self, scan: ScanResult) -> None:
        # TODO(M2-1): implement.
        raise NotImplementedError("TODO(M2-1): scan store")

    def get(self, scan_id: str) -> ScanResult | None:
        # TODO(M2-1): implement.
        raise NotImplementedError("TODO(M2-1): scan store")
