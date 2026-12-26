"""Keeps recent scans in memory. Owner: Member 2."""

from collections import OrderedDict
from threading import Lock

from app.contracts.models import ScanResult


class ScanStore:
    """Holds at most `max_scans` results and drops the oldest first."""

    def __init__(self, max_scans: int = 100) -> None:
        if max_scans < 1:
            raise ValueError("max_scans must be at least 1")
        self.max_scans = max_scans
        self._scans: OrderedDict[str, ScanResult] = OrderedDict()
        self._lock = Lock()

    def add(self, scan: ScanResult) -> None:
        with self._lock:
            if scan.id in self._scans:
                self._scans.move_to_end(scan.id)
            self._scans[scan.id] = scan
            while len(self._scans) > self.max_scans:
                self._scans.popitem(last=False)

    def get(self, scan_id: str) -> ScanResult | None:
        with self._lock:
            return self._scans.get(scan_id)

    def clear(self) -> None:
        with self._lock:
            self._scans.clear()

    def __len__(self) -> int:
        with self._lock:
            return len(self._scans)
