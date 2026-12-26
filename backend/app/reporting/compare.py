"""Compares a scan with a later scan of the same code. Owner: Member 2."""

from app.contracts.models import CompareResult, ScanResult


def compare(before: ScanResult, after: ScanResult) -> CompareResult:
    """Sort the findings into fixed, remaining and new.

    A fix often moves the lines below it, so do not match findings by line number.
    """
    # TODO(M2-4): implement.
    raise NotImplementedError("TODO(M2-4): compare scans")
