"""Runs the detectors and builds the result. Owner: Member 1."""

from app.contracts.models import InputFile, ScanResult


def scan(files: list[InputFile]) -> ScanResult:
    """Scan the files and return complete findings.

    Runs the detectors for each language, merges the rule text into each RawFinding,
    removes duplicates, and sorts by severity. A file or detector that fails is
    reported in `errors` and does not stop the scan.
    """
    # TODO(M1-3): implement.
    raise NotImplementedError("TODO(M1-3): scanner")
