"""Compares a scan with a later scan of the same code. Owner: Member 2."""

from collections import defaultdict, deque

from app.contracts.models import CompareResult, Finding, ScanResult


def _fingerprint(finding: Finding) -> tuple[str, str, str]:
    """Build a line-independent key so shifts or indentation changes still match."""
    normalized_snippet = " ".join(finding.snippet.split())
    return (finding.rule_id, finding.file, normalized_snippet)


def compare(before: ScanResult, after: ScanResult) -> CompareResult:
    """Sort the findings into fixed, remaining and new.

    A fix often moves the lines below it, so do not match findings by line number.
    Uses 1-to-1 multiset matching on (rule_id, file, normalized snippet):
    - `fixed` holds unmatched findings from `before`.
    - `remaining` holds findings from `after` that matched a finding in `before`.
    - `new` holds findings from `after` with no match in `before`.
    """
    before_by_key: dict[tuple[str, str, str], deque[Finding]] = defaultdict(deque)
    for finding in before.findings:
        before_by_key[_fingerprint(finding)].append(finding)

    remaining: list[Finding] = []
    new: list[Finding] = []
    matched_before_ids: set[str] = set()

    for finding in after.findings:
        bucket = before_by_key.get(_fingerprint(finding))
        if bucket:
            matched = bucket.popleft()
            matched_before_ids.add(matched.id)
            remaining.append(finding)
        else:
            new.append(finding)

    fixed = [finding for finding in before.findings if finding.id not in matched_before_ids]
    return CompareResult(
        fixed=fixed,
        remaining=remaining,
        new=new,
        mock=before.mock or after.mock,
    )
