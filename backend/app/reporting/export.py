"""Builds the downloadable security report. Owner: Member 2."""

from app.contracts.models import ScanResult


def to_json(scan: ScanResult) -> str:
    # TODO(M2-3): implement.
    raise NotImplementedError("TODO(M2-3): JSON report")


def to_html(scan: ScanResult) -> str:
    """Render the summary, the severity counts and every finding.

    The report shows code written by strangers, so all of it must be escaped.
    """
    # TODO(M2-3): implement with a Jinja2 environment that has autoescape=True.
    raise NotImplementedError("TODO(M2-3): HTML report")
